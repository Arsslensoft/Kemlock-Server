// The OPAQUE sign-in, start to unlocked vault. Pure of React so it can be tested with fakes.
//
// Secrets (the master key, optional 2SKD Secret Key handle, and OPAQUE's export key) live in the
// closure only until the vault is open, then are overwritten. They are handles for the crypto
// worker, not the keys themselves.
import { type Api, tokensFromResponse } from '@/api/client';
import { NetworkError, isApiError } from '@/api/errors';
import type { SecurityKeyStepApi } from '@/api/passkeys';
import type { DeviceDto, TokenResponse } from '@/api/types';
import type { Session } from '@/app/session';
import type { CryptoPort, OpaqueState } from '@/crypto-port';
import { decodeB64, encodeB64, wipe } from '@/lib/b64url';
import { type DeviceAccount, rememberDeviceId } from '@/lib/device';
import { CredentialsError, SecretKeyInvalidError, SecretKeyRequiredError, WrongCodeError } from '@/lib/errors';
import { PasskeyError, SecurityKeyRejectedError, assertWithPasskey } from '@/lib/passkey';

export type PasswordKeyCrypto = Pick<CryptoPort, 'masterKey'> &
  Partial<
    Pick<CryptoPort, 'release' | 'secretKeyCheck' | 'secretKeyImport' | 'derive2skdAuthSecret'>
  >;

export type PreloginApi = Pick<Api, 'prelogin'> & Partial<Pick<Api, 'preloginInfo'>>;

export interface DerivedPasswordKeys {
  /** The Argon2id master / password key handle. */
  passwordKey: Uint8Array;
  /** What OPAQUE runs with: `passwordKey` for v1, or the 2SKD auth secret handle for v2. */
  opaqueKey: Uint8Array;
  /** The imported Secret Key handle when 2SKD is active; undefined for v1. */
  secretKey?: Uint8Array;
}

/**
 * Derives the Argon2id password key and, for a 2SKD account (`secretKeyVersion >= 1` or a typed
 * Secret Key), validates, imports and derives the 2SKD OPAQUE authentication secret in the worker.
 * Releases every handle it created if any step fails.
 */
export async function derivePasswordAuthKeys(
  crypto: PasswordKeyCrypto,
  password: string,
  kdf: { memoryKib: number; iterations: number; parallelism: number; salt: Uint8Array },
  options: { secretKeyVersion?: number; secretKey?: string } = {},
): Promise<DerivedPasswordKeys> {
  const skVersion = options.secretKeyVersion ?? 0;
  const trimmedSk = options.secretKey?.trim() ?? '';

  if (skVersion >= 1 && trimmedSk === '') {
    throw new SecretKeyRequiredError();
  }

  if (skVersion >= 1 || trimmedSk !== '') {
    if (crypto.secretKeyCheck) {
      const check = await crypto.secretKeyCheck(trimmedSk);
      if (check.problem) throw new SecretKeyInvalidError(check.problem);
    }
    if (!crypto.secretKeyImport || !crypto.derive2skdAuthSecret) {
      throw new Error('2SKD crypto is unavailable');
    }
    const skHandle = await crypto.secretKeyImport(trimmedSk);
    let pwKey: Uint8Array | undefined;
    let derived: Uint8Array | undefined;
    try {
      pwKey = await crypto.masterKey(password.normalize('NFC'), kdf);
      derived = await crypto.derive2skdAuthSecret(pwKey, skHandle, kdf.salt);
    } catch (err) {
      if (derived) void crypto.release?.(derived.slice()).catch(() => undefined);
      if (pwKey) void crypto.release?.(pwKey.slice()).catch(() => undefined);
      void crypto.release?.(skHandle.slice()).catch(() => undefined);
      throw err;
    }
    return { passwordKey: pwKey, opaqueKey: derived, secretKey: skHandle };
  }

  const key = await crypto.masterKey(password.normalize('NFC'), kdf);
  return { passwordKey: key, opaqueKey: key };
}

/**
 * Reads the account's KDF settings and `secretKeyVersion` via prelogin and derives the password
 * key and OPAQUE authentication secret with {@link derivePasswordAuthKeys}.
 */
export async function preloginPasswordAuthKeys(
  deps: { api: PreloginApi; crypto: PasswordKeyCrypto },
  email: string,
  password: string,
  secretKey?: string,
): Promise<DerivedPasswordKeys> {
  const pre = deps.api.preloginInfo
    ? await deps.api.preloginInfo(email)
    : { kdf: await deps.api.prelogin(email), secretKeyVersion: 0 };
  const dto = pre.kdf;
  return derivePasswordAuthKeys(
    deps.crypto,
    password,
    {
      memoryKib: dto.memoryKib,
      iterations: dto.iterations,
      parallelism: dto.parallelism,
      salt: decodeB64(dto.salt),
    },
    {
      ...(pre.secretKeyVersion !== undefined ? { secretKeyVersion: pre.secretKeyVersion } : {}),
      ...(secretKey !== undefined ? { secretKey } : {}),
    },
  );
}

export interface SignInDeps {
  api: Pick<Api, 'prelogin' | 'opaqueStart' | 'opaqueFinish' | 'twoFactor' | 'accountKeys'> &
    Partial<Pick<Api, 'preloginInfo' | 'sendEmailStep' | 'emailStep' | 'recoveryStep'>>;
  crypto: Pick<CryptoPort, 'masterKey' | 'opaqueLoginStart' | 'opaqueLoginFinish' | 'unlock'> &
    Partial<
      Pick<
        CryptoPort,
        | 'release'
        | 'secretKeyCheck'
        | 'secretKeyImport'
        | 'derive2skdAuthSecret'
        | 'unlockV2'
      >
    >;
  /** The security key as a second step. */
  securityKey: SecurityKeyStepApi;
  /** Asks the person's authenticator: the browser's own by default, a fake in tests. */
  assert?: (options: Record<string, unknown>) => Promise<Record<string, unknown>>;
  session: Session;
  device: (account?: DeviceAccount) => DeviceDto;
  now?: () => number;
}

/** The second step was asked for with no first step behind it: it expired, was used or was dropped. */
export class NoSignInWaiting extends Error {
  constructor(what: 'code' | 'key') {
    super(`there is no sign-in waiting for a ${what}`);
    this.name = 'NoSignInWaiting';
  }
}

/** Where a typed second-step code comes from. */
export type StepCode = 'totp' | 'email' | 'recovery';

/** The second-step calls, which only some sign-ins make. */
export type StepApi = Pick<Api, 'twoFactor'> &
  Partial<Pick<Api, 'sendEmailStep' | 'emailStep' | 'recoveryStep'>>;

/** Trades a second-step code for tokens. */
export async function answerStep(api: StepApi, challenge: string, code: string, kind: StepCode): Promise<TokenResponse> {
  if (kind === 'totp') return api.twoFactor({ challenge, method: 'totp', code });
  const call = kind === 'email' ? api.emailStep : api.recoveryStep;
  if (!call) throw new Error('the second step is unavailable');
  try {
    return await call({ challenge, code });
  } catch (error) {
    // Not a wrong password: the challenge stands, and another code may be typed. An older server
    // says it with its plain 401; any other 401 is not about the code, and another won't help.
    if (isApiError(error) && (error.slug === 'code-wrong' || (error.status === 401 && error.slug === 'unauthorized'))) {
      throw new WrongCodeError();
    }
    throw error;
  }
}

export type SignInStatus =
  | { status: 'signed-in'; admin: boolean }
  | { status: 'second-step'; methods: string[] };

export function createSignIn(deps: SignInDeps) {
  const now = deps.now ?? (() => Date.now());
  let email = '';
  let masterKey: Uint8Array | undefined;
  let secretKeyHandle: Uint8Array | undefined;
  let authKey: Uint8Array | undefined;
  let exportKey: Uint8Array | undefined;
  let loginState: OpaqueState | undefined;
  let wrappedRootKey: Uint8Array | undefined;
  let sealedPrivateKeys: Uint8Array | undefined;
  let challenge: string | undefined;

  function releaseHandle(handle: Uint8Array | OpaqueState | undefined): void {
    if (handle === undefined) return;
    const copy = handle instanceof Uint8Array ? handle.slice() : handle;
    void deps.crypto.release?.(copy).catch(() => undefined);
  }

  function forget(): void {
    releaseHandle(loginState);
    releaseHandle(authKey);
    releaseHandle(secretKeyHandle);
    releaseHandle(masterKey);
    releaseHandle(exportKey);
    wipe(authKey, secretKeyHandle, masterKey, exportKey);
    loginState = authKey = secretKeyHandle = masterKey = exportKey = undefined;
    wrappedRootKey = sealedPrivateKeys = undefined;
    challenge = undefined;
  }

  async function unlock(tokens: TokenResponse): Promise<SignInStatus> {
    deps.session.tokenStore.set(tokensFromResponse(tokens, now()));
    rememberDeviceId(tokens.deviceId, { userId: tokens.userId, email });
    deps.session.signedIn({
      email,
      userId: tokens.userId,
      deviceId: tokens.deviceId,
      admin: tokens.admin,
    });
    try {
      if (!masterKey || !exportKey) throw new Error('the sign-in lost its keys');
      // The account's keys come from the server unless the caller made them a moment ago. With the
      // sealed private keys the worker also opens the exchange and signing keys, which spaces,
      // device approval and member confirmations need.
      let wrapped = wrappedRootKey;
      let sealed = sealedPrivateKeys;
      let keyVersion: number | undefined;
      if (!wrapped) {
        const keys = await deps.api.accountKeys();
        wrapped = decodeB64(keys.wrappedRootKey);
        keyVersion = keys.keyVersion;
        if (keys.sealedPrivateKeys) sealed = decodeB64(keys.sealedPrivateKeys);
      }
      const opts = {
        ...(keyVersion !== undefined ? { keyVersion } : {}),
        ...(sealed ? { sealedPrivateKeys: sealed } : {}),
      };
      if (secretKeyHandle) {
        if (!deps.crypto.unlockV2) throw new Error('2SKD unlock is unavailable');
        await deps.crypto.unlockV2(
          tokens.userId,
          wrapped,
          masterKey,
          secretKeyHandle,
          exportKey,
          opts,
        );
      } else {
        await deps.crypto.unlock(tokens.userId, wrapped, masterKey, exportKey, opts);
      }
      // `unlock` / `unlockV2` consumed masterKey and exportKey in the worker on success; wipe their
      // JS handles and clear them before `forget()` so they are not released twice.
      wipe(masterKey, exportKey);
      masterKey = exportKey = undefined;
    } catch (error) {
      deps.session.end();
      throw error;
    } finally {
      forget();
    }
    deps.session.unlocked();
    return { status: 'signed-in', admin: tokens.admin };
  }

  /**
   * Runs OPAQUE with a master key already derived. `wrapped` (with `sealed`, the sealed private
   * keys) skips asking the server for the account's keys.
   */
  async function start(
    address: string,
    key: Uint8Array,
    wrapped?: Uint8Array,
    sealed?: Uint8Array,
    twoSkd?: { opaqueKey: Uint8Array; secretKey: Uint8Array },
  ): Promise<SignInStatus> {
    forget();
    email = address;
    masterKey = key;
    authKey = twoSkd?.opaqueKey;
    secretKeyHandle = twoSkd?.secretKey;
    wrappedRootKey = wrapped;
    sealedPrivateKeys = sealed;
    const opaqueInput = authKey ?? key;
    try {
      const first = await deps.crypto.opaqueLoginStart(opaqueInput);
      loginState = first.state;
      const started = await deps.api.opaqueStart({
        email: address,
        request: encodeB64(first.request),
      });
      // A wrong password fails here, in the client, before anything more is sent: OPAQUE's
      // server proof doesn't check out. An unknown email fails the same way.
      const last = await deps.crypto
        .opaqueLoginFinish(first.state, opaqueInput, decodeB64(started.response))
        .catch(() => {
          throw new CredentialsError();
        });
      loginState = undefined;
      exportKey = last.exportKey;
      const result = await deps.api.opaqueFinish({
        email: address,
        loginState: started.loginState,
        finalization: encodeB64(last.finalization),
        device: deps.device({ email }),
      });
      if (result.status === 'signed_in' && result.tokens) return await unlock(result.tokens);
      if (result.status === 'two_factor_required' && result.challenge) {
        challenge = result.challenge;
        return { status: 'second-step', methods: result.methods ?? ['totp'] };
      }
      throw new Error('the server answered the sign-in with something unexpected');
    } catch (error) {
      if (!challenge) forget();
      throw error;
    }
  }

  return {
    /** Password sign-in: the server's KDF settings, optional 2SKD (`sk1`), then OPAQUE. */
    async password(address: string, password: string, secretKey?: string): Promise<SignInStatus> {
      const derived = await preloginPasswordAuthKeys(deps, address, password, secretKey);
      if (derived.secretKey) {
        return start(address, derived.passwordKey, undefined, undefined, {
          opaqueKey: derived.opaqueKey,
          secretKey: derived.secretKey,
        });
      }
      return start(address, derived.passwordKey);
    },
    start,
    /** The second step, with the challenge the first one returned. */
    async secondStep(code: string, kind: StepCode = 'totp'): Promise<SignInStatus> {
      if (!challenge) throw new NoSignInWaiting('code');
      try {
        const tokens = await answerStep(deps.api, challenge, code, kind);
        return await unlock(tokens);
      } catch (error) {
        // An expired challenge takes no other code: what was derived for it goes now.
        const over = isApiError(error, 'challenge-expired');
        if (over || (!isApiError(error) && !(error instanceof WrongCodeError))) forget();
        throw error;
      }
    },
    /** Mails a code for the second step. */
    async sendMailedCode(): Promise<void> {
      if (!challenge) throw new NoSignInWaiting('code');
      if (!deps.api.sendEmailStep) throw new Error('the second step is unavailable');
      try {
        await deps.api.sendEmailStep({ challenge });
      } catch (error) {
        if (isApiError(error, 'challenge-expired')) forget();
        throw error;
      }
    },
    /**
     * The second step with a security key, when the first step listed `webauthn` among its
     * methods: the browser asks for the key and its answer is traded for tokens. A key that was
     * not touched (`PasskeyError`) or a refusal leaves the challenge, so it can be tried again.
     */
    async securityKey(): Promise<SignInStatus> {
      if (!challenge) throw new NoSignInWaiting('key');
      const assert = deps.assert ?? assertWithPasskey;
      try {
        const options = await deps.securityKey.options(challenge);
        const credential = await assert(options);
        const tokens = await deps.securityKey.verify({ challenge, credential });
        return await unlock(tokens);
      } catch (error) {
        // The challenge survives a refusal, a closed prompt or a dropped connection: the key can be
        // tried again. Anything else ends the sign-in.
        const over = isApiError(error, 'challenge-expired');
        if (over || (!isApiError(error) && !(error instanceof PasskeyError) && !(error instanceof NetworkError))) forget();
        if (isApiError(error) && error.status === 401) throw new SecurityKeyRejectedError();
        throw error;
      }
    },
    /** Gives up on a sign-in that stopped at its second step. */
    abandon: forget,
  };
}

export type SignIn = ReturnType<typeof createSignIn>;
