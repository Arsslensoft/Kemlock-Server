// Proving the password again: the master key from the server's KDF settings, then a fresh OPAQUE
// login whose last message the server checks. Shared by every change that asks the password and by
// a password given as a fresh proof. No React in here, so it is tested with fakes.
import type { PasswordProof } from '@/api/eraseAccount';
import type { Api } from '@/api/client';
import type { CryptoPort } from '@/crypto-port';
import {
  type PasswordKeyCrypto,
  type PreloginApi,
  preloginPasswordAuthKeys,
} from '@/features/auth/signIn';
import { decodeB64, encodeB64 } from '@/lib/b64url';
import { CredentialsError } from '@/lib/errors';

/** What proving the password again needs: the server's KDF settings and OPAQUE login, and the worker. */
export interface ReauthDeps {
  api: PreloginApi & Pick<Api, 'opaqueStart'>;
  crypto: PasswordKeyCrypto &
    Pick<CryptoPort, 'masterKey' | 'opaqueLoginStart' | 'opaqueLoginFinish' | 'release'>;
}

/**
 * The password again, as sign-in asks it: the master key from the server's KDF settings (and, for
 * a 2SKD account, the Secret Key derived through the same function sign-in uses), then the OPAQUE
 * exchange, whose last message the server checks. A wrong password fails here, in the client, as at
 * sign-in. Every key handle the check makes is handed back to the worker whatever happens: they are
 * handles into its memory, and nothing else would ever free them.
 */
export async function reauthenticate(
  deps: ReauthDeps,
  email: string,
  password: string,
  secretKey?: string,
): Promise<PasswordProof> {
  const keys = await preloginPasswordAuthKeys(deps, email, password, secretKey);
  let exportKey: Uint8Array | undefined;
  try {
    const first = await deps.crypto.opaqueLoginStart(keys.opaqueKey);
    const started = await deps.api.opaqueStart({ email, request: encodeB64(first.request) });
    const last = await deps.crypto
      .opaqueLoginFinish(first.state, keys.opaqueKey, decodeB64(started.response))
      .catch(() => {
        throw new CredentialsError();
      });
    exportKey = last.exportKey;
    return { loginState: started.loginState, finalization: encodeB64(last.finalization) };
  } finally {
    if (keys.opaqueKey !== keys.passwordKey) {
      await deps.crypto.release(keys.opaqueKey).catch(() => undefined);
    }
    if (keys.secretKey) await deps.crypto.release(keys.secretKey).catch(() => undefined);
    await deps.crypto.release(keys.passwordKey).catch(() => undefined);
    if (exportKey) await deps.crypto.release(exportKey).catch(() => undefined);
  }
}
