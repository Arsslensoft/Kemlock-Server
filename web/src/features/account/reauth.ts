// Proving the password again: the master key from the server's KDF settings, then a fresh OPAQUE
// login whose last message the server checks. Shared by every change that asks the password and by
// a password given as a fresh proof. No React in here, so it is tested with fakes.
import type { PasswordProof } from '@/api/eraseAccount';
import type { Api } from '@/api/client';
import type { CryptoPort } from '@/crypto-port';
import { decodeB64, encodeB64 } from '@/lib/b64url';
import { CredentialsError } from '@/lib/errors';

/** What proving the password again needs: the server's KDF settings and OPAQUE login, and the worker. */
export interface ReauthDeps {
  api: Pick<Api, 'prelogin' | 'opaqueStart'>;
  crypto: Pick<CryptoPort, 'masterKey' | 'opaqueLoginStart' | 'opaqueLoginFinish' | 'release'>;
}

/**
 * The password again, as sign-in asks it: the master key from the server's KDF settings, then the
 * OPAQUE exchange, whose last message the server checks. A wrong password fails here, in the
 * client, as at sign-in. Both keys the check makes (the master key and the OPAQUE export key) are
 * handed back to the worker whatever happens: they are handles into its memory, and nothing else
 * would ever free them.
 */
export async function reauthenticate(
  deps: ReauthDeps,
  email: string,
  password: string,
): Promise<PasswordProof> {
  const dto = await deps.api.prelogin(email);
  let exportKey: Uint8Array | undefined;
  const key = await deps.crypto.masterKey(password.normalize('NFC'), {
    memoryKib: dto.memoryKib,
    iterations: dto.iterations,
    parallelism: dto.parallelism,
    salt: decodeB64(dto.salt),
  });
  try {
    const first = await deps.crypto.opaqueLoginStart(key);
    const started = await deps.api.opaqueStart({ email, request: encodeB64(first.request) });
    const last = await deps.crypto
      .opaqueLoginFinish(first.state, key, decodeB64(started.response))
      .catch(() => {
        throw new CredentialsError();
      });
    exportKey = last.exportKey;
    return { loginState: started.loginState, finalization: encodeB64(last.finalization) };
  } finally {
    await deps.crypto.release(key).catch(() => undefined);
    if (exportKey) await deps.crypto.release(exportKey).catch(() => undefined);
  }
}
