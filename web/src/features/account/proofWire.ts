// Turning what a screen holds for a fresh proof into what the server takes. No React in here, so
// it is tested with fakes.
import type { Proof } from '@/api/twoStep';
import { CredentialsError } from '@/lib/errors';
import { isPasswordProof, type UiProof } from './ProofInput';
import { type ReauthDeps, reauthenticate } from './reauth';
import { WrongPasswordError } from './profileModel';

/**
 * The proof as it goes on the wire. A typed code is trimmed and a key's answer goes as it is. The
 * master password becomes the last two messages of a fresh OPAQUE login, made now: a login state
 * works once, so each request makes its own and a failed one is made again from what was typed. A
 * wrong password fails here, in the client, as at sign-in.
 */
export async function wireProof(deps: ReauthDeps, email: string, proof: UiProof): Promise<Proof> {
  if (typeof proof === 'string') return proof.trim();
  if (isPasswordProof(proof)) {
    const password = await reauthenticate(
      deps,
      email,
      proof.masterPassword,
      proof.secretKey,
    ).catch((error: unknown) => {
      throw error instanceof CredentialsError ? new WrongPasswordError() : error;
    });
    return { password };
  }
  return proof;
}
