// Deleting the account: what the person must type, and the calls that do it. No React in here, so
// it is tested with fakes.
import type { EraseAccountApi } from '@/api/eraseAccount';
import type { StepProof } from './ProofInput';
import type { Api } from '@/api/client';
import type { CryptoPort } from '@/crypto-port';
import { reauthenticate } from './reauth';

/** Whether what was typed is the account's address: the check that this is no slip of a finger. */
export function confirmsEmail(typed: string, email: string): boolean {
  const wanted = email.trim().toLowerCase();
  return wanted !== '' && typed.trim().toLowerCase() === wanted;
}

export interface DeleteDeps {
  api: Pick<EraseAccountApi, 'erase'> & Pick<Api, 'prelogin' | 'opaqueStart'>;
  crypto: Pick<CryptoPort, 'masterKey' | 'opaqueLoginStart' | 'opaqueLoginFinish' | 'release'>;
  signOut: () => Promise<void>;
}

/**
 * Erases the account with the password and, when a second step is on, a fresh proof, once the
 * address was typed back. `signOut` runs only after the server said yes: its answer is 204, or 202
 * when the admin gave deleted accounts a grace period, and either way the sessions are over.
 */
export async function deleteAccount(
  deps: DeleteDeps,
  input: { email: string; typed: string; password: string; proof?: StepProof | undefined; secondStep: boolean },
): Promise<boolean> {
  const proof = typeof input.proof === 'string' ? input.proof.trim() : input.proof;
  if (!confirmsEmail(input.typed, input.email) || input.password === '') return false;
  if (input.secondStep && (proof === undefined || proof === '')) return false;
  const password = await reauthenticate(deps, input.email, input.password);
  await deps.api.erase(password, input.secondStep ? proof : undefined);
  await deps.signOut();
  return true;
}
