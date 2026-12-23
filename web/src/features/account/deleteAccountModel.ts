// Deleting the account: what the person must type, and the calls that do it. No React in here, so
// it is tested with fakes.
import type { EraseAccountApi } from '@/api/eraseAccount';
import { type Passwordless, passwordlessReady } from './passwordless';
import type { StepProof } from './ProofInput';
import { type ReauthDeps, reauthenticate } from './reauth';

/** Whether what was typed is the account's address: the check that this is no slip of a finger. */
export function confirmsEmail(typed: string, email: string): boolean {
  const wanted = email.trim().toLowerCase();
  return wanted !== '' && typed.trim().toLowerCase() === wanted;
}

export interface DeleteDeps extends ReauthDeps {
  api: Pick<EraseAccountApi, 'erase'> & ReauthDeps['api'];
  signOut: () => Promise<void>;
}

/**
 * Erases the account with the password and, when a second step is on, a fresh proof, or without a
 * password as `passwordless` says, once the address was typed back. `signOut` runs only after the server said yes: its answer is 204, or 202
 * when the admin gave deleted accounts a grace period, and either way the sessions are over.
 */
export async function deleteAccount(
  deps: DeleteDeps,
  input: {
    email: string;
    typed: string;
    password: string;
    secretKey?: string | undefined;
    proof?: StepProof | undefined;
    secondStep: boolean;
    passwordless?: Passwordless | undefined;
  },
): Promise<boolean> {
  const proof = typeof input.proof === 'string' ? input.proof.trim() : input.proof;
  if (!confirmsEmail(input.typed, input.email)) return false;
  if (input.passwordless) {
    if (!passwordlessReady(input.passwordless, proof)) return false;
    await deps.api.erase(undefined, input.passwordless === 'key' ? proof : undefined);
    await deps.signOut();
    return true;
  }
  if (input.password === '') return false;
  if (input.secondStep && (proof === undefined || proof === '')) return false;
  const password = await reauthenticate(deps, input.email, input.password, input.secretKey);
  await deps.api.erase(password, input.secondStep ? proof : undefined);
  await deps.signOut();
  return true;
}
