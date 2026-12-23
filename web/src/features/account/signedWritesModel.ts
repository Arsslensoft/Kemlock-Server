// The signed-only flag of the account's own vault: turning it on, and turning it off with the
// password again. No React in here, so it is tested with fakes.
import type { OwnerSigningApi } from '@/api/ownerSigning';
import { type Passwordless, passwordlessReady } from './passwordless';
import type { StepProof } from './ProofInput';
import { type ReauthDeps, reauthenticate } from './reauth';

export interface SignedWritesDeps extends ReauthDeps {
  api: Pick<OwnerSigningApi, 'require' | 'clear'> & ReauthDeps['api'];
}

/** The owner of the account's own vault, as the server names it. */
export const ownVault = (userId: string) => `user:${userId}`;

/** Asks that the vault take signed writes only. */
export function requireSignedWrites(deps: Pick<SignedWritesDeps, 'api'>, userId: string): Promise<unknown> {
  return deps.api.require(ownVault(userId));
}

/**
 * Takes the flag off: the password again and, with a second step on, a fresh proof, or without a
 * password as `passwordless` says. False, with nothing sent, when what that takes is missing.
 */
export async function clearSignedWrites(
  deps: SignedWritesDeps,
  input: {
    userId: string;
    email: string;
    password: string;
    secretKey?: string | undefined;
    proof?: StepProof | undefined;
    secondStep: boolean;
    passwordless?: Passwordless | undefined;
  },
): Promise<boolean> {
  const proof = typeof input.proof === 'string' ? input.proof.trim() : input.proof;
  if (input.passwordless) {
    if (!passwordlessReady(input.passwordless, proof)) return false;
    await deps.api.clear(ownVault(input.userId), undefined, input.passwordless === 'key' ? proof : undefined);
    return true;
  }
  if (input.password === '' || (input.secondStep && (proof === undefined || proof === ''))) return false;
  const password = await reauthenticate(deps, input.email, input.password, input.secretKey);
  await deps.api.clear(ownVault(input.userId), password, input.secondStep ? proof : undefined);
  return true;
}
