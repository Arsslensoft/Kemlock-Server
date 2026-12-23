// An account with no master password (single sign-on or passkeys only) proves itself for deleting
// and for turning signed writes off without one: with a passkey's or security key's answer, or,
// when it has neither, by a single sign-on made in the last 10 minutes, which the server checks.
import type { StepProof } from './ProofInput';

/** `key`: it has a passkey or security key. `sso`: it has neither. */
export type Passwordless = 'key' | 'sso';

export function passwordlessKind(hasPassword: boolean | undefined, keys: number): Passwordless | undefined {
  if (hasPassword !== false) return undefined;
  return keys > 0 ? 'key' : 'sso';
}

/** Whether what a passwordless account holds is enough to ask the server. */
export function passwordlessReady(kind: Passwordless, proof: StepProof | undefined): boolean {
  return kind === 'sso' || (typeof proof === 'object' && proof !== null);
}
