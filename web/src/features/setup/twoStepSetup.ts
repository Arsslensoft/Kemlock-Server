// What the two-step setup screen does when a button is pressed. No React in here, so it is tested
// with fakes.
import type { Proof } from '@/api/twoStep';
import type { RegisterPasskeyDeps, RegisterSecurityKeyDeps } from '@/lib/webauthn';
import { registerPasskey, registerSecurityKey } from '@/lib/webauthn';
import { setupMemory } from './memory';

export interface TwoStepSetupDeps {
  passkeys: RegisterPasskeyDeps;
  keys: RegisterSecurityKeyDeps;
  totpConfirm: (code: string, proof: Proof) => Promise<unknown>;
  /**
   * Makes a fresh proof, right now: the server asks one to turn a second step on or add a passkey,
   * and the master password is the proof while none is on. It works once, so each request makes its
   * own, and a wrong password throws here, before any authenticator is touched.
   */
  proof: () => Promise<Proof>;
  /** The name a new passkey is saved under. */
  name: string;
  /** The name a new security key is saved under; `name` when absent. */
  keyName?: string;
}

/**
 * The passkey ticked on the first screen, made once. A failure (cancelled, no support, a server
 * refusal) is a warning, not a stop: the second step is what setup needs.
 */
async function makeTickedPasskey(deps: TwoStepSetupDeps): Promise<{ passkeyFailed: boolean }> {
  const memory = setupMemory.get();
  if (!memory.wantPasskey || memory.passkeyMade) return { passkeyFailed: false };
  try {
    await registerPasskey(deps.passkeys, deps.name, deps.proof);
    setupMemory.set({ passkeyMade: true });
    return { passkeyFailed: false };
  } catch {
    return { passkeyFailed: true };
  }
}

/**
 * The security key is the admin's second step: it is on as a two-factor method. A passkey ticked
 * on the first screen is made before it, while the master password is still the proof (once a step
 * is on, the password no longer is): its failure is a warning, and the key, which setup needs, is
 * asked for next either way.
 */
export async function confirmSecurityKey(deps: TwoStepSetupDeps): Promise<{ passkeyFailed: boolean }> {
  const memory = setupMemory.get();
  if (memory.twoStep === 'key') {
    // The key is on, so the password proves nothing now: a passkey that is missing is added later.
    return { passkeyFailed: memory.wantPasskey === true && memory.passkeyMade !== true };
  }
  await deps.proof();
  const { passkeyFailed } = await makeTickedPasskey(deps);
  await registerSecurityKey(deps.keys, deps.keyName ?? deps.name, deps.proof);
  setupMemory.set({ twoStep: 'key' });
  return { passkeyFailed };
}

/**
 * The authenticator app's code is the second step. A passkey ticked on the first screen is made
 * first, once; if it fails the code is still confirmed, because the admin must not be stuck
 * without a second step, and the failure comes back as `passkeyFailed`.
 */
export async function confirmAuthenticatorApp(
  deps: TwoStepSetupDeps,
  code: string,
): Promise<{ passkeyFailed: boolean }> {
  // A wrong password stops here, before the passkey asks the authenticator.
  await deps.proof();
  const { passkeyFailed } = await makeTickedPasskey(deps);
  await deps.totpConfirm(code, await deps.proof());
  setupMemory.set({ twoStep: 'totp' });
  return { passkeyFailed };
}
