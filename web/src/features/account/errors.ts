// Errors the account screens can meet beyond the shared ones: a space waiting for its keys, a
// fingerprint that didn't match, and a worker that can't seal or sign yet.
import { isApiError } from '@/api/errors';
import type { MessageId } from '@/i18n';
import { describeError } from '@/lib/errors';
import { PasskeyError } from '@/lib/passkey';
import { isUnavailable } from '@/sharing/crypto';
import { WrongPasswordError } from './profileModel';

export interface Described {
  id: MessageId;
  values?: Record<string, string | number>;
}

/** The same for the Recovery Kit, which `last-way-in` refuses to remove for a reason of its own. */
export function describeKitError(error: unknown): Described {
  if (isApiError(error, 'last-way-in')) return { id: 'security.kit.lastWayIn' };
  return describeAccountError(error);
}

/** A security key or passkey that did not answer a fresh proof, which takes a PIN or a body check. */
export class KeyProofError extends Error {
  constructor() {
    super('the key did not prove who holds it');
    this.name = 'KeyProofError';
  }
}

export function describeAccountError(error: unknown): Described {
  if (isUnavailable(error)) return { id: 'sharing.unavailable' };
  if (error instanceof WrongPasswordError) return { id: 'profile.error.wrong' };
  if (error instanceof KeyProofError) return { id: 'security.proof.keyNotUsed' };
  if (error instanceof PasskeyError) {
    return { id: error.reason === 'cancelled' ? 'security.passkeys.cancelled' : 'security.passkeys.unavailable' };
  }
  if (isApiError(error)) {
    // Deleting the account is refused while it is the only owner of a space with others in it.
    if (error.status === 400 && error.detail?.includes('only owner of a space')) {
      return { id: 'security.delete.lastOwner' };
    }
    // The proof of a second step, which the server refuses in words only.
    if (error.slug === 'invalid-request') {
      if (error.detail?.includes('the code is wrong')) return { id: 'profile.error.proof' };
      if (error.detail?.includes('a code was sent a moment ago')) return { id: 'security.proof.wait' };
      // A key that only takes a touch is refused here: a proof asks for a PIN or a fingerprint.
      if (error.detail?.includes("the security key's answer")) return { id: 'security.proof.keyNotUsed' };
    }
    switch (error.slug) {
      case 'space-keys-pending':
        return { id: 'space.error.keysPending' };
      case 'fingerprint-mismatch':
        return { id: 'space.error.fingerprint' };
      case 'last-owner':
        return { id: 'space.error.lastOwner' };
      // The rules of a space someone wants to join, or of one they are in.
      case 'policy-two-step-required':
        return { id: 'space.error.twoStep' };
      case 'policy-single-space':
        return { id: 'space.error.singleSpace' };
      case 'policy-other-space-single':
        return { id: 'space.error.otherSpaceSingle' };
      // Profile: the name, the master password and the address.
      // A passkey that is the last thing to sign in with or to open the vault.
      case 'last-way-in':
        return { id: 'security.passkeys.lastWayIn' };
      case 'email-change-stale':
        return { id: 'confirmEmail.stale' };
      case 'sso-managed':
        return { id: 'profile.error.sso' };
      case 'account-not-allowed':
        return { id: 'security.awaitsAdmin' };
      case 'no-password':
        return { id: 'profile.error.noPassword' };
      case 'mail-off':
        return { id: 'profile.error.mailOff' };
      case 'mail-failed':
        return { id: 'profile.error.mailFailed' };
      case 'collection-not-empty':
        return { id: 'space.error.collectionNotEmpty' };
      case 'wrong-state':
        return { id: 'space.error.wrongState' };
      case 'no-account':
        return { id: 'space.error.noAccount' };
      case 'stale-key-version':
        return { id: 'space.error.staleKey' };
      default:
        break;
    }
  }
  return describeError(error);
}
