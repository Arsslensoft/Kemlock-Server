// The words for a sign-in that did not go through, for the screens that ask an authenticator.
import { isApiError } from '@/api/errors';
import { type Described, describeError } from '@/lib/errors';
import { PasskeyError, SecurityKeyRejectedError } from '@/lib/passkey';
import { NoSignInWaiting } from './signIn';

/** Whether the server calls the sign-in's challenge too old, or there is none waiting here. */
export function challengeExpired(error: unknown): boolean {
  return error instanceof NoSignInWaiting || isApiError(error, 'challenge-expired');
}

/**
 * Whether a failed second step cannot be tried again and the person has to start from the password:
 * the challenge expired, or the server refused the step as credentials (an older server, or a
 * challenge it takes no longer).
 */
export function secondStepIsOver(error: unknown, described: Described): boolean {
  return challengeExpired(error) || described.id === 'error.credentials';
}

/** The words for a passkey or key that did not answer; anything else is described as everywhere else. */
export function describeSignInError(error: unknown): Described {
  if (error instanceof NoSignInWaiting) return { id: 'password.stepExpired' };
  // Not "wrong password": the password was right, and the key can be tried again from here.
  if (error instanceof SecurityKeyRejectedError) return { id: 'password.keyRejected' };
  if (error instanceof PasskeyError) {
    return { id: error.reason === 'cancelled' ? 'signIn.passkeyCancelled' : 'signIn.passkeyUnavailable' };
  }
  return describeError(error);
}

/**
 * Like `describeSignInError`, for signing in with a passkey. A 401 there is not a wrong password:
 * the browser offered a credential that is not a sign-in passkey of any account, typically a
 * security key added as a second step. There is no password step to go back to when the attempt
 * expired: the passkey is started again.
 */
export function describePasskeySignInError(error: unknown): Described {
  if (isApiError(error, 'challenge-expired')) return { id: 'signIn.passkeyExpired' };
  if (isApiError(error) && error.status === 401) return { id: 'signIn.passkeyRejected' };
  return describeSignInError(error);
}

/** What each refusal of `POST /kem/v1/auth/sso/finish` says (crates/kemlock-api-kem/src/routes/sso.rs). */
const SSO_REFUSALS: Record<string, Described['id']> = {
  'sso-state-invalid': 'sso.lost',
  'sso-not-configured': 'sso.notConfigured',
  'sso-provider-failed': 'sso.providerFailed',
  'sso-token-refused': 'sso.tokenRefused',
  'sso-email-not-verified': 'sso.emailNotVerified',
  'sso-domain-not-verified': 'sso.domainNotVerified',
  'sso-linking-off': 'sso.linkingOff',
  'sso-no-account': 'sso.noAccount',
};

/**
 * Like `describeSignInError`, for the end of a single sign-on: each way the server refuses it has
 * words of its own, where everywhere else they would all be "Something went wrong".
 */
export function describeSsoError(error: unknown): Described {
  const id = isApiError(error) ? SSO_REFUSALS[error.slug] : undefined;
  return id ? { id } : describeSignInError(error);
}
