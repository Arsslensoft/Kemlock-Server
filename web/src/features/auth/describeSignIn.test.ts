import { describe, expect, it } from 'vitest';
import { ApiError, NetworkError } from '@/api/errors';
import { PasskeyError, SecurityKeyRejectedError } from '@/lib/passkey';
import {
  describePasskeySignInError,
  describeSignInError,
  describeSsoError,
  secondStepIsOver,
} from './describeSignIn';
import { NoSignInWaiting } from './signIn';

const unauthorized = () =>
  new ApiError(401, { type: 'urn:kemlock:problem:unauthorized', title: 'no', status: 401 });

describe('describeSignInError', () => {
  it('words a passkey that did not answer', () => {
    expect(describeSignInError(new PasskeyError('cancelled')).id).toBe('signIn.passkeyCancelled');
    expect(describeSignInError(new PasskeyError('unavailable')).id).toBe('signIn.passkeyUnavailable');
  });

  it('describes anything else as everywhere else', () => {
    expect(describeSignInError(unauthorized()).id).toBe('error.credentials');
    expect(describeSignInError(new NetworkError(new Error('offline'))).id).toBe('error.network');
  });
});

describe('describePasskeySignInError', () => {
  it('does not call a refused security key a wrong password', () => {
    expect(describeSignInError(new SecurityKeyRejectedError()).id).toBe('password.keyRejected');
  });

  it('does not call a refused passkey a wrong password', () => {
    // The browser offered a security key added as a second step: /auth/passkey/verify says 401.
    expect(describePasskeySignInError(unauthorized()).id).toBe('signIn.passkeyRejected');
  });

  it('keeps the other words', () => {
    expect(describePasskeySignInError(new PasskeyError('cancelled')).id).toBe('signIn.passkeyCancelled');
    expect(describePasskeySignInError(new NetworkError(new Error('offline'))).id).toBe('error.network');
    expect(
      describePasskeySignInError(new ApiError(500, { type: 'urn:kemlock:problem:internal', title: 'x', status: 500 })).id,
    ).toBe('error.server');
  });
});

describe('secondStepIsOver', () => {
  it('sends the person back to the password when the challenge expired or is gone', () => {
    const expired = new ApiError(400, {
      type: 'urn:kemlock:problem:challenge-expired',
      title: 'expired',
      status: 400,
    });
    expect(describeSignInError(expired).id).toBe('password.stepExpired');
    expect(secondStepIsOver(expired, describeSignInError(expired))).toBe(true);
    const gone = new NoSignInWaiting('code');
    expect(describeSignInError(gone).id).toBe('password.stepExpired');
    expect(secondStepIsOver(gone, describeSignInError(gone))).toBe(true);
  });

  it('still goes back on the 401 of an older server', () => {
    const refused = unauthorized();
    expect(secondStepIsOver(refused, describeSignInError(refused))).toBe(true);
  });

  it('stays on the step for a wrong code', () => {
    const wrong = new ApiError(401, {
      type: 'urn:kemlock:problem:code-wrong',
      title: 'The code is wrong or has expired',
      status: 401,
    });
    expect(describeSignInError(wrong).id).toBe('error.codeWrong');
    expect(secondStepIsOver(wrong, describeSignInError(wrong))).toBe(false);
  });

  it('lets a dropped connection or a missing key be tried again', () => {
    const offline = new NetworkError(new Error('offline'));
    expect(secondStepIsOver(offline, describeSignInError(offline))).toBe(false);
    const key = new SecurityKeyRejectedError();
    expect(secondStepIsOver(key, describeSignInError(key))).toBe(false);
  });
});

describe('describeSsoError', () => {
  const refused = (status: number, slug: string) =>
    new ApiError(status, { type: `urn:kemlock:problem:${slug}`, title: 'no', status });

  it('says why the server refused the sign-in', () => {
    // Authentik's default email mapping sends email_verified: false, which a server that only
    // accepts verified addresses refuses: this was "Something went wrong".
    expect(describeSsoError(refused(403, 'sso-email-not-verified')).id).toBe('sso.emailNotVerified');
    expect(describeSsoError(refused(403, 'sso-domain-not-verified')).id).toBe('sso.domainNotVerified');
    expect(describeSsoError(refused(403, 'sso-linking-off')).id).toBe('sso.linkingOff');
    expect(describeSsoError(refused(403, 'sso-no-account')).id).toBe('sso.noAccount');
    expect(describeSsoError(refused(400, 'sso-state-invalid')).id).toBe('sso.lost');
    expect(describeSsoError(refused(404, 'sso-not-configured')).id).toBe('sso.notConfigured');
    expect(describeSsoError(refused(502, 'sso-provider-failed')).id).toBe('sso.providerFailed');
    expect(describeSsoError(refused(401, 'sso-token-refused')).id).toBe('sso.tokenRefused');
  });

  it('keeps the other words', () => {
    expect(describeSsoError(unauthorized()).id).toBe('error.credentials');
    expect(describeSsoError(new NetworkError(new Error('offline'))).id).toBe('error.network');
  });
});
