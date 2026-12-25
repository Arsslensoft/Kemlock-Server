import { describe, expect, it } from 'vitest';
import { ApiError } from '@/api/errors';
import { KeyProofError, describeAccountError, describeKitError } from './errors';

const refused = (slug: string) =>
  new ApiError(409, { type: `urn:kemlock:problem:${slug}`, title: slug, status: 409 } as never);

describe('the words for a refused account change', () => {
  it('has its own for the last way in and for a stale change of address', () => {
    expect(describeAccountError(refused('last-way-in'))).toEqual({ id: 'security.passkeys.lastWayIn' });
    expect(describeAccountError(refused('email-change-stale'))).toEqual({ id: 'confirmEmail.stale' });
  });

  it('names the rule that keeps someone from joining a space', () => {
    expect(describeAccountError(refused('policy-two-step-required'))).toEqual({ id: 'space.error.twoStep' });
    expect(describeAccountError(refused('policy-single-space'))).toEqual({ id: 'space.error.singleSpace' });
    expect(describeAccountError(refused('policy-other-space-single'))).toEqual({
      id: 'space.error.otherSpaceSingle',
    });
  });

  it('says what the Recovery Kit keeps open, not what a passkey does', () => {
    expect(describeKitError(refused('last-way-in'))).toEqual({ id: 'security.kit.lastWayIn' });
    expect(describeKitError(refused('email-change-stale'))).toEqual({ id: 'confirmEmail.stale' });
  });
});

describe('a refused proof of a second step', () => {
  const invalid = (detail: string) =>
    new ApiError(400, { type: 'urn:kemlock:problem:invalid-request', title: 'x', status: 400, detail } as never);

  it('says the code is wrong, and when one was asked for too soon', () => {
    expect(describeAccountError(invalid('the code is wrong or has run out: ask for another'))).toEqual({
      id: 'profile.error.proof',
    });
    expect(describeAccountError(invalid('a code was sent a moment ago: wait 30 seconds before asking for another'))).toEqual({
      id: 'security.proof.wait',
    });
    expect(describeAccountError(invalid("the security key's answer wasn't accepted"))).toEqual({
      id: 'security.proof.keyNotUsed',
    });
    expect(describeAccountError(new KeyProofError())).toEqual({ id: 'security.proof.keyNotUsed' });
  });
});
