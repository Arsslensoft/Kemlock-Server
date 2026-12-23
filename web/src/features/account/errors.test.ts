import { describe, expect, it } from 'vitest';
import { ApiError } from '@/api/errors';
import { describeAccountError, describeKitError } from './errors';

const refused = (slug: string) =>
  new ApiError(409, { type: `urn:kemlock:problem:${slug}`, title: slug, status: 409 } as never);

describe('the words for a refused account change', () => {
  it('has its own for the last way in and for a stale change of address', () => {
    expect(describeAccountError(refused('last-way-in'))).toEqual({ id: 'security.passkeys.lastWayIn' });
    expect(describeAccountError(refused('email-change-stale'))).toEqual({ id: 'confirmEmail.stale' });
  });

  it('says what the Recovery Kit keeps open, not what a passkey does', () => {
    expect(describeKitError(refused('last-way-in'))).toEqual({ id: 'security.kit.lastWayIn' });
    expect(describeKitError(refused('email-change-stale'))).toEqual({ id: 'confirmEmail.stale' });
  });
});
