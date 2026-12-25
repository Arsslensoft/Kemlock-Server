import { describe, expect, it } from 'vitest';
import { describeError } from './errors';
import { ApiErrorFixture } from './lib.fixture';

describe('what the files route refuses', () => {
  it('says the attachment quota in the messages the item page uses too', () => {
    expect(describeError(ApiErrorFixture(403, 'storage-disabled')).id).toBe('error.storageDisabled');
    expect(describeError(ApiErrorFixture(413, 'storage-limit-reached')).id).toBe('error.storageFull');
    expect(describeError(ApiErrorFixture(413, 'storage-limit-exceeded')).id).toBe('error.storageTooBig');
  });

  it('says the largest file the server takes, rounded down', () => {
    const refused = (maxSize: number) => describeError(ApiErrorFixture(413, 'file-too-large', { maxSize }));
    expect(refused(100 * 1024 * 1024)).toEqual({ id: 'itemForm.error.fileTooLarge', values: { mb: 100 } });
    expect(refused(2_600_000).values).toEqual({ mb: 2.4 });
  });
});

describe('what an account whose email is not confirmed is told', () => {
  it('says to open the link in the mail', () => {
    expect(describeError(ApiErrorFixture(403, 'email-not-confirmed')).id).toBe('error.emailNotConfirmed');
  });
});

describe('what a member a space binds to single sign-on is told', () => {
  it('says so, not "Something went wrong"', () => {
    expect(describeError(ApiErrorFixture(403, 'sso-required')).id).toBe('error.ssoRequired');
  });
});
