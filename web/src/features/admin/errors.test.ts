import { describe, expect, it } from 'vitest';
import { ApiError } from '@/api/errors';
import { describeAdminError } from './errors';

const refused = (slug: string, detail?: string) =>
  new ApiError(409, { type: `urn:kemlock:problem:${slug}`, title: slug, status: 409, detail } as never);

describe('the words of the console for a refusal', () => {
  it('give the reason the server gives in words', () => {
    expect(describeAdminError(refused('wrong-state', 'this account has no authenticator app'))).toEqual({
      id: 'admin.refused.noApp',
    });
    expect(describeAdminError(refused('not-configured', "passkeys aren't set up on this server"))).toEqual({
      id: 'admin.refused.passkeysOff',
    });
    expect(describeAdminError(refused('setting-read-only'))).toEqual({ id: 'admin.refused.readOnly' });
  });

  it('are those of every page otherwise', () => {
    expect(describeAdminError(refused('wrong-state', 'something new'))).toEqual({ id: 'error.generic' });
    expect(describeAdminError(refused('not-found'))).toEqual({ id: 'error.notFound' });
  });
});
