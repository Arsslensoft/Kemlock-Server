import { describe, expect, it } from 'vitest';
import { ApiError } from '@/api/errors';
import { describeAccountError } from '@/features/account/errors';

describe('a change refused by a replica', () => {
  const refusal = (address: string | null) =>
    new ApiError(409, { type: 'urn:kemlock:problem:home-only', title: 'x', status: 409, home: { address } });

  // A space's screens word their failures through the account's.
  it('says only the home server can make it, and where that is', () => {
    expect(describeAccountError(refusal('https://home.example.org'))).toEqual({
      id: 'error.homeOnlyAt',
      values: { address: 'https://home.example.org' },
    });
    expect(describeAccountError(refusal(null))).toEqual({ id: 'error.homeOnly' });
  });
});
