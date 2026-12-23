// `sign-in-again` outside the first passkey says what was being done, not "add it".
import { describe, expect, it, vi } from 'vitest';
import { ApiError } from '@/api/errors';
import { describeDeleteError } from './useDeleteAccount';
import { describeSignedWritesError } from './useSignedWrites';

vi.mock('@/app/services', () => ({ api: {}, session: {}, queryClient: {} }));
vi.mock('@/app/actions', () => ({ signOut: vi.fn() }));
vi.mock('@/crypto-port', () => ({ vaultCrypto: {} }));

const stale = new ApiError(403, { type: 'urn:kemlock:problem:sign-in-again', title: 'x', status: 403 } as never);

describe('a sign-in that is too old', () => {
  it('is said in the words of what was being done', () => {
    expect(describeDeleteError(stale)).toEqual({ id: 'security.delete.signInAgain' });
    expect(describeSignedWritesError(stale)).toEqual({ id: 'security.signed.signInAgain' });
  });
});
