import { describe, expect, it, vi } from 'vitest';
import { NO_POLICIES, createPoliciesApi } from './policies';

describe('the policies client', () => {
  it('reads a space\'s policies, and what binds the caller', async () => {
    const request = vi.fn(async () => ({ policies: NO_POLICIES }));
    const api = createPoliciesApi({ request } as never);
    await api.forSpace('s1');
    await api.mine();
    expect(request).toHaveBeenNthCalledWith(1, { method: 'GET', path: '/kem/v1/spaces/s1/policies' });
    expect(request).toHaveBeenNthCalledWith(2, { method: 'GET', path: '/kem/v1/policies' });
  });

  it('starts with every policy off', () => {
    // `noPasskeyUse` is off too: members may use shared passkeys until it is turned on.
    expect(Object.values(NO_POLICIES).filter((value) => value === true)).toEqual([]);
  });
});
