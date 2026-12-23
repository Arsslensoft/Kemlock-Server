import { beforeEach, describe, expect, it, vi } from 'vitest';
import { stepUpWithPassword } from './stepUpPassword';

const mocks = vi.hoisted(() => ({ reauthenticate: vi.fn(), state: vi.fn() }));

vi.mock('@/app/services', () => ({
  api: { prelogin: vi.fn(), preloginInfo: vi.fn() },
  session: { getState: mocks.state },
  vaultCrypto: {},
}));
vi.mock('@/features/account/reauth', () => ({ reauthenticate: mocks.reauthenticate }));

describe('the step-up by master password', () => {
  const admin = {
    stepUpPasswordStart: vi.fn(async () => ({ response: 'R', loginState: 'S' })),
    stepUpPasswordFinish: vi.fn(async () => ({ token: 'G', expiresAt: 1 })),
  };

  beforeEach(() => {
    vi.clearAllMocks();
    mocks.state.mockReturnValue({ email: 'ada@example.com' });
  });

  it('runs the login against the step-up routes, never the sign-in ones', async () => {
    mocks.reauthenticate.mockImplementation(async (deps) => {
      await deps.api.opaqueStart({ email: 'ada@example.com', request: 'Q' });
      return { loginState: 'S', finalization: 'F' };
    });
    await expect(stepUpWithPassword(admin, 'pw')).resolves.toEqual({ token: 'G', expiresAt: 1 });
    expect(admin.stepUpPasswordStart).toHaveBeenCalledWith('Q');
    expect(admin.stepUpPasswordFinish).toHaveBeenCalledWith('S', 'F');
  });

  it('asks the server for nothing when nobody is signed in', async () => {
    mocks.state.mockReturnValue({ email: null });
    await expect(stepUpWithPassword(admin, 'pw')).rejects.toMatchObject({ name: 'CredentialsError' });
    expect(mocks.reauthenticate).not.toHaveBeenCalled();
  });
});
