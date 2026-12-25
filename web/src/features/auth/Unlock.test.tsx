import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import type { ReactNode } from 'react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { ApiError } from '@/api/errors';
import type { AccountKeysResponse, TokenResponse } from '@/api/types';
import { session } from '@/app/services';
import { encodeB64 } from '@/lib/b64url';
import { fakeCalls, resetFakeCrypto } from '@/test/fake-crypto';
import { renderWithIntl } from '@/test/render';
import Unlock, { Way } from './Unlock';

const mocks = vi.hoisted(() => ({
  api: {
    prelogin: vi.fn(),
    preloginInfo: vi.fn(),
    opaqueStart: vi.fn(),
    opaqueFinish: vi.fn(),
    twoFactor: vi.fn(),
    accountKeys: vi.fn(),
    request: vi.fn(),
    send: vi.fn(),
    methodsInfo: vi.fn(),
  },
  afterSignIn: vi.fn(async () => undefined),
  router: { history: { replace: vi.fn() } },
  navigate: vi.fn(),
  search: {} as { next?: string; kit?: boolean },
}));

vi.mock('@/ui/AuthPage', () => ({
  AuthPage: ({ children }: { children: ReactNode }) => <main>{children}</main>,
}));
vi.mock('@tanstack/react-router', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@tanstack/react-router')>()),
  Link: ({ children }: { children: ReactNode }) => <a href="/sign-in">{children}</a>,
  getRouteApi: () => ({ useSearch: () => mocks.search }),
  useNavigate: () => mocks.navigate,
  useRouter: () => mocks.router,
}));
vi.mock('@/app/actions', () => ({ signOut: vi.fn(async () => undefined) }));
vi.mock('@/app/services', async () => {
  const { createSession } = await import('@/app/session');
  return { api: mocks.api, session: createSession() };
});
vi.mock('./afterSignIn', () => ({
  afterSignIn: mocks.afterSignIn,
}));

const TOKENS: TokenResponse = {
  tokenType: 'DPoP',
  accessToken: 'access',
  expiresIn: 600,
  refreshToken: 'refresh',
  refreshExpiresIn: 86400,
  userId: 'user-1',
  deviceId: 'device-1',
  admin: false,
};

describe('Way', () => {
  it('is pressable once it has something to do', async () => {
    const onPress = vi.fn();
    renderWithIntl(<Way icon="device" title="Approve" hint="from a device" onPress={onPress} />);
    const button = screen.getByRole('button', { name: /Approve/ });
    expect(button).toBeEnabled();
    await userEvent.setup({ delay: null }).click(button);
    expect(onPress).toHaveBeenCalledOnce();
  });

  it('stays off with no action', () => {
    renderWithIntl(<Way icon="key" title="Kit" hint="soon" />);
    expect(screen.getByRole('button', { name: /Kit/ })).toBeDisabled();
  });
});

describe('Unlock', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mocks.search = {};
    resetFakeCrypto();
    session.signedIn({
      email: 'ada@example.co',
      userId: 'user-1',
      deviceId: 'device-1',
      admin: false,
    });
    session.passwordless.set(false);
    mocks.api.preloginInfo.mockResolvedValue({
      kdf: {
        memoryKib: 65536,
        iterations: 3,
        parallelism: 4,
        salt: encodeB64(new Uint8Array(16)),
      },
      secretKeyVersion: 1,
      opaqueEpoch: 1,
    });
    mocks.api.opaqueStart.mockResolvedValue({
      response: encodeB64(new TextEncoder().encode('server-response')),
      loginState: 'state-blob',
    });
    mocks.api.opaqueFinish.mockResolvedValue({ status: 'signed_in', tokens: TOKENS });
    mocks.api.accountKeys.mockResolvedValue({
      keyVersion: 1,
      kdf: { memoryKib: 1, iterations: 1, parallelism: 1, salt: encodeB64(new Uint8Array(16)) },
      wrappedRootKey: encodeB64(new TextEncoder().encode('wrapped-v2:user-1')),
      publicBundle: '',
      bundleSignature: '',
      sealedPrivateKeys: '',
    } satisfies AccountKeysResponse);
  });

  it('opens on the Recovery Kit when that is what the person asked for', async () => {
    mocks.search = { kit: true };
    mocks.api.request.mockResolvedValue({ email: 'ada@example.co', hasPassword: false });
    mocks.api.methodsInfo.mockResolvedValue({ methods: ['sso'], sso: { providerName: 'Example Co' } });
    renderWithIntl(<Unlock />);
    expect(await screen.findByLabelText('Piece 1')).toBeInTheDocument();
    // There is no master password to go back to, and the kit is not offered while it is on screen.
    expect(await screen.findByRole('button', { name: 'Back' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Recovery Kit/ })).not.toBeInTheDocument();
  });

  it('offers an account with no password its single sign-on instead of a password', async () => {
    mocks.api.request.mockResolvedValueOnce({ email: 'ada@example.co', hasPassword: false });
    mocks.api.methodsInfo.mockResolvedValueOnce({ methods: ['sso'], sso: { providerName: 'Example Co' } });
    renderWithIntl(<Unlock />);
    expect(await screen.findByRole('button', { name: 'Sign in with Example Co' })).toBeInTheDocument();
    expect(screen.queryByLabelText('Master password', { selector: 'input' })).not.toBeInTheDocument();
    // Nothing opens on its own: the screen is there so that somebody signs in again.
    expect(session.getState().status).toBe('locked');
  });

  it('asks for no password of an account the tab knows has none, though the profile can’t be read', async () => {
    session.passwordless.set(true);
    mocks.api.request.mockRejectedValue(new Error('offline'));
    mocks.api.methodsInfo.mockResolvedValue({ methods: ['sso'], sso: { providerName: 'Example Co' } });
    renderWithIntl(<Unlock />);
    expect(screen.queryByLabelText('Master password', { selector: 'input' })).not.toBeInTheDocument();
    expect(await screen.findByRole('button', { name: 'Sign in with Example Co' })).toBeInTheDocument();
    mocks.api.request.mockReset();
  });

  it('says a wrong password is that, with no word of an address or a code', async () => {
    const { secretKeyVersion: _none, ...plain } = await mocks.api.preloginInfo();
    mocks.api.preloginInfo.mockResolvedValue(plain);
    mocks.api.opaqueFinish.mockRejectedValue(refused('unauthorized'));
    const user = userEvent.setup({ delay: null });
    renderWithIntl(<Unlock />);
    await user.type(await screen.findByLabelText('Master password', { selector: 'input' }), 'not this one');
    await user.click(screen.getByRole('button', { name: 'Open the vault' }));
    expect(await screen.findByRole('alert')).toHaveTextContent("That isn't your master password.");
  });

  it('still opens the same account after the server refused the read that follows the password', async () => {
    const { secretKeyVersion: _none, ...plain } = await mocks.api.preloginInfo();
    mocks.api.preloginInfo.mockResolvedValue(plain);
    const keys = await mocks.api.accountKeys();
    mocks.api.accountKeys
      .mockRejectedValueOnce(new ApiError(429, { type: 'urn:kemlock:problem:rate-limited', title: 'slow down', status: 429 }))
      .mockResolvedValue({ ...keys, wrappedRootKey: encodeB64(new TextEncoder().encode('wrapped:user-1')) });
    const user = userEvent.setup({ delay: null });
    renderWithIntl(<Unlock />);
    await user.type(await screen.findByLabelText('Master password', { selector: 'input' }), 'correct horse battery');
    await user.click(screen.getByRole('button', { name: 'Open the vault' }));
    expect(await screen.findByRole('alert')).toBeInTheDocument();
    expect(session.getState().status).toBe('signed-out');
    expect(screen.getByText(/signed in as ada@example\.co/)).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Open the vault' }));
    await vi.waitFor(() => expect(mocks.afterSignIn).toHaveBeenCalledOnce());
    expect(mocks.api.opaqueStart).toHaveBeenLastCalledWith(expect.objectContaining({ email: 'ada@example.co' }));
  });

  async function toTheCode() {
    const { secretKeyVersion: _none, ...plain } = await mocks.api.preloginInfo();
    mocks.api.preloginInfo.mockResolvedValue(plain);
    // An account without a Secret Key has its root key wrapped without one
    const keys = await mocks.api.accountKeys();
    mocks.api.accountKeys.mockResolvedValue({ ...keys, wrappedRootKey: encodeB64(new TextEncoder().encode('wrapped:user-1')) });
    mocks.api.opaqueFinish.mockResolvedValue({ status: 'two_factor_required', challenge: 'chal', methods: ['totp'] });
    const user = userEvent.setup({ delay: null });
    renderWithIntl(<Unlock />);
    await user.type(screen.getByLabelText('Master password', { selector: 'input' }), 'correct horse battery');
    await user.click(screen.getByRole('button', { name: 'Open the vault' }));
    await user.type(await screen.findByLabelText('Code from your authenticator app'), '000000');
    return user;
  }

  const refused = (slug: string) =>
    new ApiError(401, { type: `urn:kemlock:problem:${slug}`, title: 'refused', status: 401 });

  it('stays on the second step after a wrong code, and takes the next one', async () => {
    mocks.api.twoFactor.mockRejectedValueOnce(refused('code-wrong')).mockResolvedValueOnce(TOKENS);
    const user = await toTheCode();
    await user.click(screen.getByRole('button', { name: 'Open the vault' }));
    expect(await screen.findByText(/^That code is wrong/)).toBeInTheDocument();
    const code = screen.getByLabelText('Code from your authenticator app');
    await user.clear(code);
    await user.type(code, '123456');
    await user.click(screen.getByRole('button', { name: 'Open the vault' }));
    await vi.waitFor(() => expect(mocks.afterSignIn).toHaveBeenCalledOnce());
    expect(mocks.api.twoFactor).toHaveBeenLastCalledWith({ challenge: 'chal', method: 'totp', code: '123456' });
    expect(mocks.api.opaqueStart).toHaveBeenCalledOnce();
  });

  it('starts again from the password on an older server’s plain 401', async () => {
    mocks.api.twoFactor.mockRejectedValueOnce(refused('unauthorized'));
    const user = await toTheCode();
    await user.click(screen.getByRole('button', { name: 'Open the vault' }));
    expect(await screen.findByLabelText('Master password', { selector: 'input' })).toBeInTheDocument();
    expect(screen.getByText(/The email or password is wrong/)).toBeInTheDocument();
    expect(screen.queryByLabelText('Code from your authenticator app')).not.toBeInTheDocument();
  });

  it('asks for the Secret Key and unlocks a locked 2SKD account', async () => {
    const user = userEvent.setup({ delay: null });
    renderWithIntl(<Unlock />);

    expect(screen.queryByLabelText('Secret Key')).not.toBeInTheDocument();

    await user.type(screen.getByLabelText('Master password', { selector: 'input' }), 'correct horse battery');
    await user.click(screen.getByRole('button', { name: 'Open the vault' }));

    const secretKeyInput = await screen.findByLabelText('Secret Key');
    expect(secretKeyInput).toBeInTheDocument();
    expect(screen.getByText(/Secret Key beside its master password/)).toBeInTheDocument();
    expect(mocks.afterSignIn).not.toHaveBeenCalled();

    await user.type(secretKeyInput, 'KL1-000000-000000-000000-000000-00000');
    await user.click(screen.getByRole('button', { name: 'Open the vault' }));

    await vi.waitFor(() => expect(mocks.afterSignIn).toHaveBeenCalledOnce());
    expect(fakeCalls).toContain('derive2skdAuthSecret');
    expect(fakeCalls).toContain('unlockV2');
    expect(session.getState()).toMatchObject({ status: 'unlocked', userId: 'user-1' });
  });
});
