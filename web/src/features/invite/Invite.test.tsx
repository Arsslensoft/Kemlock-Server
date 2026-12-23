// The page an invitation link opens: it registers with the link's token and signs the account in.
import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import type { ReactNode } from 'react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { ApiError } from '@/api/errors';
import { renderWithIntl } from '@/test/render';
import Invite, { SignUp } from './Invite';
import { forgetInviteToken, heldInviteToken, takeInviteToken } from './token';

const mocks = vi.hoisted(() => ({
  session: { status: 'signed-out', email: null as string | null },
  register: vi.fn(),
  start: vi.fn(),
  release: vi.fn(async () => undefined),
  otherTab: vi.fn(async () => false),
}));

vi.mock('@/app/services', () => ({
  api: {},
  session: { getState: () => mocks.session, currentTab: () => undefined },
}));
vi.mock('@/app/tabKey', () => ({ anotherTabSignedIn: mocks.otherTab }));
vi.mock('@/api/passkeys', () => ({ createSecurityKeyStepApi: () => ({}) }));
vi.mock('@/crypto-port', () => ({ vaultCrypto: { release: mocks.release } }));
vi.mock('@/features/setup/registerAccount', () => ({ registerAccount: mocks.register }));
vi.mock('@/features/auth/signIn', () => ({
  createSignIn: () => ({ start: mocks.start, abandon: vi.fn() }),
}));
vi.mock('@/lib/useStrength', () => ({ useStrength: () => 3 }));
vi.mock('@/ui/AuthPage', () => ({ AuthPage: ({ children }: { children: ReactNode }) => <main>{children}</main> }));
vi.mock('@tanstack/react-router', () => ({
  Link: ({ to, children }: { to: string; children: ReactNode }) => <a href={to}>{children}</a>,
}));

const REGISTERED = {
  userId: 'u1',
  admin: false,
  masterKey: new Uint8Array([1]),
  wrappedRootKey: new Uint8Array([2]),
  sealedPrivateKeys: new Uint8Array([3]),
  emailConfirmationRequired: false,
};

function open(token: string | null = 'tok_1') {
  window.history.replaceState(null, '', token ? `/invite?token=${token}` : '/invite');
  takeInviteToken();
  renderWithIntl(<Invite />);
}

async function fill() {
  const user = userEvent.setup({ delay: null });
  await user.type(screen.getByLabelText('The address your invitation was sent to'), 'ada@example.co');
  await user.type(screen.getByLabelText('Master password', { selector: 'input' }), 'correct horse battery');
  await user.type(screen.getByLabelText('Type it again', { selector: 'input' }), 'correct horse battery');
  await user.click(screen.getByRole('button', { name: 'Make my account' }));
}

beforeEach(() => {
  vi.clearAllMocks();
  forgetInviteToken();
  mocks.session.status = 'signed-out';
  mocks.session.email = null;
  mocks.register.mockResolvedValue(REGISTERED);
  mocks.start.mockResolvedValue({ status: 'signed-in', admin: false });
});

describe('the invitation page', () => {
  it('makes the account with the token, signs in and offers what a new account needs', async () => {
    open();
    expect(window.location.search).toBe('');
    await fill();
    expect(await screen.findByRole('heading', { name: 'Your account is ready' })).toBeInTheDocument();
    expect(mocks.register).toHaveBeenCalledWith(expect.anything(), {
      email: 'ada@example.co',
      name: '',
      password: 'correct horse battery',
      inviteToken: 'tok_1',
    });
    expect(mocks.start).toHaveBeenCalledWith(
      'ada@example.co',
      REGISTERED.masterKey,
      REGISTERED.wrappedRootKey,
      REGISTERED.sealedPrivateKeys,
    );
    expect(screen.getByRole('link', { name: 'Set them up' })).toHaveAttribute('href', '/security');
    expect(screen.getByRole('link', { name: 'Open my vault' })).toHaveAttribute('href', '/vault');
    expect(heldInviteToken()).toBeUndefined();
  });

  it('keeps the form and the token when the server refuses, to try another address', async () => {
    mocks.register.mockRejectedValue(
      new ApiError(403, { type: 'urn:kemlock:problem:forbidden', title: 'x', status: 403 }),
    );
    open();
    await fill();
    expect(await screen.findByRole('alert')).toHaveTextContent("didn't accept this invitation");
    expect(screen.getByRole('button', { name: 'Make my account' })).toBeEnabled();
    expect(heldInviteToken()).toBe('tok_1');
    expect(mocks.start).not.toHaveBeenCalled();
  });

  it('says when the address already has an account', async () => {
    mocks.register.mockRejectedValue(
      new ApiError(409, { type: 'urn:kemlock:problem:already-exists', title: 'x', status: 409 }),
    );
    open();
    await fill();
    expect(await screen.findByRole('alert')).toHaveTextContent('There is already an account for this address');
  });

  it('signs nothing in while the address waits to be confirmed', async () => {
    mocks.register.mockResolvedValue({ ...REGISTERED, masterKey: new Uint8Array([1]), emailConfirmationRequired: true });
    open();
    await fill();
    expect(await screen.findByText(/Open the link mailed to ada@example\.co/)).toBeInTheDocument();
    expect(mocks.start).not.toHaveBeenCalled();
    expect(mocks.release).toHaveBeenCalled();
  });

  it('says the account is made when only the sign-in failed', async () => {
    mocks.start.mockRejectedValue(new ApiError(403, { type: 'urn:kemlock:problem:web-vault-disabled', title: 'x', status: 403 }));
    open();
    await fill();
    expect(await screen.findByText('Your account is made. Sign in to open it.')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Sign in' })).toHaveAttribute('href', '/sign-in');
  });

  it('asks for the link again when there is no token', () => {
    open(null);
    expect(screen.getByText(/This page needs the link from your invitation/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Make my account' })).not.toBeInTheDocument();
  });

  it('leaves a session of this tab as it is', () => {
    mocks.session.status = 'unlocked';
    mocks.session.email = 'sam@example.co';
    open();
    expect(screen.getByText(/This tab is signed in as sam@example\.co/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Make my account' })).not.toBeInTheDocument();
  });

  it('says that another tab is signed in, and stays usable', async () => {
    mocks.otherTab.mockResolvedValueOnce(true);
    open();
    expect(await screen.findByText(/Another tab of this browser is signed in/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Make my account' })).toBeInTheDocument();
  });
});

describe('the sign-up page', () => {
  async function signUp() {
    renderWithIntl(<SignUp />);
    const user = userEvent.setup({ delay: null });
    await user.type(screen.getByLabelText('Email'), 'ada@example.co');
    await user.type(screen.getByLabelText('Master password', { selector: 'input' }), 'correct horse battery');
    await user.type(screen.getByLabelText('Type it again', { selector: 'input' }), 'correct horse battery');
    await user.click(screen.getByRole('button', { name: 'Make my account' }));
  }

  const refusal = (type: string, status: number) =>
    new ApiError(status, { type: `urn:kemlock:problem:${type}`, title: type, status });

  it('makes an account with no invitation token, and keeps nothing in the browser', async () => {
    localStorage.clear();
    sessionStorage.clear();
    await signUp();
    expect(await screen.findByRole('heading', { name: 'Your account is ready' })).toBeInTheDocument();
    expect(mocks.register.mock.calls[0]?.[1]).not.toHaveProperty('inviteToken');
    expect(localStorage.length + sessionStorage.length).toBe(0);
  });

  it('says a taken address has an account, and signs nothing in', async () => {
    mocks.register.mockRejectedValue(refusal('already-exists', 409));
    await signUp();
    expect(await screen.findByText(/already an account for this address/)).toBeInTheDocument();
    expect(mocks.start).not.toHaveBeenCalled();
  });

  it('points at the administrator when the server takes no such account', async () => {
    mocks.register.mockRejectedValue(refusal('forbidden', 403));
    await signUp();
    expect(await screen.findByText(/Ask your administrator for an invitation/)).toBeInTheDocument();
  });

  it('keeps no key while the address waits to be confirmed', async () => {
    mocks.register.mockResolvedValue({ ...REGISTERED, masterKey: new Uint8Array([9]), emailConfirmationRequired: true });
    await signUp();
    expect(await screen.findByText(/Open the link mailed to ada@example.co/)).toBeInTheDocument();
    expect(mocks.release).toHaveBeenCalled();
    expect(mocks.start).not.toHaveBeenCalled();
  });

  it('leaves a signed-in tab as it is, without speaking of an invitation', () => {
    mocks.session.status = 'unlocked';
    mocks.session.email = 'sam@example.co';
    renderWithIntl(<SignUp />);
    expect(screen.getByText(/sign out first, or open this page in a private window/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Make my account' })).not.toBeInTheDocument();
  });

  it('says another tab is signed in and stays so', async () => {
    mocks.otherTab.mockResolvedValueOnce(true);
    renderWithIntl(<SignUp />);
    expect(await screen.findByText(/Another tab of this browser is signed in/)).toBeInTheDocument();
  });
});
