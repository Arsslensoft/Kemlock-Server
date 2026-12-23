// The first master password of an account that has none (POST /kem/v1/account/password/first).
import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { ApiError } from '@/api/errors';
import { decodeB64, encodeB64, fromUtf8, utf8 } from '@/lib/b64url';
import { renderWithIntl } from '@/test/render';
import { FirstPasswordCard, type FirstPasswordCardProps } from './FirstPasswordCard';
import { type FirstPasswordDeps, setFirstPassword } from './profileModel';
import { describeFirstPasswordError } from './useFirstPassword';

vi.mock('@/app/services', () => ({ api: {}, session: {} }));
vi.mock('@/crypto-port', () => ({ vaultCrypto: {} }));

const PROOF = { webauthn: { id: 'key-1' } } as never;

function card(over: Partial<FirstPasswordCardProps> = {}) {
  const props: FirstPasswordCardProps = {
    done: false,
    hasKey: true,
    usesSecretKey: false,
    email: 'ada@example.org',
    keyProof: vi.fn(async () => PROOF),
    busy: false,
    set: vi.fn(async () => true),
    ...over,
  };
  renderWithIntl(<FirstPasswordCard {...props} />);
  return props;
}

describe('the first master password', () => {
  it('is registered on its own routes and sent with the key answer', async () => {
    const api = {
      firstPasswordStart: vi.fn(async () => ({ response: encodeB64(utf8('reg-response')), ticket: 'ticket-1' })),
      firstPassword: vi.fn(async () => undefined),
      credentialsStart: vi.fn(),
    };
    const crypto = {
      masterKey: vi.fn(async (password: string) => utf8(`mk:${password}`)),
      opaqueRegisterStart: vi.fn(async () => ({ request: utf8('reg-request'), state: 'reg-state' })),
      opaqueRegisterFinish: vi.fn(async () => ({ upload: utf8('upload'), exportKey: utf8('export') })),
      rewrapRoot: vi.fn(async () => utf8('wrap')),
      release: vi.fn(async () => undefined),
    };
    const deps = { api, crypto, randomBytes: () => new Uint8Array(16) } as unknown as FirstPasswordDeps;

    await setFirstPassword(deps, { password: 'a long enough phrase', proof: PROOF });

    expect(api.firstPasswordStart).toHaveBeenCalled();
    expect(api.credentialsStart).not.toHaveBeenCalled();
    const [[sent]] = api.firstPassword.mock.calls as unknown as [[Record<string, unknown>]];
    expect(Object.keys(sent).sort()).toEqual(['kdf', 'proof', 'ticket', 'upload', 'wrappedRootKey']);
    expect(sent['ticket']).toBe('ticket-1');
    expect(sent['proof']).toBe(PROOF);
    expect(fromUtf8(decodeB64(sent['wrappedRootKey'] as string))).toBe('wrap');
  });

  it('is sent only once typed twice, with an answer of the key', async () => {
    const props = card();
    const user = userEvent.setup();
    await user.click(screen.getByRole('button', { name: 'Set a master password' }));
    await user.type(screen.getByLabelText('New master password'), 'a long enough phrase');
    await user.type(screen.getByLabelText('Type it again'), 'a long enough phrasX');
    const confirm = screen.getByRole('button', { name: 'Set the password' });
    expect(confirm).toBeDisabled();
    await user.click(screen.getByRole('button', { name: 'Use your key' }));
    await user.click(confirm);
    expect(props.set).not.toHaveBeenCalled();
    expect(screen.getByRole('alert')).toHaveTextContent("The two passwords don't match.");
    await user.clear(screen.getByLabelText('Type it again'));
    await user.type(screen.getByLabelText('Type it again'), 'a long enough phrase');
    await user.click(confirm);
    expect(props.set).toHaveBeenCalledWith('a long enough phrase', PROOF, undefined);
  });

  it('takes a Secret Key only once it is said to be of this account\'s Emergency Kit', async () => {
    const props = card({ usesSecretKey: true });
    const user = userEvent.setup();
    await user.click(screen.getByRole('button', { name: 'Set a master password' }));
    await user.type(screen.getByLabelText('New master password'), 'a long enough phrase');
    await user.type(screen.getByLabelText('Type it again'), 'a long enough phrase');
    await user.type(screen.getByLabelText('Secret Key'), 'KL2-AAAAA');
    await user.click(screen.getByRole('button', { name: 'Use your key' }));
    expect(screen.getByText(/becomes the Secret Key of ada@example.org/)).toBeInTheDocument();
    const confirm = screen.getByRole('button', { name: 'Set the password' });
    expect(confirm).toBeDisabled();
    await user.click(screen.getByLabelText('I took it from the Emergency Kit of ada@example.org'));
    await user.click(confirm);
    expect(props.set).toHaveBeenCalledWith('a long enough phrase', PROOF, 'KL2-AAAAA');
  });

  it('asks for a key to be added first when the account has none', () => {
    card({ hasKey: false });
    expect(screen.getByText(/Add a passkey or security key first/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Set a master password' })).not.toBeInTheDocument();
  });

  it('says so where the server does not give this account one', () => {
    const refused = new ApiError(403, { type: 'urn:kemlock:problem:no-password', title: 'x', status: 403 } as never);
    expect(describeFirstPasswordError(refused)).toEqual({ id: 'security.firstPassword.refused' });
  });
});
