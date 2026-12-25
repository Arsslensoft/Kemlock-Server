import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { renderWithIntl } from '@/test/render';
import { RotateKeysCard, type RotateKeysProps } from './RotateKeysCard';

const PIECES = [1, 2, 3].map((n) => `BMCKIT1-NEWKIT22-23${n}-${'ABCD'.repeat(13)}-WXYZ`);

function card(over: Partial<RotateKeysProps> = {}) {
  const props: RotateKeysProps = {
    impact: { contacts: [], passkeys: 0, emergency: 0, asContact: 0, recovery: 0, hasKit: false, hasPassword: true },
    blocked: null,
    twoStep: false,
    busy: false,
    progress: null,
    done: null,
    actions: {
      start: vi.fn(async () => true),
      askProof: vi.fn(async () => true),
      readdPasskey: vi.fn(async () => true),
      dismiss: vi.fn(),
    },
    ...over,
  };
  renderWithIntl(<RotateKeysCard {...props} />);
  return props;
}

describe('RotateKeysCard', () => {
  it('explains what happens before it asks for anything', async () => {
    card({ impact: { contacts: [], passkeys: 2, emergency: 1, asContact: 2, recovery: 0, hasKit: true, hasPassword: true } });
    await userEvent.click(screen.getByRole('button', { name: 'Rotate keys' }));
    expect(screen.getByText(/deletes every copy of the old account key/)).toBeTruthy();
    expect(screen.getByText(/Every other device is signed out/)).toBeTruthy();
    expect(screen.getByText(/2 passkeys stop opening the vault/)).toBeTruthy();
    expect(screen.getByText(/1 emergency contact is kept only if you compare/)).toBeTruthy();
    expect(screen.getByText(/keep their own keys/)).toBeTruthy();
    expect(screen.getByText(/2 people named you as their emergency contact/)).toBeTruthy();
    expect(screen.getByLabelText(/Replace my Recovery Kit/)).toBeTruthy();
  });

  it('sends the password and the choice of a new kit, and closes when it is installed', async () => {
    const props = card();
    await userEvent.click(screen.getByRole('button', { name: 'Rotate keys' }));
    await userEvent.type(screen.getByLabelText('Master password'), 'correct horse');
    await userEvent.click(screen.getByLabelText(/Make a new Recovery Kit/));
    await userEvent.click(screen.getByRole('button', { name: 'Rotate keys now' }));
    expect(props.actions.start).toHaveBeenCalledWith({ password: 'correct horse', makeKit: false, emergencyKeep: {} });
    expect(screen.queryByLabelText('Master password')).toBeNull();
  });

  it('keeps the form open when the rotation failed, so the password can be fixed', async () => {
    const props = card({
      actions: {
        start: vi.fn(async () => false),
        askProof: vi.fn(async () => true),
        readdPasskey: vi.fn(async () => true),
        dismiss: vi.fn(),
      },
    });
    await userEvent.click(screen.getByRole('button', { name: 'Rotate keys' }));
    await userEvent.type(screen.getByLabelText('Master password'), 'wrong');
    await userEvent.click(screen.getByRole('button', { name: 'Rotate keys now' }));
    expect(props.actions.start).toHaveBeenCalled();
    expect(screen.getByLabelText('Master password')).toBeTruthy();
  });

  it('shows a contact that can not be verified, and does not let it be kept', async () => {
    card({
      impact: {
        contacts: [{ id: 'g1', email: 'theo@example.org', bundle: null, fingerprint: null }],
        passkeys: 0,
        emergency: 1,
        asContact: 0,
        recovery: 0,
        hasKit: false,
        hasPassword: true,
      },
    });
    await userEvent.click(screen.getByRole('button', { name: 'Rotate keys' }));
    expect(screen.getByRole('checkbox', { name: /theo@example.org can't be verified/ })).toBeDisabled();
  });

  it('keeps a contact only when their fingerprint was compared, and sends that very bundle', async () => {
    const contacts = [
      { id: 'g1', email: 'ann@example.org', bundle: 'QUJD', fingerprint: '11111 22222' },
      { id: 'g2', email: 'bo@example.org', bundle: 'REVG', fingerprint: '33333 44444' },
    ];
    const props = card({
      impact: { contacts, passkeys: 0, emergency: 2, asContact: 0, recovery: 0, hasKit: false, hasPassword: true },
    });
    await userEvent.click(screen.getByRole('button', { name: 'Rotate keys' }));
    expect(screen.getByTestId('contact-fingerprint-g1').textContent).toBe('11111 22222');
    await userEvent.type(screen.getByLabelText('Master password'), 'pw');
    await userEvent.click(screen.getByLabelText(/Keep ann@example.org/));
    await userEvent.click(screen.getByRole('button', { name: 'Rotate keys now' }));
    expect(props.actions.start).toHaveBeenCalledWith({
      password: 'pw',
      makeKit: true,
      emergencyKeep: { g1: 'QUJD' },
    });
  });

  it('cannot start without the password', async () => {
    card();
    await userEvent.click(screen.getByRole('button', { name: 'Rotate keys' }));
    expect(screen.getByRole('button', { name: 'Rotate keys now' }).hasAttribute('disabled')).toBe(true);
  });

  it('says why an account in a space is not rotated here, and offers nothing', () => {
    card({ blocked: 'spaces' });
    expect(screen.getByText(/Klavidor can't do that yet/)).toBeTruthy();
    expect(screen.queryByRole('button', { name: 'Rotate keys' })).toBeNull();
  });

  it('shows progress while it works', async () => {
    card({ progress: { phase: 'items', done: 3, total: 10 } });
    await userEvent.click(screen.getByRole('button', { name: 'Rotate keys' }));
    expect(screen.getByRole('status').textContent).toContain('3 of 10');
  });

  it('shows the new Recovery Kit once, and what was removed', async () => {
    const props = card({
      done: {
        fingerprint: '11111 22222',
        kit: { kitId: 'NEWKIT22', pieces: PIECES },
        removed: { passkeys: [{ id: 'p1', credentialId: 'Y3JlZA' }], emergency: 0, recovery: 0 },
        passkeys: [{ id: 'p1', name: 'Work laptop' }],
      },
    });
    expect(screen.getByTestId('rotated')).toBeTruthy();
    expect(screen.getByText(/11111 22222/)).toBeTruthy();
    expect(screen.getByText(/1 passkey that opened the vault/)).toBeTruthy();
    expect(screen.getByTestId('rotated-kit-piece-2')).toBeTruthy();
    // The account has a master password, so storing the unlock asks it again.
    const back = screen.getByRole('button', { name: 'Add the unlock of Work laptop back' });
    expect(back).toBeDisabled();
    await userEvent.type(screen.getByLabelText('Your master password, to prove it is you'), 'correct horse');
    await userEvent.click(back);
    expect(props.actions.readdPasskey).toHaveBeenCalledWith('p1', { masterPassword: 'correct horse' });
    expect(await screen.findByText('Opens the vault')).toBeTruthy();
    await userEvent.click(screen.getByRole('button', { name: 'I have saved it' }));
    expect(props.actions.dismiss).toHaveBeenCalled();
  });

  it('asks a code of the second step, not the password, to add an unlock back where one is on', async () => {
    const props = card({
      twoStep: true,
      done: {
        fingerprint: '11111 22222',
        kit: null,
        removed: { passkeys: [{ id: 'p1', credentialId: 'Y3JlZA' }], emergency: 0, recovery: 0 },
        passkeys: [{ id: 'p1', name: 'Work laptop' }],
      },
    });
    expect(screen.queryByLabelText('Your master password, to prove it is you')).not.toBeInTheDocument();
    await userEvent.type(screen.getByLabelText('The code from the email'), '731904');
    await userEvent.click(screen.getByRole('button', { name: 'Add the unlock of Work laptop back' }));
    expect(props.actions.readdPasskey).toHaveBeenCalledWith('p1', '731904');
  });

  it('asks for no proof to add an unlock back where the account has no password and no second step', async () => {
    const props = card({
      impact: { contacts: [], passkeys: 1, emergency: 0, asContact: 0, recovery: 0, hasKit: false, hasPassword: false },
      done: {
        fingerprint: '11111 22222',
        kit: null,
        removed: { passkeys: [{ id: 'p1', credentialId: 'Y3JlZA' }], emergency: 0, recovery: 0 },
        passkeys: [{ id: 'p1', name: 'Work laptop' }],
      },
    });
    await userEvent.click(screen.getByRole('button', { name: 'Add the unlock of Work laptop back' }));
    expect(props.actions.readdPasskey).toHaveBeenCalledWith('p1', undefined);
  });

  it('asks for the second step beside the password when one is on', async () => {
    const props = card({ twoStep: true });
    await userEvent.click(screen.getByRole('button', { name: 'Rotate keys' }));
    expect(props.actions.askProof).toHaveBeenCalled();
  });
});

describe('RotateKeysCard with a new Recovery Kit', () => {
  it('asks for the second step on the kit\'s screen, not before it', async () => {
    const confirmKit = vi.fn(() => true);
    const start = vi.fn(async () => false);
    const actions = { start, confirmKit, askProof: vi.fn(async () => true), readdPasskey: vi.fn(async () => true), dismiss: vi.fn() };
    card({ twoStep: true, actions, confirming: { pieces: PIECES, askProof: true } });
    await userEvent.click(screen.getByRole('button', { name: 'Rotate keys' }));
    expect(actions.askProof).not.toHaveBeenCalled();
    expect(screen.getByText(/asked to prove it is you/)).toBeTruthy();
    const [, onKit] = screen.getAllByRole('button', { name: 'Rotate keys now' });
    // Pasted: typed, its eighty keys drew the card eighty times, which alone neared the time limit
    // on a loaded machine.
    await userEvent.click(screen.getByLabelText('Type any one piece to show you kept it'));
    await userEvent.paste(PIECES[0] as string);
    expect(onKit?.hasAttribute('disabled')).toBe(true);
    await userEvent.type(screen.getByLabelText('The code from the email'), '123456');
    await userEvent.click(onKit as HTMLElement);
    expect(confirmKit).toHaveBeenCalledWith(PIECES[0], '123456');
  });

  it('says to throw the new pieces away when the rotation ended without them', () => {
    card({ kitUnused: true });
    expect(screen.getByText(/open nothing: throw them away/)).toBeTruthy();
  });
});

describe('RotateKeysCard for an account with no password', () => {
  const noPassword = { contacts: [], passkeys: 0, emergency: 0, asContact: 0, recovery: 0, hasKit: false, hasPassword: false };

  it('asks for no password, makes a new kit whatever is ticked, and needs a passkey to be touched', async () => {
    const keyProof = vi.fn(async () => ({ webauthn: { id: 'AAAA' } }));
    const props = card({ impact: noPassword, keyProof: keyProof as never });
    await userEvent.click(screen.getByRole('button', { name: 'Rotate keys' }));
    expect(screen.queryByLabelText('Master password')).toBeNull();
    const box = screen.getByLabelText(/Make a new Recovery Kit/) as HTMLInputElement;
    expect(box.checked).toBe(true);
    expect(box.disabled).toBe(true);
    expect(screen.getByText(/Touch a passkey or security key/)).toBeTruthy();
    // Nothing yet proves the owner: it can't be sent.
    expect(screen.getByRole('button', { name: 'Rotate keys now' }).hasAttribute('disabled')).toBe(true);
    expect(props.actions.start).not.toHaveBeenCalled();
    // And no mailed code is asked for: there is no code to type.
    expect(props.actions.askProof).not.toHaveBeenCalled();
  });

  it('says to add a passkey first when the browser has none to offer', async () => {
    card({ impact: noPassword });
    await userEvent.click(screen.getByRole('button', { name: 'Rotate keys' }));
    expect(screen.getByText(/Add a passkey or security key first/)).toBeTruthy();
    expect(screen.getByRole('button', { name: 'Rotate keys now' }).hasAttribute('disabled')).toBe(true);
  });

  it('shows the kit and a warning when this browser could not finish after the server had the keys', () => {
    card({
      done: {
        fingerprint: '',
        failed: true,
        kit: { kitId: 'NEWKIT22', pieces: PIECES },
        removed: { passkeys: [], emergency: 0, recovery: 0 },
        passkeys: [],
      },
    });
    expect(screen.getByText(/could not finish/)).toBeTruthy();
    expect(screen.getByTestId('rotated-kit-piece-1')).toBeTruthy();
  });
});
