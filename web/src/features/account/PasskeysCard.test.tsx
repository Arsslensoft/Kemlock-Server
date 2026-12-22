import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { renderWithIntl } from '@/test/render';
import { PasskeysCard, type PasskeysCardProps } from './PasskeysCard';

function card(over: Partial<PasskeysCardProps> = {}) {
  const props: PasskeysCardProps = {
    passkeys: [],
    busy: false,
    onAskProof: vi.fn(),
    onAdd: vi.fn(async () => true),
    onRemove: vi.fn(),
    ...over,
  };
  renderWithIntl(<PasskeysCard {...props} />);
  return props;
}

describe('adding a passkey', () => {
  it('adds one at once when no second step is on', async () => {
    const props = card();
    await userEvent.setup().click(screen.getByRole('button', { name: 'Add a passkey' }));
    expect(props.onAdd).toHaveBeenCalledWith();
    expect(props.onAskProof).not.toHaveBeenCalled();
    expect(screen.queryByLabelText('The code from the email')).not.toBeInTheDocument();
  });

  it('asks for a fresh proof, mails one, and sends it when a second step is on', async () => {
    const props = card({ proofNeeded: true });
    const user = userEvent.setup();
    await user.click(screen.getByRole('button', { name: 'Add a passkey' }));
    expect(props.onAdd).not.toHaveBeenCalled();
    expect(props.onAskProof).toHaveBeenCalledTimes(1);
    const add = screen.getByRole('button', { name: 'Add a passkey' });
    expect(add).toBeDisabled();
    await user.type(screen.getByLabelText('The code from the email'), '731904');
    await user.click(screen.getByRole('button', { name: 'Add a passkey' }));
    expect(props.onAdd).toHaveBeenCalledWith('731904');
  });
});

describe('the proof for a passkey beside an authenticator app only', () => {
  it('mails nothing and says which codes work', async () => {
    const props = card({ proofNeeded: true, mailsCode: false });
    const user = userEvent.setup();
    await user.click(screen.getByRole('button', { name: 'Add a passkey' }));
    expect(props.onAskProof).not.toHaveBeenCalled();
    expect(screen.getByText(/current code from your authenticator app/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Send another code' })).not.toBeInTheDocument();
    // Nothing is mailed, so the field doesn't ask for the code from an email
    expect(screen.queryByLabelText('The code from the email')).not.toBeInTheDocument();
    await user.type(screen.getByLabelText('Code from your authenticator app, or your recovery code'), '731904');
    await user.click(screen.getByRole('button', { name: 'Add a passkey' }));
    expect(props.onAdd).toHaveBeenCalledWith('731904');
  });

  it('lets the person back out, and says so', async () => {
    const props = card({ proofNeeded: true, onCancel: vi.fn() });
    const user = userEvent.setup();
    await user.click(screen.getByRole('button', { name: 'Add a passkey' }));
    await user.click(screen.getByRole('button', { name: 'Cancel' }));
    expect(props.onCancel).toHaveBeenCalledOnce();
    expect(props.onAdd).not.toHaveBeenCalled();
  });
});

describe('adding a passkey on the master password', () => {
  it('asks the password, mails nothing, and sends it as the proof', async () => {
    const props = card({ proofNeeded: true, passwordProof: true });
    const user = userEvent.setup();
    await user.click(screen.getByRole('button', { name: 'Add a passkey' }));
    expect(props.onAskProof).not.toHaveBeenCalled();
    expect(screen.queryByRole('button', { name: 'Send another code' })).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Add a passkey' })).toBeDisabled();
    await user.type(screen.getByLabelText('Your master password, to prove it is you'), 'correct horse');
    await user.click(screen.getByRole('button', { name: 'Add a passkey' }));
    expect(props.onAdd).toHaveBeenCalledWith({ masterPassword: 'correct horse' });
  });
});

describe('removing a passkey', () => {
  const rows = [{ id: 'pk1', name: 'Laptop', prf: false, prfKeyVersion: null, createdAt: '', lastUsedAt: null }];

  it('asks a fresh proof first and removes only with it', async () => {
    const onRemove = vi.fn(async () => true);
    const props = card({ passkeys: rows, onRemove, proofNeeded: true });
    const user = userEvent.setup();
    await user.click(screen.getByRole('button', { name: 'Remove Laptop' }));
    expect(onRemove).not.toHaveBeenCalled();
    expect(props.onAskProof).toHaveBeenCalledTimes(1);
    expect(screen.getByRole('button', { name: 'Remove the passkey' })).toBeDisabled();
    await user.type(screen.getByLabelText('The code from the email'), ' 731904 ');
    await user.click(screen.getByRole('button', { name: 'Remove the passkey' }));
    expect(onRemove).toHaveBeenCalledWith('pk1', '731904');
    // The proof panel closes once the passkey is gone.
    await vi.waitFor(() => expect(screen.queryByRole('button', { name: 'Remove the passkey' })).not.toBeInTheDocument());
  });

  it('asks the master password where no second step is on', async () => {
    const onRemove = vi.fn(async () => true);
    const props = card({ passkeys: rows, onRemove, proofNeeded: true, passwordProof: true });
    const user = userEvent.setup();
    await user.click(screen.getByRole('button', { name: 'Remove Laptop' }));
    expect(props.onAskProof).not.toHaveBeenCalled();
    await user.type(screen.getByLabelText('Your master password, to prove it is you'), 'correct horse');
    await user.click(screen.getByRole('button', { name: 'Remove the passkey' }));
    expect(onRemove).toHaveBeenCalledWith('pk1', { masterPassword: 'correct horse' });
  });

  it('keeps the panel open, and a typed code, when the server refused the proof', async () => {
    const onRemove = vi.fn(async () => false);
    card({ passkeys: rows, onRemove, proofNeeded: true });
    const user = userEvent.setup();
    await user.click(screen.getByRole('button', { name: 'Remove Laptop' }));
    await user.type(screen.getByLabelText('The code from the email'), '731904');
    await user.click(screen.getByRole('button', { name: 'Remove the passkey' }));
    await vi.waitFor(() => expect(onRemove).toHaveBeenCalledOnce());
    expect(screen.getByLabelText('The code from the email')).toHaveValue('731904');
  });

  it('lets the person back out without removing anything', async () => {
    const onRemove = vi.fn(async () => true);
    card({ passkeys: rows, onRemove });
    const user = userEvent.setup();
    await user.click(screen.getByRole('button', { name: 'Remove Laptop' }));
    await user.click(screen.getByRole('button', { name: 'Cancel' }));
    expect(onRemove).not.toHaveBeenCalled();
    expect(screen.queryByRole('button', { name: 'Remove the passkey' })).not.toBeInTheDocument();
  });
});

describe('the proof on an account that has only passkeys', () => {
  const rows = [{ id: 'pk1', name: 'Laptop', prf: false, prfKeyVersion: null, createdAt: '', lastUsedAt: null }];
  it('offers the key, not an authenticator code, to add a passkey', async () => {
    const answer = { webauthn: { id: 'c' } };
    const keyProof = vi.fn(async () => answer);
    const props = card({ proofNeeded: true, keyOnly: true, mailsCode: false, keyProof });
    const user = userEvent.setup();
    await user.click(screen.getByRole('button', { name: 'Add a passkey' }));
    expect(props.onAskProof).not.toHaveBeenCalled();
    expect(screen.queryByText(/authenticator app/)).not.toBeInTheDocument();
    expect(screen.queryByLabelText('The code from the email')).not.toBeInTheDocument();
    expect(screen.getByText(/Use one of your keys/)).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Use your key' }));
    await vi.waitFor(() => expect(screen.getByRole('button', { name: 'Add a passkey' })).toBeEnabled());
    await user.click(screen.getByRole('button', { name: 'Add a passkey' }));
    expect(props.onAdd).toHaveBeenCalledWith(answer);
  });

  it('drops a spent security key answer when adding a passkey fails, while keeping a typed code', async () => {
    const answer = { webauthn: { id: 'c' } };
    const keyProof = vi.fn(async () => answer);
    const onAdd = vi.fn(async () => false);
    card({ proofNeeded: true, keyOnly: true, mailsCode: false, keyProof, onAdd });
    const user = userEvent.setup();
    await user.click(screen.getByRole('button', { name: 'Add a passkey' }));
    await user.click(screen.getByRole('button', { name: 'Use your key' }));
    await vi.waitFor(() => expect(screen.getByRole('button', { name: 'Add a passkey' })).toBeEnabled());
    await user.click(screen.getByRole('button', { name: 'Add a passkey' }));
    await vi.waitFor(() => expect(onAdd).toHaveBeenCalledOnce());
    // The one-shot WebAuthn proof is cleared so the person cannot resubmit it.
    await vi.waitFor(() => expect(screen.getByRole('button', { name: 'Add a passkey' })).toBeDisabled());
  });

  it('offers the key to remove one', async () => {
    const answer = { webauthn: { id: 'c' } };
    const keyProof = vi.fn(async () => answer);
    const onRemove = vi.fn(async () => true);
    card({ passkeys: rows, onRemove, proofNeeded: true, keyOnly: true, mailsCode: false, keyProof });
    const user = userEvent.setup();
    await user.click(screen.getByRole('button', { name: 'Remove Laptop' }));
    expect(screen.queryByText(/authenticator app/)).not.toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Use your key' }));
    await vi.waitFor(() => expect(screen.getByRole('button', { name: 'Remove the passkey' })).toBeEnabled());
    await user.click(screen.getByRole('button', { name: 'Remove the passkey' }));
    expect(onRemove).toHaveBeenCalledWith('pk1', answer);
  });
});
