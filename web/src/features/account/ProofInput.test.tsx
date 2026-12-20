import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { useState } from 'react';
import { describe, expect, it, vi } from 'vitest';
import { renderWithIntl } from '@/test/render';
import { type KeyProof, ProofInput, type UiProof, isPasswordProof, proofBlank, proofValue } from './ProofInput';
import { ProofAgain, ProofHint, ProofMailProvider } from './proofMail';

const PASSWORD = 'Your master password, to prove it is you';
const CODE = 'The code from the email';
// Where the server sends no mail the code field says which codes work.
const APP_CODE = 'Code from your authenticator app, or your recovery code';

/** Holds the proof as a screen does, and reports what it holds. */
function Harness({
  masterPassword,
  passwordOnly = false,
  keyProof,
  seen,
}: {
  masterPassword: boolean;
  passwordOnly?: boolean;
  keyProof?: KeyProof;
  seen: (proof: UiProof) => void;
}) {
  const [proof, setProof] = useState<UiProof>('');
  seen(proof);
  return (
    <ProofInput
      value={proof}
      onChange={setProof}
      masterPassword={masterPassword}
      passwordOnly={passwordOnly}
      keyProof={keyProof}
      required={false}
    />
  );
}

function KeyOnlyHarness({ keyProof, seen }: { keyProof: KeyProof; seen: (proof: UiProof) => void }) {
  const [proof, setProof] = useState<UiProof>('');
  seen(proof);
  return <ProofInput value={proof} onChange={setProof} keyProof={keyProof} keyOnly required={false} />;
}

function render(masterPassword: boolean, mail = true, keyProof?: KeyProof, passwordOnly = false) {
  const seen = vi.fn();
  renderWithIntl(
    <ProofMailProvider value={mail}>
      <Harness
        masterPassword={masterPassword}
        passwordOnly={passwordOnly}
        seen={seen}
        {...(keyProof ? { keyProof } : {})}
      />
    </ProofMailProvider>,
  );
  return seen;
}

describe('the proof as the screen holds it', () => {
  it('knows when it is blank, and trims a typed code', () => {
    expect(proofBlank('  ')).toBe(true);
    expect(proofBlank('123456')).toBe(false);
    expect(proofBlank({ masterPassword: '' })).toBe(true);
    expect(proofBlank({ masterPassword: 'x' })).toBe(false);
    expect(proofBlank({ webauthn: {} })).toBe(false);
    expect(proofValue(' 123456 ')).toBe('123456');
    expect(isPasswordProof({ masterPassword: 'x' })).toBe(true);
    expect(isPasswordProof('x')).toBe(false);
  });
});

describe('ProofInput', () => {
  it('opens on the code, beside "Use my master password"', async () => {
    const seen = render(true);
    expect(screen.getByLabelText(CODE)).toBeInTheDocument();
    await userEvent.setup().click(screen.getByRole('button', { name: 'Use my master password' }));
    expect(screen.getByLabelText(PASSWORD)).toHaveAttribute('type', 'password');
    await userEvent.setup().type(screen.getByLabelText(PASSWORD), 'hunter2');
    expect(seen).toHaveBeenLastCalledWith({ masterPassword: 'hunter2' });
  });

  it('goes back to the code on request, where a code is mailed', async () => {
    render(true);
    const user = userEvent.setup();
    await user.click(screen.getByRole('button', { name: 'Use my master password' }));
    await user.click(screen.getByRole('button', { name: 'Use a code instead' }));
    expect(screen.getByLabelText(CODE)).toBeInTheDocument();
    expect(screen.queryByLabelText(PASSWORD)).not.toBeInTheDocument();
  });

  it('offers no code beside the password where the panel mails none', async () => {
    render(true, true, undefined, true);
    expect(await screen.findByLabelText(PASSWORD)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Use a code instead' })).not.toBeInTheDocument();
  });

  it('stays on the password where the panel mails none, even after a key answer is dropped', async () => {
    const answer = { webauthn: { id: 'c' } };
    const keyProof = vi.fn(async () => answer);
    const seen = vi.fn();
    function Dropping() {
      const [proof, setProof] = useState<UiProof>({ masterPassword: '' });
      seen(proof);
      return (
        <>
          <ProofInput
            value={proof}
            onChange={setProof}
            keyProof={keyProof}
            masterPassword
            passwordOnly
            required={false}
          />
          <button type="button" onClick={() => setProof('')}>
            drop
          </button>
        </>
      );
    }
    renderWithIntl(
      <ProofMailProvider value>
        <Dropping />
      </ProofMailProvider>,
    );
    await userEvent.setup().click(screen.getByRole('button', { name: 'drop' }));
    expect(await screen.findByLabelText(PASSWORD)).toBeInTheDocument();
    expect(screen.queryByLabelText(CODE)).not.toBeInTheDocument();
    expect(seen).toHaveBeenLastCalledWith({ masterPassword: '' });
  });

  it('offers no password where it is not asked for (a second step is on)', () => {
    render(false);
    expect(screen.getByLabelText(CODE)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Use my master password' })).not.toBeInTheDocument();
  });

  it('opens on the master password where the server sends no mail, and the code stays a choice', async () => {
    const seen = render(true, false);
    expect(await screen.findByLabelText(PASSWORD)).toBeInTheDocument();
    expect(seen).toHaveBeenLastCalledWith({ masterPassword: '' });
    await userEvent.setup().click(screen.getByRole('button', { name: 'Use a code instead' }));
    expect(screen.getByLabelText(APP_CODE)).toBeInTheDocument();
    expect(screen.queryByLabelText(CODE)).not.toBeInTheDocument();
    expect(screen.queryByLabelText(PASSWORD)).not.toBeInTheDocument();
  });

  it('asks a key alone of an account that has no password and no second step', async () => {
    const answer = { webauthn: { id: 'c' } };
    const keyProof = vi.fn(async () => answer);
    const seen = vi.fn();
    renderWithIntl(
      <ProofMailProvider value={false}>
        <KeyOnlyHarness keyProof={keyProof} seen={seen} />
      </ProofMailProvider>,
    );
    expect(screen.queryByLabelText(CODE)).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Use a code instead' })).not.toBeInTheDocument();
    await userEvent.setup().click(screen.getByRole('button', { name: 'Use your key' }));
    expect(await screen.findByText(/Security key confirmed/)).toBeInTheDocument();
    expect(seen).toHaveBeenLastCalledWith(answer);
    expect(screen.queryByRole('button', { name: 'Use a code instead' })).not.toBeInTheDocument();
  });

  it('keeps the code field where the server sends no mail and no password is asked for', () => {
    render(false, false);
    expect(screen.getByLabelText(APP_CODE)).toBeInTheDocument();
    expect(screen.queryByLabelText(CODE)).not.toBeInTheDocument();
  });

  it('offers a security key beside the password and the code', async () => {
    const answer = { webauthn: { id: 'c' } };
    const keyProof = vi.fn(async () => answer);
    const seen = render(true, true, keyProof);
    await userEvent.setup().click(screen.getByRole('button', { name: 'Use a security key' }));
    expect(await screen.findByText(/Security key confirmed/)).toBeInTheDocument();
    expect(seen).toHaveBeenLastCalledWith(answer);
    expect(screen.getByRole('button', { name: 'Use my master password' })).toBeInTheDocument();
  });
});

describe('what is said of a mailed code', () => {
  it('says a code was sent and offers another where the server mails', () => {
    renderWithIntl(
      <>
        <ProofHint sent="security.kit.proofSent" />
        <ProofAgain busy={false} onPress={() => undefined} />
      </>,
    );
    expect(screen.getByText(/We mailed a code/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Send another code' })).toBeInTheDocument();
  });

  it('says neither where it does not, and names the proofs that work', () => {
    renderWithIntl(
      <ProofMailProvider value={false}>
        <ProofHint sent="security.kit.proofSent" password />
        <ProofHint sent="security.kit.proofSent" />
        <ProofAgain busy={false} onPress={() => undefined} />
      </ProofMailProvider>,
    );
    expect(screen.queryByText(/We mailed a code/)).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Send another code' })).not.toBeInTheDocument();
    expect(screen.getByText(/Enter your master password, a current code/)).toBeInTheDocument();
    expect(screen.getByText(/Enter a current code from your authenticator app or your recovery code, or use a security key/)).toBeInTheDocument();
  });
});
