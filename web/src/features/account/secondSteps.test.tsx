import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { createSecondStepsApi, type TwoStepSetupDto } from '@/api/twoStep';
import { renderWithIntl } from '@/test/render';
import { ProofMailProvider } from './proofMail';
import { SecondStepsCard, type SecondStepsProps } from './SecondStepsCard';

const setupOff: TwoStepSetupDto = {
  email: null,
  emailOffered: true,
};

type CardOver = Omit<Partial<SecondStepsProps>, 'actions'> & { actions?: Partial<SecondStepsProps['actions']> };

function card(over: CardOver = {}, mail = true) {
  const ok = () => vi.fn(async () => true);
  const actions: SecondStepsProps['actions'] = {
    addSecurityKey: ok(),
    askProof: ok(),
    removeSecurityKey: ok(),
    emailBegin: ok(),
    emailConfirm: ok(),
    emailOff: ok(),
    showRecoveryCode: vi.fn(async () => 'ABCDEFGH23456723ABCDEFGH23456723'),
  };
  const props: SecondStepsProps = {
    setup: setupOff,
    securityKeys: [],
    securityKeysAvailable: true,
    hasRecoveryCode: false,
    busy: false,
    ...over,
    actions: { ...actions, ...over.actions },
  };
  renderWithIntl(
    <ProofMailProvider value={mail}>
      <SecondStepsCard {...props} />
    </ProofMailProvider>,
  );
  return props;
}

describe('the second-steps API', () => {
  it('calls the routes the server serves', async () => {
    type Call = { method: string; path: string; body?: unknown };
    const request = vi.fn(async (_call: Call) => ({ keys: [], enabled: false, code: null }));
    const send = vi.fn(async (_call: Call) => undefined);
    const steps = createSecondStepsApi({ request, send } as never);
    await steps.setup();
    await steps.emailBegin('a@b.co');
    await steps.emailConfirm('a@b.co', '123456');
    await steps.securityKeyRemove(2, '731904');
    await steps.proofRequest();
    await steps.emailOff('731904');
    await steps.recoveryCode('731904');
    expect(request.mock.calls.map(([c]) => `${c.method} ${c.path}`)).toEqual([
      'GET /kem/v1/account/two-step/setup',
      'DELETE /kem/v1/account/two-factor/webauthn/2',
      'POST /kem/v1/account/two-factor/recovery-code',
    ]);
    expect(send.mock.calls.map(([c]) => `${c.method} ${c.path}`)).toEqual([
      'POST /kem/v1/account/two-factor/email',
      'POST /kem/v1/account/two-factor/email/confirm',
      'POST /kem/v1/account/two-factor/proof',
      'DELETE /kem/v1/account/two-factor/email',
    ]);
    expect(request.mock.calls[1]?.[0]).toMatchObject({ body: { proof: '731904' } });
    expect(send.mock.calls[3]?.[0]).toMatchObject({ body: { proof: '731904' } });
    expect(request.mock.calls[2]?.[0]).toMatchObject({ body: { proof: '731904' } });
  });
});

describe('adding a second step beside one that is on', () => {
  it('sends the proof only when one is given', async () => {
    type Call = { method: string; path: string; body?: unknown };
    const request = vi.fn(async (_call: Call) => ({ keys: [], enabled: false }));
    const send = vi.fn(async (_call: Call) => undefined);
    const steps = createSecondStepsApi({ request, send } as never);
    await steps.emailConfirm('a@b.co', '123456', '731904');
    await steps.emailConfirm('a@b.co', '123456');
    await steps.securityKeyConfirm('Key', { id: 'c' }, '731904');
    expect(send.mock.calls[0]?.[0].body).toEqual({ address: 'a@b.co', code: '123456', proof: '731904' });
    expect(send.mock.calls[1]?.[0].body).toEqual({ address: 'a@b.co', code: '123456' });
    expect(request.mock.calls[0]?.[0].body).toEqual({ name: 'Key', credential: { id: 'c' }, proof: '731904' });
  });

  it('asks for the proof, mails it, and sends it with the code that turns the email method on', async () => {
    const props = card({ totpOn: true });
    const user = userEvent.setup();
    await user.click(screen.getByRole('button', { name: 'Set up' }));
    await user.type(screen.getByLabelText('Address for the codes'), 'sam@example.co');
    await user.click(screen.getByRole('button', { name: 'Send a code' }));
    await vi.waitFor(() => expect(props.actions.askProof).toHaveBeenCalledTimes(1));
    // Two fields share the label: the code that was mailed to the address, then the proof.
    const fields = await screen.findAllByLabelText('The code from the email');
    expect(fields).toHaveLength(2);
    await user.type(fields[0] as HTMLElement, '482913');
    expect(screen.getByRole('button', { name: 'Turn on' })).toBeDisabled();
    await user.type(fields[1] as HTMLElement, '731904');
    await user.click(screen.getByRole('button', { name: 'Turn on' }));
    expect(props.actions.emailConfirm).toHaveBeenCalledWith('sam@example.co', '482913', '731904');
  });

  it('does not ask for a proof when no second step is on', async () => {
    const props = card();
    const user = userEvent.setup();
    await user.click(screen.getByRole('button', { name: 'Set up' }));
    expect(props.actions.askProof).not.toHaveBeenCalled();
    expect(screen.queryByLabelText('The code from the email')).not.toBeInTheDocument();
  });
});

describe('adding a second step with no other on: the master password proves it', () => {
  it('asks the password, mails nothing, and adds the security key on it', async () => {
    const props = card({ proofNeeded: true, secondStepOn: false });
    const user = userEvent.setup();
    await user.click(screen.getByRole('button', { name: 'Add a key' }));
    expect(props.actions.askProof).not.toHaveBeenCalled();
    expect(screen.queryByRole('button', { name: 'Send another code' })).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Register the key' })).toBeDisabled();
    await user.type(screen.getByLabelText('Name for this key'), 'Desk');
    await user.type(screen.getByLabelText('Your master password, to prove it is you'), 'correct horse');
    await user.click(screen.getByRole('button', { name: 'Register the key' }));
    expect(props.actions.addSecurityKey).toHaveBeenCalledWith('Desk', { masterPassword: 'correct horse' });
  });

  it('turns the email method on with the code and the password', async () => {
    const props = card({ proofNeeded: true, secondStepOn: false });
    const user = userEvent.setup();
    await user.click(screen.getByRole('button', { name: 'Set up' }));
    await user.type(screen.getByLabelText('Address for the codes'), 'sam@example.co');
    await user.click(screen.getByRole('button', { name: 'Send a code' }));
    await user.type(await screen.findByLabelText('The code from the email'), '482913');
    expect(props.actions.askProof).not.toHaveBeenCalled();
    expect(screen.getByRole('button', { name: 'Turn on' })).toBeDisabled();
    await user.type(screen.getByLabelText('Your master password, to prove it is you'), 'correct horse');
    await user.click(screen.getByRole('button', { name: 'Turn on' }));
    expect(props.actions.emailConfirm).toHaveBeenCalledWith('sam@example.co', '482913', {
      masterPassword: 'correct horse',
    });
  });

  it('offers no password to an account that has none', async () => {
    card({ proofNeeded: true, secondStepOn: false, hasPassword: false });
    await userEvent.setup().click(screen.getByRole('button', { name: 'Add a key' }));
    expect(screen.queryByLabelText('Your master password, to prove it is you')).not.toBeInTheDocument();
    expect(screen.getByLabelText('The code from the email')).toBeInTheDocument();
  });
});

describe('an account with nothing to prove it with yet', () => {
  it('holds the security key and email rows behind "add a passkey first"', async () => {
    card({ proofNeeded: true, secondStepOn: false, hasPassword: false, passkeyFirst: true });
    expect(screen.getByText(/Add a passkey first/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Add a key' })).toBeDisabled();
    expect(screen.getByRole('button', { name: 'Set up' })).toBeDisabled();
  });

  it('shows no such hint, and the rows work, once there is a passkey', () => {
    card({ proofNeeded: true, secondStepOn: false, hasPassword: false, passkeyFirst: false });
    expect(screen.queryByText(/Add a passkey first/)).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Add a key' })).toBeEnabled();
  });
});

describe('adding a second step to an account that has only keys', () => {
  it('asks a key, mails nothing and offers no code, to add a security key', async () => {
    const answer = { webauthn: { id: 'c' } };
    const keyProof = vi.fn(async () => answer);
    const props = card({ proofNeeded: true, secondStepOn: false, hasPassword: false, keyProof });
    const user = userEvent.setup();
    await user.click(screen.getByRole('button', { name: 'Add a key' }));
    expect(props.actions.askProof).not.toHaveBeenCalled();
    expect(screen.queryByLabelText('The code from the email')).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Send another code' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Use a code instead' })).not.toBeInTheDocument();
    expect(screen.getByText(/Use one of your keys/)).toBeInTheDocument();
    await user.type(screen.getByLabelText('Name for this key'), 'Desk');
    await user.click(screen.getByRole('button', { name: 'Use your key' }));
    await vi.waitFor(() => expect(screen.getByRole('button', { name: 'Register the key' })).toBeEnabled());
    await user.click(screen.getByRole('button', { name: 'Register the key' }));
    expect(props.actions.addSecurityKey).toHaveBeenCalledWith('Desk', answer);
  });
});

describe('SecondStepsCard', () => {
  it("starts the address for mailed codes as the account's own", async () => {
    card({ accountEmail: 'sam@example.co' });
    await userEvent.setup().click(screen.getAllByRole('button', { name: 'Set up' })[0]!);
    expect(screen.getByLabelText('Address for the codes')).toHaveValue('sam@example.co');
  });

  it('registers a security key under a name and lists it with a way to remove it', async () => {
    const props = card({ securityKeys: [{ id: 3, name: 'Desk key' }] });
    expect(screen.getByText('Desk key')).toBeInTheDocument();
    const user = userEvent.setup();
    await user.click(screen.getByRole('button', { name: 'Remove Desk key' }));
    // Turning a second step off asks for the code that was mailed first.
    expect(props.actions.askProof).toHaveBeenCalled();
    expect(props.actions.removeSecurityKey).not.toHaveBeenCalled();
    await user.type(screen.getByLabelText('The code from the email'), '731904');
    await user.click(screen.getByRole('button', { name: 'Turn it off' }));
    expect(props.actions.removeSecurityKey).toHaveBeenCalledWith(3, '731904');
    await user.click(screen.getByRole('button', { name: 'Add a key' }));
    await user.type(screen.getByLabelText('Name for this key'), 'Spare');
    // A key is on already, so adding another asks for the fresh proof too.
    await user.type(screen.getByLabelText('The code from the email'), '482913');
    await user.click(screen.getByRole('button', { name: 'Register the key' }));
    expect(props.actions.addSecurityKey).toHaveBeenCalledWith('Spare', '482913');
  });

  it('mails a code to an address, then turns the method on with the code', async () => {
    const props = card();
    const user = userEvent.setup();
    await user.click(screen.getByRole('button', { name: 'Set up' }));
    await user.type(screen.getByLabelText('Address for the codes'), 'sam@example.co');
    await user.click(screen.getByRole('button', { name: 'Send a code' }));
    expect(props.actions.emailBegin).toHaveBeenCalledWith('sam@example.co');
    await user.type(await screen.findByLabelText('The code from the email'), '482913');
    await user.click(screen.getByRole('button', { name: 'Turn on' }));
    expect(props.actions.emailConfirm).toHaveBeenCalledWith('sam@example.co', '482913');
  });

  it('shows where the codes go and turns the method off', async () => {
    const props = card({ setup: { ...setupOff, email: 'sam@example.co' } });
    expect(screen.getByText('Codes go to sam@example.co.')).toBeInTheDocument();
    const user = userEvent.setup();
    await user.click(screen.getByRole('button', { name: 'Turn off' }));
    expect(props.actions.emailOff).not.toHaveBeenCalled();
    await user.type(screen.getByLabelText('The code from the email'), '731904');
    await user.click(screen.getByRole('button', { name: 'Turn it off' }));
    expect(props.actions.emailOff).toHaveBeenCalledWith('731904');
  });

  it('says so when the server can not send mail', () => {
    card({ setup: { ...setupOff, emailOffered: false } });
    expect(screen.getByText(/can not send mail/)).toBeInTheDocument();
  });

  it('offers no YubiKey OTP or Duo setup, only the security key a YubiKey works as', () => {
    card();
    expect(screen.queryByText(/YubiKey OTP/)).not.toBeInTheDocument();
    expect(screen.queryByText(/Duo/)).not.toBeInTheDocument();
    expect(screen.queryByLabelText('Key 1')).not.toBeInTheDocument();
    expect(screen.getByText('A YubiKey works here as a security key.')).toBeInTheDocument();
    // The only Set up button is the emailed code's.
    expect(screen.getAllByRole('button', { name: 'Set up' })).toHaveLength(1);
  });

  it('does not crash on a legacy YubiKey or Duo entry the server still sends', () => {
    // The wire shape of an account that had a YubiKey OTP and Duo before they were dropped.
    const legacy = { ...setupOff, yubikey: { keys: ['cccccccccccc'], nfc: false }, duo: null } as TwoStepSetupDto;
    card({ setup: legacy });
    expect(screen.getByText('Security key')).toBeInTheDocument();
    expect(screen.queryByText(/YubiKey OTP/)).not.toBeInTheDocument();
  });

  it('shows the recovery code only on request, in groups of four, and hides it again', async () => {
    const props = card({ hasRecoveryCode: true });
    expect(screen.queryByTestId('recovery-code')).not.toBeInTheDocument();
    const user = userEvent.setup();
    await user.click(screen.getByRole('button', { name: 'Show the code' }));
    // The code proves removals, so it is not shown before a fresh proof: one is mailed first.
    expect(props.actions.askProof).toHaveBeenCalledTimes(1);
    expect(props.actions.showRecoveryCode).not.toHaveBeenCalled();
    expect(screen.getByRole('button', { name: 'Show the code' })).toBeDisabled();
    await user.type(screen.getByLabelText('The code from the email'), '731904');
    await user.click(screen.getByRole('button', { name: 'Show the code' }));
    expect(props.actions.showRecoveryCode).toHaveBeenCalledWith('731904');
    expect(await screen.findByText('ABCD EFGH 2345 6723 ABCD EFGH 2345 6723')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Hide the code' }));
    expect(screen.queryByTestId('recovery-code')).not.toBeInTheDocument();
  });
});

describe('answering a fresh proof with a security key', () => {
  const answer = { webauthn: { id: 'c', response: { signature: 's' } } };

  it('asks the server for the key options on a route of its own, and sends the answer as the proof', async () => {
    type Call = { method: string; path: string; body?: unknown };
    const request = vi.fn(async (_call: Call) => ({ options: { challenge: 'AAAA' }, keys: [], enabled: false }));
    const send = vi.fn(async (_call: Call) => undefined);
    const steps = createSecondStepsApi({ request, send } as never);
    expect(await steps.proofKeyOptions()).toEqual({ challenge: 'AAAA' });
    await steps.securityKeyRemove(1, answer);
    await steps.emailOff(answer);
    expect(request.mock.calls[0]?.[0]).toMatchObject({
      method: 'POST',
      path: '/kem/v1/account/two-factor/proof/webauthn/options',
    });
    expect(request.mock.calls[1]?.[0]).toMatchObject({ body: { proof: answer } });
    expect(send.mock.calls[0]?.[0]).toMatchObject({ body: { proof: answer } });
  });

  it('offers "Use a security key" only when the account has one, and turns a method off with its answer', async () => {
    const keyProof = vi.fn(async () => answer);
    const props = card({ keyProof, setup: { ...setupOff, email: 'sam@example.co' } });
    const user = userEvent.setup();
    await user.click(screen.getByRole('button', { name: 'Turn off' }));
    expect(screen.getByRole('button', { name: 'Turn it off' })).toBeDisabled();
    await user.click(screen.getByRole('button', { name: 'Use a security key' }));
    expect(keyProof).toHaveBeenCalledOnce();
    expect(await screen.findByText(/Security key confirmed/)).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Turn it off' }));
    expect(props.actions.emailOff).toHaveBeenCalledWith(answer);
  });

  it('shows no such button for an account without a key', async () => {
    card({ setup: { ...setupOff, email: 'sam@example.co' } });
    await userEvent.setup().click(screen.getByRole('button', { name: 'Turn off' }));
    expect(screen.queryByRole('button', { name: 'Use a security key' })).not.toBeInTheDocument();
  });

  describe('after a failed try', () => {
    const failed = () => vi.fn(async () => false);

    // The answer worked once: the code field is back, and the button waits for a new proof.
    async function expectDropped(button: string, fields = 1) {
      await vi.waitFor(() => expect(screen.getAllByLabelText('The code from the email')).toHaveLength(fields));
      expect(screen.queryByText(/Security key confirmed/)).not.toBeInTheDocument();
      expect(screen.getByRole('button', { name: button })).toBeDisabled();
    }

    it('drops the answer of a key that was being added', async () => {
      const addSecurityKey = failed();
      card({
        securityKeys: [{ id: 3, name: 'Desk key' }],
        keyProof: vi.fn(async () => answer),
        actions: { addSecurityKey },
      });
      const user = userEvent.setup();
      await user.click(screen.getByRole('button', { name: 'Add a key' }));
      await user.click(screen.getByRole('button', { name: 'Use a security key' }));
      await user.click(await screen.findByRole('button', { name: 'Register the key' }));
      expect(addSecurityKey).toHaveBeenCalledWith(expect.any(String), answer);
      await expectDropped('Register the key');
    });

    it('drops the answer given with the code that turns the email method on', async () => {
      const emailConfirm = failed();
      card({ totpOn: true, keyProof: vi.fn(async () => answer), actions: { emailConfirm } });
      const user = userEvent.setup();
      await user.click(screen.getByRole('button', { name: 'Set up' }));
      await user.type(screen.getByLabelText('Address for the codes'), 'sam@example.co');
      await user.click(screen.getByRole('button', { name: 'Send a code' }));
      const fields = await screen.findAllByLabelText('The code from the email');
      await user.type(fields[0] as HTMLElement, '482913');
      await user.click(screen.getByRole('button', { name: 'Use a security key' }));
      await user.click(await screen.findByRole('button', { name: 'Turn on' }));
      expect(emailConfirm).toHaveBeenCalledWith('sam@example.co', '482913', answer);
      await expectDropped('Turn on', 2);
    });

    it('drops the answer that was to turn a method off', async () => {
      const emailOff = failed();
      card({
        setup: { ...setupOff, email: 'sam@example.co' },
        keyProof: vi.fn(async () => answer),
        actions: { emailOff },
      });
      const user = userEvent.setup();
      await user.click(screen.getByRole('button', { name: 'Turn off' }));
      await user.click(screen.getByRole('button', { name: 'Use a security key' }));
      await user.click(await screen.findByRole('button', { name: 'Turn it off' }));
      expect(emailOff).toHaveBeenCalledWith(answer);
      await expectDropped('Turn it off');
    });

    it('drops the answer that was to show the recovery code', async () => {
      const showRecoveryCode = vi.fn(async () => undefined);
      card({ hasRecoveryCode: true, keyProof: vi.fn(async () => answer), actions: { showRecoveryCode } });
      const user = userEvent.setup();
      await user.click(screen.getByRole('button', { name: 'Show the code' }));
      await user.click(screen.getByRole('button', { name: 'Use a security key' }));
      await user.click(await screen.findByRole('button', { name: 'Show the code' }));
      expect(showRecoveryCode).toHaveBeenCalledWith(answer);
      await expectDropped('Show the code');
    });
  });

  it('shows the recovery code after a key answer', async () => {
    const keyProof = vi.fn(async () => answer);
    const props = card({ hasRecoveryCode: true, keyProof });
    const user = userEvent.setup();
    await user.click(screen.getByRole('button', { name: 'Show the code' }));
    await user.click(screen.getByRole('button', { name: 'Use a security key' }));
    await user.click(await screen.findByRole('button', { name: 'Show the code' }));
    expect(props.actions.showRecoveryCode).toHaveBeenCalledWith(answer);
  });
});

describe('the recovery code on a server with no mail', () => {
  const PASSWORD = 'Your master password, to prove it is you';

  it('offers to make one when the account has none, and sends the master password as the proof', async () => {
    const props = card({ hasRecoveryCode: false });
    const user = userEvent.setup();
    await user.click(screen.getByRole('button', { name: 'Make a recovery code' }));
    await user.click(screen.getByRole('button', { name: 'Use my master password' }));
    await user.type(screen.getByLabelText(PASSWORD), 'hunter2');
    await user.click(screen.getByRole('button', { name: 'Make a recovery code' }));
    expect(props.actions.showRecoveryCode).toHaveBeenCalledWith({ masterPassword: 'hunter2' });
    expect(await screen.findByTestId('recovery-code')).toBeInTheDocument();
  });

  it('says "Show the code" once there is one', () => {
    card({ hasRecoveryCode: true });
    expect(screen.getByRole('button', { name: 'Show the code' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Make a recovery code' })).not.toBeInTheDocument();
  });

  it('opens on the master password, mails nothing and offers no second code, where the server cannot mail', async () => {
    const props = card({ hasRecoveryCode: true, setup: { ...setupOff, emailOffered: false } }, false);
    const user = userEvent.setup();
    await user.click(screen.getByRole('button', { name: 'Show the code' }));
    expect(await screen.findByLabelText(PASSWORD)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Send another code' })).not.toBeInTheDocument();
    expect(screen.queryByText(/We mailed/)).not.toBeInTheDocument();
    expect(screen.getByText(/doesn't send mail/)).toBeInTheDocument();
    expect(screen.getByText(/adding another while one is on asks for a current code from your authenticator app/)).toBeInTheDocument();
    await user.type(screen.getByLabelText(PASSWORD), 'hunter2');
    await user.click(screen.getByRole('button', { name: 'Show the code' }));
    expect(props.actions.showRecoveryCode).toHaveBeenCalledWith({ masterPassword: 'hunter2' });
  });

  it('offers no master password while a second step is on: that step proves it', async () => {
    card({ hasRecoveryCode: true, secondStepOn: true });
    await userEvent.setup().click(screen.getByRole('button', { name: 'Show the code' }));
    expect(screen.getByLabelText('The code from the email')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Use my master password' })).not.toBeInTheDocument();
  });
});

describe('after the first second step', () => {
  it('says to keep the recovery code', async () => {
    const user = userEvent.setup();
    // The list has the new key by the time the add is over.
    const props = card({ securityKeys: [{ id: 1, name: 'Desk' }], secondStepOn: false, proofNeeded: false });
    expect(screen.queryByText(/Now show your recovery code/)).not.toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Add a key' }));
    await user.click(screen.getByRole('button', { name: 'Register the key' }));
    expect(props.actions.addSecurityKey).toHaveBeenCalled();
    expect(await screen.findByText(/Now show your recovery code/)).toBeInTheDocument();
  });
});
