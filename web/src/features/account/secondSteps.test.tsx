import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { createSecondStepsApi, type TwoStepSetupDto } from '@/api/twoStep';
import { renderWithIntl } from '@/test/render';
import { ProofMailProvider } from './proofMail';
import { SecondStepsCard, type SecondStepsProps } from './SecondStepsCard';

const setupOff: TwoStepSetupDto = {
  email: null,
  yubikey: null,
  duo: null,
  emailOffered: true,
  yubikeyOffered: true,
  duoServerKeys: false,
};

function card(over: Partial<SecondStepsProps> = {}, mail = true) {
  const ok = () => vi.fn(async () => true);
  const props: SecondStepsProps = {
    setup: setupOff,
    securityKeys: [],
    securityKeysAvailable: true,
    hasRecoveryCode: false,
    busy: false,
    actions: {
      addSecurityKey: ok(),
      askProof: ok(),
      removeSecurityKey: ok(),
      emailBegin: ok(),
      emailConfirm: ok(),
      emailOff: ok(),
      yubikeySet: ok(),
      yubikeyOff: ok(),
      duoSet: ok(),
      duoOff: ok(),
      showRecoveryCode: vi.fn(async () => 'ABCDEFGH23456723ABCDEFGH23456723'),
    },
    ...over,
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
    await steps.yubikeySet(['ccccccccccccx'], true);
    await steps.duoSet(null);
    await steps.securityKeyRemove(2, '731904');
    await steps.proofRequest();
    await steps.emailOff('731904');
    await steps.recoveryCode('731904');
    expect(request.mock.calls.map(([c]) => `${c.method} ${c.path}`)).toEqual([
      'GET /kem/v1/account/two-step/setup',
      'PUT /kem/v1/account/two-factor/yubikey',
      'PUT /kem/v1/account/two-factor/duo',
      'DELETE /kem/v1/account/two-factor/webauthn/2',
      'POST /kem/v1/account/two-factor/recovery-code',
    ]);
    expect(send.mock.calls.map(([c]) => `${c.method} ${c.path}`)).toEqual([
      'POST /kem/v1/account/two-factor/email',
      'POST /kem/v1/account/two-factor/email/confirm',
      'POST /kem/v1/account/two-factor/proof',
      'DELETE /kem/v1/account/two-factor/email',
    ]);
    expect(request.mock.calls[3]?.[0]).toMatchObject({ body: { proof: '731904' } });
    expect(send.mock.calls[3]?.[0]).toMatchObject({ body: { proof: '731904' } });
    expect(request.mock.calls[2]?.[0]).toMatchObject({ body: {} });
    expect(request.mock.calls[4]?.[0]).toMatchObject({ body: { proof: '731904' } });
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
    await steps.yubikeySet(['x'], false, '731904');
    await steps.duoSet(null, '731904');
    await steps.duoSet({ host: 'h', clientId: 'i', clientSecret: 's' }, '731904');
    await steps.securityKeyConfirm('Key', { id: 'c' }, '731904');
    expect(send.mock.calls[0]?.[0].body).toEqual({ address: 'a@b.co', code: '123456', proof: '731904' });
    expect(send.mock.calls[1]?.[0].body).toEqual({ address: 'a@b.co', code: '123456' });
    expect(request.mock.calls[0]?.[0].body).toEqual({ otps: ['x'], nfc: false, proof: '731904' });
    expect(request.mock.calls[1]?.[0].body).toEqual({ proof: '731904' });
    expect(request.mock.calls[2]?.[0].body).toEqual({ host: 'h', clientId: 'i', clientSecret: 's', proof: '731904' });
    expect(request.mock.calls[3]?.[0].body).toEqual({ name: 'Key', credential: { id: 'c' }, proof: '731904' });
  });

  it('asks for the proof, mails it, and sends it with the code that turns the email method on', async () => {
    const props = card({ setup: { ...setupOff, yubikey: { keys: ['cccccccccccc'], nfc: false } } });
    const user = userEvent.setup();
    // The Set up buttons are, in order: Duo, email (YubiKey is on).
    await user.click(screen.getAllByRole('button', { name: 'Set up' })[1] as HTMLElement);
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
    await user.click(screen.getAllByRole('button', { name: 'Set up' })[1] as HTMLElement);
    expect(props.actions.askProof).not.toHaveBeenCalled();
    expect(screen.queryByLabelText('The code from the email')).not.toBeInTheDocument();
  });

  it('holds the Duo save back until the proof is typed, then sends it', async () => {
    const props = card({ setup: { ...setupOff, email: 'sam@example.co', duoServerKeys: true } });
    const user = userEvent.setup();
    await user.click(screen.getAllByRole('button', { name: 'Set up' })[1] as HTMLElement);
    expect(props.actions.askProof).toHaveBeenCalledTimes(1);
    const save = screen.getByRole('button', { name: /Use the server/ });
    expect(save).toBeDisabled();
    await user.type(screen.getByLabelText('The code from the email'), '731904');
    await user.click(screen.getByRole('button', { name: /Use the server/ }));
    expect(props.actions.duoSet).toHaveBeenCalledWith(null, '731904');
  });

  it('counts an authenticator app that is on as a second step', async () => {
    const props = card({ totpOn: true });
    const user = userEvent.setup();
    await user.click(screen.getAllByRole('button', { name: 'Set up' })[0] as HTMLElement);
    expect(props.actions.askProof).toHaveBeenCalledTimes(1);
    await user.type(screen.getByLabelText('Key 1'), 'ccccccccccccdefghijklmnopqrstuvwxyzabcdefghi');
    await user.type(screen.getByLabelText('The code from the email'), '731904');
    await user.click(screen.getByRole('button', { name: 'Save the keys' }));
    expect(props.actions.yubikeySet).toHaveBeenCalledWith(
      ['ccccccccccccdefghijklmnopqrstuvwxyzabcdefghi', '', '', '', ''],
      false,
      '731904',
    );
  });
});

describe('SecondStepsCard', () => {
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
    // The Set up buttons are, in order: YubiKey, Duo, email.
    await user.click(screen.getAllByRole('button', { name: 'Set up' })[2] as HTMLElement);
    await user.type(screen.getByLabelText('Address for the codes'), 'sam@example.co');
    await user.click(screen.getByRole('button', { name: 'Send a code' }));
    expect(props.actions.emailBegin).toHaveBeenCalledWith('sam@example.co');
    await user.type(await screen.findByLabelText('The code from the email'), '482913');
    await user.click(screen.getByRole('button', { name: 'Turn on' }));
    expect(props.actions.emailConfirm).toHaveBeenCalledWith('sam@example.co', '482913');
  });

  it('shows where the codes go and turns the method off', async () => {
    const props = card({ setup: { ...setupOff, email: 'sam@example.co' } });
    expect(screen.getByText('Codes go to sam@example.co')).toBeInTheDocument();
    const user = userEvent.setup();
    await user.click(screen.getByRole('button', { name: 'Turn off' }));
    expect(props.actions.emailOff).not.toHaveBeenCalled();
    await user.type(screen.getByLabelText('The code from the email'), '731904');
    await user.click(screen.getByRole('button', { name: 'Turn it off' }));
    expect(props.actions.emailOff).toHaveBeenCalledWith('731904');
  });

  it('says so when the server can not mail or check a YubiKey', () => {
    card({ setup: { ...setupOff, emailOffered: false, yubikeyOffered: false } });
    expect(screen.getByText(/can not send mail/)).toBeInTheDocument();
    expect(screen.getByText(/no Yubico API key/)).toBeInTheDocument();
  });

  it('sends the OTPs of the keys touched, and which keys are read over NFC', async () => {
    const props = card();
    const user = userEvent.setup();
    await user.click(screen.getAllByRole('button', { name: 'Set up' })[0] as HTMLElement);
    await user.type(screen.getByLabelText('Key 1'), 'ccccccccccccdefghijklmnopqrstuvwxyzabcdefghi');
    await user.click(screen.getByLabelText('These keys are read over NFC'));
    await user.click(screen.getByRole('button', { name: 'Save the keys' }));
    expect(props.actions.yubikeySet).toHaveBeenCalledWith(
      ['ccccccccccccdefghijklmnopqrstuvwxyzabcdefghi', '', '', '', ''],
      true,
    );
  });

  it('sets Duo up with the server keys when none are typed, else with the account keys', async () => {
    const props = card({ setup: { ...setupOff, duoServerKeys: true } });
    const user = userEvent.setup();
    await user.click(screen.getAllByRole('button', { name: 'Set up' })[1] as HTMLElement);
    await user.click(screen.getByRole('button', { name: /Use the server/ }));
    expect(props.actions.duoSet).toHaveBeenCalledWith(null);
  });

  it('sends the account’s own Duo keys', async () => {
    const props = card();
    const user = userEvent.setup();
    await user.click(screen.getAllByRole('button', { name: 'Set up' })[1] as HTMLElement);
    await user.type(screen.getByLabelText('API hostname'), 'api-1.duosecurity.com');
    await user.type(screen.getByLabelText('Client id (integration key)'), 'DIXX');
    await user.type(screen.getByLabelText('Client secret'), 'sekret');
    await user.click(screen.getByRole('button', { name: 'Save and turn on' }));
    expect(props.actions.duoSet).toHaveBeenCalledWith({
      host: 'api-1.duosecurity.com',
      clientId: 'DIXX',
      clientSecret: 'sekret',
    });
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
