import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import type { EmergencyApi, EmergencyGrantDto, GrantViewDto } from '@/api/emergency';
import { createTwoStepApi, enabledMethods } from '@/api/twoStep';
import { decodeB64, encodeB64, fromUtf8 } from '@/lib/b64url';
import { renderWithIntl } from '@/test/render';
import { makeBundleB64 } from '@/test/bundles';
import { fakeSharingCrypto } from '@/test/fake-space-crypto';
import type { EmergencyCardProps } from './EmergencyCard';
import { bundleIsGranteesOwn, confirmEmergencyContact, daysLeft, groupSecret } from './emergencyModel';
import { ProofMailProvider } from './proofMail';
import { SecurityView, type SecurityViewProps } from './SecurityView';

const GRANTOR = '70000000-0000-4000-8000-000000000001';
const CONTACT = '70000000-0000-4000-8000-000000000002';

function grant(over: Partial<EmergencyGrantDto> = {}): EmergencyGrantDto {
  return {
    id: 'g1',
    grantorId: GRANTOR,
    granteeEmail: 'jordan@example.co',
    granteeId: CONTACT,
    kind: 'takeover',
    waitDays: 7,
    state: 'accepted',
    recoveryInitiatedAt: null,
    dueAt: null,
    createdAt: '2026-11-01T00:00:00Z',
    updatedAt: '2026-11-01T00:00:00Z',
    ...over,
  };
}

function viewOf(over: Partial<EmergencyGrantDto> = {}, keys = true): GrantViewDto {
  return {
    grant: grant(over),
    grantorEmail: null,
    contactKeys: keys
      ? { publicBundle: makeBundleB64(CONTACT), bundleSignature: encodeB64(new Uint8Array(3)), keyVersion: 1 }
      : null,
  };
}

function emergencyProps(over: Partial<EmergencyCardProps> = {}): EmergencyCardProps {
  return {
    trustedContacts: [],
    grantors: [],
    confirming: null,
    released: null,
    askProof: vi.fn(),
    cryptoAvailable: true,
    busy: false,
    now: new Date('2026-11-22T00:00:00Z'),
    actions: {
      invite: vi.fn(),
      revoke: vi.fn(),
      startConfirm: vi.fn(),
      cancelConfirm: vi.fn(),
      confirm: vi.fn(),
      approve: vi.fn(async () => true),
      reject: vi.fn(),
      accept: vi.fn(),
      initiate: vi.fn(),
      getKey: vi.fn(),
    },
    ...over,
  };
}

/** The second-step card's props where a security key can answer a proof. */
function withKey(answer: unknown): NonNullable<SecurityViewProps['secondSteps']> {
  const ok = () => vi.fn(async () => true);
  return {
    setup: { email: null, emailOffered: true },
    securityKeys: [],
    securityKeysAvailable: false,
    hasRecoveryCode: true,
    busy: false,
    keyProof: vi.fn(async () => answer as never),
    actions: {
      addSecurityKey: ok(),
      askProof: ok(),
      removeSecurityKey: ok(),
      emailBegin: ok(),
      emailConfirm: ok(),
      emailOff: ok(),
      showRecoveryCode: vi.fn(async () => null),
    },
  };
}

function security(over: Partial<SecurityViewProps> = {}, emergency: Partial<EmergencyCardProps> = {}, mail = true) {
  const props: SecurityViewProps = {
    email: 'sam@example.co',
    host: 'vault.example.org',
    methods: [],
    totp: { open: false, enrol: undefined },
    busy: false,
    onStartTotp: vi.fn(),
    onCancelTotp: vi.fn(),
    onConfirmTotp: vi.fn(),
    emergency: emergencyProps(emergency),
    ...over,
  };
  renderWithIntl(
    <ProofMailProvider value={mail}>
      <SecurityView {...props} />
    </ProofMailProvider>,
  );
  return props;
}

describe('emergency helpers', () => {
  const keyVersion = async () => 3;

  it('group a secret in fours', () => {
    expect(groupSecret('KQ7M4XZPABCD')).toBe('KQ7M 4XZP ABCD');
  });

  it('count the days of the wait that are left', () => {
    const now = new Date('2026-11-22T00:00:00Z');
    expect(daysLeft('2026-11-25T00:00:00Z', now)).toBe(3);
    expect(daysLeft('2026-11-20T00:00:00Z', now)).toBe(0);
    expect(daysLeft(null, now)).toBeNull();
  });

  it('seal the root key to the contact’s signed bundle only after a consistent fingerprint', async () => {
    const crypto = fakeSharingCrypto();
    const api: Pick<EmergencyApi, 'confirm'> = { confirm: vi.fn(async () => grant({ state: 'confirmed' })) };
    const fp = { text: 'x', bytes: new Uint8Array(64), consistent: true };
    await confirmEmergencyContact({ api, crypto, keyVersion }, viewOf(), fp);
    expect(crypto.calls).toEqual(['sealEmergencyKey']);
    // The server refuses a box of an older root key only if it is told which one this is.
    expect(vi.mocked(api.confirm).mock.calls[0]?.[2]).toBe(3);
    const sealed = vi.mocked(api.confirm).mock.calls[0]?.[1] ?? '';
    expect(fromUtf8(decodeB64(sealed))).toBe(`root>emergency-access>${CONTACT}>${decodeB64(makeBundleB64(CONTACT)).length}`);
    await expect(confirmEmergencyContact({ api, crypto, keyVersion }, viewOf(), { ...fp, consistent: false })).rejects.toThrow();
    await expect(confirmEmergencyContact({ api, crypto, keyVersion }, viewOf({}, false), fp)).rejects.toThrow();
    expect(api.confirm).toHaveBeenCalledTimes(1);
  });

  it('seal nothing to a bundle that is another account’s, or to a grant with no account', async () => {
    const crypto = fakeSharingCrypto();
    const api: Pick<EmergencyApi, 'confirm'> = { confirm: vi.fn(async () => grant({ state: 'confirmed' })) };
    const fp = { text: 'x', bytes: new Uint8Array(64), consistent: true };
    const stranger = '70000000-0000-4000-8000-0000000000ff';
    await expect(
      confirmEmergencyContact({ api, crypto, keyVersion }, viewOf({ granteeId: stranger }), fp),
    ).rejects.toThrow(/another account/);
    await expect(confirmEmergencyContact({ api, crypto, keyVersion }, viewOf({ granteeId: null }), fp)).rejects.toThrow(
      /no account/,
    );
    expect(crypto.calls).toEqual([]);
    expect(api.confirm).not.toHaveBeenCalled();
  });

  it('know whether a contact’s bundle is the grantee’s own', () => {
    expect(bundleIsGranteesOwn(viewOf())).toBe(true);
    expect(bundleIsGranteesOwn(viewOf({ granteeId: GRANTOR }))).toBe(false);
    expect(bundleIsGranteesOwn(viewOf({ granteeId: null }))).toBe(false);
    expect(bundleIsGranteesOwn(viewOf({}, false))).toBe(false);
  });
});

describe('the account’s two-step methods', () => {
  it('are read from the server, so they are right after any sign-in', async () => {
    const request = vi.fn(async () => ({
      methods: [
        { method: 'email', enabled: true },
        { method: 'totp', enabled: true },
        { method: 'yubikey', enabled: false },
      ],
      recoveryCodes: true,
    }));
    const list = await createTwoStepApi({ request } as never).list();
    expect(request).toHaveBeenCalledWith({ method: 'GET', path: '/kem/v1/account/two-step' });
    expect(enabledMethods(list)).toEqual(['email', 'totp']);
  });

  it('leave the authenticator off when it was set up and switched off', () => {
    const methods = enabledMethods({ methods: [{ method: 'totp', enabled: false }], recoveryCodes: false });
    security({ methods });
    expect(screen.getByText('Off')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Set up' })).toBeInTheDocument();
  });
});

describe('SecurityView', () => {
  it('names the account and lists the two-step methods', () => {
    security();
    expect(screen.getByRole('heading', { name: 'Account security', level: 1 })).toBeInTheDocument();
    expect(screen.getByText(/sam@example.co/)).toBeInTheDocument();
    expect(screen.getByText('Authenticator app')).toBeInTheDocument();
    expect(screen.getByText('Off')).toBeInTheDocument();
    expect(screen.getByText('Email code')).toBeInTheDocument();
    expect(screen.queryByText('YubiKey OTP')).not.toBeInTheDocument();
    expect(screen.queryByText('Duo')).not.toBeInTheDocument();
  });

  it('shows the fingerprint others are told to compare here, in numbered groups', () => {
    security({ ownFingerprint: '58184 62640 83049' });
    const card = screen.getByRole('region', { name: "Your account's key fingerprint" });
    expect(within(card).getAllByRole('listitem').map((group) => group.textContent)).toEqual([
      '1Group 1: 58184',
      '2Group 2: 62640',
      '3Group 3: 83049',
    ]);
  });

  it('does not offer or crash on a legacy YubiKey or Duo method the server still lists', () => {
    const methods = enabledMethods({
      methods: [
        { method: 'yubikey', enabled: true },
        { method: 'duo', enabled: true },
      ],
      recoveryCodes: false,
    });
    security({ methods });
    expect(screen.getByRole('heading', { name: 'Account security', level: 1 })).toBeInTheDocument();
    expect(screen.queryByText('YubiKey OTP')).not.toBeInTheDocument();
    expect(screen.queryByText('Duo')).not.toBeInTheDocument();
  });

  it('shows the authenticator as on, without a way to set it up again', () => {
    security({ methods: ['totp'] });
    expect(screen.getByText('On')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Set up' })).not.toBeInTheDocument();
  });

  it('starts enrolment, shows the key to type and confirms a code', async () => {
    const props = security({ totp: { open: true, enrol: { secret: 'KQ7M4XZPABCD', uri: 'otpauth://totp/Kemlock:sam?secret=KQ7M4XZPABCD' } } });
    expect(screen.getByRole('img', { name: 'QR code for sam@example.co on vault.example.org' })).toBeInTheDocument();
    expect(screen.getByText('KQ7M 4XZP ABCD')).toBeInTheDocument();
    const user = userEvent.setup();
    await user.type(screen.getByLabelText('Code from your authenticator app'), '123456');
    await user.click(screen.getByRole('button', { name: 'Turn on two-step login' }));
    await vi.waitFor(() => expect(props.onConfirmTotp).toHaveBeenCalledWith('123456'));
  });

  it('goes to the box that comes first, and gives up without turning anything on', async () => {
    const enrol = { secret: 'KQ7M4XZPABCD', uri: 'otpauth://totp/Kemlock:sam?secret=KQ7M4XZPABCD' }; // gitleaks:allow (a made-up test secret)
    const props = security({ methods: ['email'], totp: { open: true, enrol } });
    expect(screen.getByLabelText('Code from your authenticator app')).not.toHaveFocus();
    await userEvent.setup().click(screen.getByRole('button', { name: 'Cancel' }));
    expect(props.onCancelTotp).toHaveBeenCalled();
    expect(props.onConfirmTotp).not.toHaveBeenCalled();
  });

  it('asks for a proof before an app is added beside another second step', async () => {
    const enrol = { secret: 'KQ7M4XZPABCD', uri: 'otpauth://totp/Kemlock:sam?secret=KQ7M4XZPABCD' };
    const props = security({ methods: ['email'], totp: { open: true, enrol } });
    const user = userEvent.setup();
    await user.type(screen.getByLabelText('The code from the email'), 'ABCD EFGH');
    await user.type(screen.getByLabelText('Code from your authenticator app'), '123456');
    await user.click(screen.getByRole('button', { name: 'Turn on two-step login' }));
    await vi.waitFor(() => expect(props.onConfirmTotp).toHaveBeenCalledWith('123456', 'ABCD EFGH'));
  });

  it('asks the recovery code or a key, not an emailed code, to add the app beside a key on a server without mail', async () => {
    const enrol = { secret: 'KQ7M4XZPABCD', uri: 'otpauth://totp/Kemlock:sam?secret=KQ7M4XZPABCD' }; // gitleaks:allow (a made-up test secret)
    const props = security({ methods: ['webauthn'], totp: { open: true, enrol } }, {}, false);
    expect(screen.getByText(/enter your recovery code, or use a security key/)).toBeInTheDocument();
    expect(screen.queryByLabelText('The code from the email')).not.toBeInTheDocument();
    const user = userEvent.setup();
    await user.type(screen.getByLabelText('Your recovery code'), 'ABCD EFGH');
    await user.type(screen.getByLabelText('Code from your authenticator app'), '123456');
    await user.click(screen.getByRole('button', { name: 'Turn on two-step login' }));
    await vi.waitFor(() => expect(props.onConfirmTotp).toHaveBeenCalledWith('123456', 'ABCD EFGH'));
  });

  it('asks the master password to turn the app on when no second step is on', async () => {
    const enrol = { secret: 'KQ7M4XZPABCD', uri: 'otpauth://totp/Kemlock:sam?secret=KQ7M4XZPABCD' }; // gitleaks:allow (a made-up test secret)
    const props = security({ methods: [], proofNeeded: true, passwordProof: true, totp: { open: true, enrol } });
    const user = userEvent.setup();
    await user.type(screen.getByLabelText('Code from your authenticator app'), '123456');
    // Nothing goes without the proof.
    expect(screen.getByRole('button', { name: 'Turn on two-step login' })).toBeDisabled();
    await user.type(screen.getByLabelText('Your master password, to prove it is you'), 'correct horse');
    await user.click(screen.getByRole('button', { name: 'Turn on two-step login' }));
    await vi.waitFor(() =>
      expect(props.onConfirmTotp).toHaveBeenCalledWith('123456', { masterPassword: 'correct horse' }),
    );
  });

  it('asks a key, not a code, to turn the app on where there is no password and no second step', async () => {
    const enrol = { secret: 'KQ7M4XZPABCD', uri: 'otpauth://totp/Kemlock:sam?secret=KQ7M4XZPABCD' }; // gitleaks:allow (a made-up test secret)
    const answer = { webauthn: { id: 'c' } };
    const props = security({
      methods: [],
      proofNeeded: true,
      keyOnly: true,
      secondSteps: withKey(answer),
      totp: { open: true, enrol },
    });
    const user = userEvent.setup();
    expect(screen.queryByLabelText('The code from the email')).not.toBeInTheDocument();
    expect(screen.getByText(/Use one of your keys/)).toBeInTheDocument();
    await user.type(screen.getByLabelText('Code from your authenticator app'), '123456');
    await user.click(screen.getByRole('button', { name: 'Use your key' }));
    await user.click(screen.getByRole('button', { name: 'Turn on two-step login' }));
    await vi.waitFor(() => expect(props.onConfirmTotp).toHaveBeenCalledWith('123456', answer));
  });

  it('holds the app behind "add a passkey first" where the account has nothing to prove it with', () => {
    const props = security({ methods: [], passkeyFirst: true });
    expect(screen.getByText(/Add a passkey first/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Set up' })).toBeDisabled();
    expect(props.onStartTotp).not.toHaveBeenCalled();
  });

  it('offers to sign in again when the first passkey was refused as not fresh', async () => {
    const onSignInAgain = vi.fn();
    security({ methods: [], error: { id: 'error.signInAgain' }, onSignInAgain });
    expect(screen.getByText(/needs a recent sign-in/)).toBeInTheDocument();
    await userEvent.setup().click(screen.getByRole('button', { name: 'Sign in again' }));
    expect(onSignInAgain).toHaveBeenCalledOnce();
  });

  it('offers no sign-in button for another error', () => {
    security({ methods: [], error: { id: 'error.generic' }, onSignInAgain: vi.fn() });
    expect(screen.queryByRole('button', { name: 'Sign in again' })).not.toBeInTheDocument();
  });

  it('offers no master password beside another second step: that step proves it', () => {
    security({
      methods: ['email'],
      totp: { open: true, enrol: { secret: 'KQ7M4XZPABCD', uri: 'otpauth://totp/x' } },
    });
    expect(screen.queryByRole('button', { name: 'Use my master password' })).not.toBeInTheDocument();
  });

  it('asks for no proof when no other second step is on', () => {
    security({ methods: [], totp: { open: true, enrol: { secret: 'KQ7M4XZPABCD', uri: 'otpauth://totp/x' } } });
    expect(screen.queryByLabelText('The code from the email')).not.toBeInTheDocument();
  });

  it('opens enrolment from the Set up button', async () => {
    const props = security();
    await userEvent.setup().click(screen.getByRole('button', { name: 'Set up' }));
    expect(props.onStartTotp).toHaveBeenCalled();
  });

  it('says a failed read of the second steps and reads again, instead of hiding the status', async () => {
    const retry = vi.fn();
    security({ methods: undefined, loadFailed: { retry } });
    expect(screen.getByRole('alert')).toHaveTextContent(/could not read which second steps are on/);
    // Nothing is shown as off, and nothing offers a set-up, while it is not known.
    expect(screen.queryByText('Off')).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Set up' })).not.toBeInTheDocument();
    await userEvent.setup().click(screen.getByRole('button', { name: 'Try again' }));
    expect(retry).toHaveBeenCalled();
  });

  it('turns the authenticator app off on a fresh proof', async () => {
    const onTurnOffTotp = vi.fn(async () => true);
    security({ methods: ['totp'], onTurnOffTotp });
    const user = userEvent.setup();
    await user.click(screen.getByRole('button', { name: 'Turn off' }));
    expect(onTurnOffTotp).not.toHaveBeenCalled();
    await user.type(screen.getByLabelText('The code from the email'), ' 123456 ');
    await user.click(screen.getByRole('button', { name: 'Turn it off' }));
    await vi.waitFor(() => expect(onTurnOffTotp).toHaveBeenCalledWith('123456'));
  });

  it('drops a security key\'s answer when turning the app off failed, and keeps a typed code', async () => {
    const answer = { webauthn: { id: 'c' } };
    const onTurnOffTotp = vi.fn(async () => false);
    security({ methods: ['totp'], onTurnOffTotp, secondSteps: withKey(answer) });
    const user = userEvent.setup();
    await user.click(screen.getByRole('button', { name: 'Turn off' }));
    await user.click(screen.getByRole('button', { name: 'Use a security key' }));
    await user.click(await screen.findByRole('button', { name: 'Turn it off' }));
    await vi.waitFor(() => expect(onTurnOffTotp).toHaveBeenCalledWith(answer));
    // The answer worked once: the code field is back, and the button waits for a new proof.
    expect(await screen.findByLabelText('The code from the email')).toBeInTheDocument();
    expect(screen.queryByText(/Security key confirmed/)).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Turn it off' })).toBeDisabled();
    // A typed code stays for another try.
    await user.type(screen.getByLabelText('The code from the email'), '123456');
    await user.click(screen.getByRole('button', { name: 'Turn it off' }));
    await vi.waitFor(() => expect(onTurnOffTotp).toHaveBeenLastCalledWith('123456'));
    expect(screen.getByLabelText('The code from the email')).toHaveValue('123456');
  });

  it('drops a security key\'s answer when adding the app beside another step failed', async () => {
    const answer = { webauthn: { id: 'c' } };
    const onConfirmTotp = vi.fn(async () => false);
    const enrol = { secret: 'KQ7M4XZPABCD', uri: 'otpauth://totp/Kemlock:sam?secret=KQ7M4XZPABCD' };
    security({ methods: ['email'], totp: { open: true, enrol }, onConfirmTotp, secondSteps: withKey(answer) });
    const user = userEvent.setup();
    await user.click(screen.getByRole('button', { name: 'Use a security key' }));
    await user.type(screen.getByLabelText('Code from your authenticator app'), '123456');
    await user.click(screen.getByRole('button', { name: 'Turn on two-step login' }));
    await vi.waitFor(() => expect(onConfirmTotp).toHaveBeenCalledWith('123456', answer));
    expect(await screen.findByLabelText('The code from the email')).toBeInTheDocument();
    expect(screen.queryByText(/Security key confirmed/)).not.toBeInTheDocument();
  });

  it('says a code was mailed to turn the app off only where the server mails', async () => {
    const onTurnOffTotp = vi.fn(async () => true);
    security({ methods: ['totp'], onTurnOffTotp });
    await userEvent.setup().click(screen.getByRole('button', { name: 'Turn off' }));
    expect(screen.getByText(/we mailed a code to your address/)).toBeInTheDocument();
  });

  it('does not claim a mailed code to turn the app off where the server sends no mail', async () => {
    const onTurnOffTotp = vi.fn(async () => true);
    security({ methods: ['totp'], onTurnOffTotp }, {}, false);
    await userEvent.setup().click(screen.getByRole('button', { name: 'Turn off' }));
    expect(screen.queryByText(/we mailed a code/)).not.toBeInTheDocument();
    expect(screen.getByText(/This server doesn't send mail/)).toBeInTheDocument();
  });

  it('does not claim a mailed code to add the app beside another step where the server sends no mail', () => {
    const totp = { open: true, enrol: { secret: 'KQ7M4XZPABCD', uri: 'otpauth://totp/x?secret=KQ7M4XZPABCD' } };
    security({ methods: ['email'], totp }, {}, false);
    expect(screen.queryByText(/We mailed one to your address/)).not.toBeInTheDocument();
    expect(screen.getByText(/This server doesn't send mail/)).toBeInTheDocument();
  });

  it('says a code was mailed to add the app beside another step where the server mails', () => {
    const totp = { open: true, enrol: { secret: 'KQ7M4XZPABCD', uri: 'otpauth://totp/x?secret=KQ7M4XZPABCD' } };
    security({ methods: ['email'], totp });
    expect(screen.getByText(/We mailed one to your address/)).toBeInTheDocument();
  });
});

describe('EmergencyCard', () => {
  it('says so where the server can send no mail, and nothing where it does not say', () => {
    security({}, { mailConfigured: false });
    expect(screen.getByText(/This server can't send mail, so nothing is sent to you/)).toBeInTheDocument();
  });

  it('says nothing of mail where the server does not say', () => {
    security({}, {});
    expect(screen.queryByText(/This server can't send mail, so nothing/)).not.toBeInTheDocument();
  });

  it('lists contacts with their state and invites a new one', async () => {
    const props = security({}, { trustedContacts: [viewOf({ state: 'confirmed' })] });
    expect(screen.getByText('jordan@example.co')).toBeInTheDocument();
    expect(screen.getByText('Confirmed')).toBeInTheDocument();
    const user = userEvent.setup();
    await user.click(screen.getByRole('button', { name: 'Add a contact' }));
    await user.type(screen.getByLabelText('Their email'), 'priya@example.co');
    // A contact is only ever invited to view.
    expect(screen.queryByLabelText('What they can do')).not.toBeInTheDocument();
    await user.clear(screen.getByLabelText('Days to wait, 1 to 90'));
    await user.type(screen.getByLabelText('Days to wait, 1 to 90'), '14');
    await user.click(screen.getByRole('button', { name: 'Send the invitation' }));
    expect(props.emergency.actions.invite).toHaveBeenCalledWith({
      email: 'priya@example.co',
      kind: 'view',
      waitDays: 14,
    });
  });

  it('holds the invitation until there is an email and a wait of 1 to 90 days', async () => {
    security({}, { trustedContacts: [viewOf({ state: 'confirmed' })] });
    const user = userEvent.setup();
    await user.click(screen.getByRole('button', { name: 'Add a contact' }));
    const send = screen.getByRole('button', { name: 'Send the invitation' });
    expect(send).toBeDisabled();
    await user.type(screen.getByLabelText('Their email'), 'priya@example.co');
    expect(send).toBeEnabled();
    const wait = screen.getByLabelText('Days to wait, 1 to 90');
    expect(wait).toHaveAttribute('min', '1');
    expect(wait).toHaveAttribute('max', '90');
    await user.clear(wait);
    await user.type(wait, '91');
    expect(send).toBeDisabled();
    await user.clear(wait);
    await user.type(wait, '90');
    expect(send).toBeEnabled();
  });

  it('keeps the invitation form and what was typed when the invitation fails', async () => {
    const invite = vi.fn().mockResolvedValue(false);
    security({}, { trustedContacts: [viewOf({ state: 'confirmed' })], actions: { ...emergencyProps().actions, invite } });
    const user = userEvent.setup();
    await user.click(screen.getByRole('button', { name: 'Add a contact' }));
    await user.type(screen.getByLabelText('Their email'), 'priya@example.co');
    await user.click(screen.getByRole('button', { name: 'Send the invitation' }));
    expect(invite).toHaveBeenCalled();
    expect(screen.getByLabelText('Their email')).toHaveValue('priya@example.co');
  });

  it('starts the confirmation of an accepted contact', async () => {
    const view = viewOf();
    const props = security({}, { trustedContacts: [view] });
    await userEvent.setup().click(screen.getByRole('button', { name: 'Confirm jordan@example.co' }));
    expect(props.emergency.actions.startConfirm).toHaveBeenCalledWith(view);
  });

  it('shows the contact’s fingerprint and confirms only on "It matches"', async () => {
    const props = security(
      {},
      {
        trustedContacts: [viewOf()],
        confirming: {
          view: viewOf(),
          fingerprint: { text: '11111 22222 33333 44444 55555 66666 77777 88888 99999 00000 11111 22222', bytes: new Uint8Array(64), consistent: true },
        },
      },
    );
    // The page leaves out the group it asks for.
    expect(screen.getByLabelText("Fingerprint of jordan@example.co's keys")).toHaveTextContent(/^11111 22222 .* 11111 \?{5}$/);
    // Not pressed blindly: the last group has to be typed first.
    const user = userEvent.setup();
    expect(screen.getByRole('button', { name: 'It matches' })).toBeDisabled();
    await user.type(screen.getByLabelText(/Type the last group of digits/), '11111');
    expect(screen.getByRole('button', { name: 'It matches' })).toBeDisabled();
    await user.clear(screen.getByLabelText(/Type the last group of digits/));
    await user.type(screen.getByLabelText(/Type the last group of digits/), '22222');
    await user.click(screen.getByRole('button', { name: 'It matches' }));
    expect(props.emergency.actions.confirm).toHaveBeenCalled();
  });

  it('lets the owner refuse or approve a running request, with the days left', async () => {
    const props = security(
      {},
      { trustedContacts: [viewOf({ state: 'recovery-initiated', dueAt: '2026-11-25T00:00:00Z' })] },
    );
    expect(screen.getByText(/3 days left/)).toBeInTheDocument();
    const user = userEvent.setup();
    await user.click(screen.getByRole('button', { name: 'Refuse the request of jordan@example.co' }));
    expect(props.emergency.actions.reject).toHaveBeenCalledWith('g1');
    await user.click(screen.getByRole('button', { name: 'Approve the request of jordan@example.co' }));
    // One press releases nothing: a warning and a fresh proof come first.
    expect(props.emergency.actions.approve).not.toHaveBeenCalled();
    expect(props.emergency.askProof).toHaveBeenCalled();
    const form = screen.getByRole('form', { name: 'Give jordan@example.co your vault now?' });
    const release = within(form).getByRole('button', { name: 'Release the key' });
    expect(release).toBeDisabled();
    await user.type(within(form).getByRole('textbox'), ' 123456 ');
    await user.click(release);
    expect(props.emergency.actions.approve).toHaveBeenCalledWith('g1', '123456');
  });

  it('removes a contact', async () => {
    const props = security({}, { trustedContacts: [viewOf()] });
    const user = userEvent.setup();
    await user.click(screen.getByRole('button', { name: 'Remove jordan@example.co' }));
    // Nothing is removed until the dialog is answered.
    expect(props.emergency.actions.revoke).not.toHaveBeenCalled();
    const dialog = screen.getByRole('dialog', { name: 'Remove jordan@example.co as an emergency contact?' });
    await user.click(within(dialog).getByRole('button', { name: 'Cancel' }));
    expect(props.emergency.actions.revoke).not.toHaveBeenCalled();
    await user.click(await screen.findByRole('button', { name: 'Remove jordan@example.co' }));
    await user.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Remove' }));
    expect(props.emergency.actions.revoke).toHaveBeenCalledWith('g1');
  });

  it('shows the contact’s side: accept, ask, and get the key', async () => {
    const accept = { ...viewOf({ state: 'invited' }), grantorEmail: 'sam@example.co' };
    const ask = { ...viewOf({ id: 'g2', state: 'confirmed' }), grantorEmail: 'ana@example.co' };
    const done = { ...viewOf({ id: 'g3', state: 'approved' }), grantorEmail: 'lee@example.co' };
    const props = security({}, { grantors: [accept, ask, done] });
    const user = userEvent.setup();
    await user.click(screen.getByRole('button', { name: 'Accept the invitation of sam@example.co' }));
    expect(props.emergency.actions.accept).toHaveBeenCalledWith('g1');
    await user.click(screen.getByRole('button', { name: 'Ask ana@example.co for access' }));
    expect(props.emergency.actions.initiate).toHaveBeenCalledWith('g2');
    await user.click(screen.getByRole('button', { name: 'View the vault of lee@example.co' }));
    expect(props.emergency.actions.getKey).toHaveBeenCalledWith('g3');
  });

  it('tells the contact that an ended wait still needs a warning to reach the owner', () => {
    const asked = (over: Partial<EmergencyGrantDto>) => ({
      ...viewOf({ state: 'recovery-initiated', dueAt: '2026-11-21T00:00:00Z', ...over }),
      grantorEmail: 'ana@example.co',
    });
    security({}, { grantors: [asked({ ownerTold: false })] });
    expect(screen.getByText(/Access opens a day after a warning has reached the owner/)).toBeInTheDocument();
  });

  it.each<[string, Partial<EmergencyGrantDto>]>([
    ['the owner was warned', { ownerTold: true, dueAt: '2026-11-21T00:00:00Z' }],
    ['an older server says nothing', { dueAt: '2026-11-21T00:00:00Z' }],
    ['the wait still runs', { ownerTold: false, dueAt: '2026-11-25T00:00:00Z' }],
  ])('says nothing of a warning when %s', (_, over) => {
    security({}, { grantors: [{ ...viewOf({ state: 'recovery-initiated', ...over }), grantorEmail: 'ana@example.co' }] });
    expect(screen.queryByText(/a day after a warning has reached/)).not.toBeInTheDocument();
  });

  it('lets a refused contact ask again', async () => {
    const refused = { ...viewOf({ state: 'rejected' }), grantorEmail: 'ana@example.co' };
    const props = security({}, { grantors: [refused] });
    await userEvent.setup().click(screen.getByRole('button', { name: 'Ask ana@example.co for access' }));
    expect(props.emergency.actions.initiate).toHaveBeenCalledWith('g1');
  });

  it('shows the released vault, and tells an old take-over grant it only views', () => {
    security({}, { released: { grantor: 'lee@example.co', kind: 'takeover' }, releasedVault: <p>their items</p> });
    expect(screen.getByText("lee@example.co's vault")).toBeInTheDocument();
    expect(screen.getByText(/Taking over an account is no longer offered/)).toBeInTheDocument();
    expect(screen.getByText('their items')).toBeInTheDocument();
  });
});
