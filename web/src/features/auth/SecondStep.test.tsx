import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { ApiError } from '@/api/errors';
import { renderWithIntl } from '@/test/render';
import { SecondStep } from './SecondStep';

function show(
  methods: string[],
  source: 'password' | 'sso' = 'password',
  onSendMail = vi.fn(async () => undefined as void),
) {
  const onCode = vi.fn();
  const onSecurityKey = vi.fn();
  const onOver = vi.fn();
  renderWithIntl(
    <SecondStep
      methods={methods}
      source={source}
      onCode={onCode}
      onSendMail={onSendMail}
      onSecurityKey={onSecurityKey}
      onOver={onOver}
    />,
  );
  return { onCode, onSecurityKey, onSendMail, onOver };
}

describe('SecondStep', () => {
  it('asks only for the security key when that is the only method', async () => {
    const { onSecurityKey } = show(['webauthn']);
    expect(screen.queryByLabelText('Code from your authenticator app')).toBeNull();
    await userEvent.setup({ delay: null }).click(screen.getByRole('button', { name: 'Use your security key' }));
    expect(onSecurityKey).toHaveBeenCalled();
  });

  it('asks only for the code when the account has an authenticator app', () => {
    show(['totp']);
    expect(screen.getByLabelText('Code from your authenticator app')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Use your security key' })).toBeNull();
  });

  it('offers both when the account has both', () => {
    show(['totp', 'webauthn'], 'sso');
    expect(screen.getByLabelText('Code from your authenticator app')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Use your security key' })).toBeInTheDocument();
  });

  it('mails a code at once when mail is the only way, and makes another wait', async () => {
    const { onSendMail, onCode } = show(['email']);
    expect(screen.queryByLabelText('Code from your authenticator app')).toBeNull();
    expect(onSendMail).toHaveBeenCalledTimes(1);
    expect(await screen.findByRole('button', { name: /Send another code in/ })).toBeDisabled();
    // Only what is known: the server took the request, and a newer code ends the older one.
    expect(screen.getByText(/asked to mail a code.*only the newest code works/)).toBeInTheDocument();
    const user = userEvent.setup({ delay: null });
    await user.type(screen.getByLabelText('Code from the mail'), '123456');
    await user.click(screen.getByRole('button', { name: 'Open the vault' }));
    expect(onCode).toHaveBeenCalledWith('123456', 'email');
  });

  it('offers every method that is on, and mails nothing until asked', async () => {
    const { onSendMail } = show(['totp', 'email', 'webauthn']);
    expect(screen.getByLabelText('Code from your authenticator app')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Use your security key' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Use your recovery code' })).toBeInTheDocument();
    expect(onSendMail).not.toHaveBeenCalled();
    await userEvent.setup({ delay: null }).click(screen.getByRole('button', { name: 'Mail me a code' }));
    expect(onSendMail).toHaveBeenCalledTimes(1);
  });

  it('goes back to the first step when the sign-in has expired before a code could be mailed', async () => {
    const expired = new ApiError(400, {
      type: 'urn:kemlock:problem:challenge-expired',
      title: 'expired',
      status: 400,
    });
    const { onOver } = show(
      ['email'],
      'password',
      vi.fn(async () => {
        throw expired;
      }),
    );
    await waitFor(() => expect(onOver).toHaveBeenCalledWith({ id: 'password.stepExpired' }));
  });

  it('asks for the recovery code when the server can answer no method', () => {
    show([]);
    expect(screen.getByLabelText('Recovery code')).toBeInTheDocument();
  });

  it('says a code was wrong under the box it was typed in, and keeps what was typed', async () => {
    renderWithIntl(
      <SecondStep
        methods={['totp']}
        source="password"
        error={{ id: 'error.codeWrong' }}
        onCode={() => undefined}
        onSendMail={async () => undefined}
        onSecurityKey={() => undefined}
        onOver={() => undefined}
      />,
    );
    const user = userEvent.setup();
    const app = screen.getByLabelText('Code from your authenticator app');
    await user.type(app, '000000');
    await user.click(screen.getByRole('button', { name: 'Open the vault' }));
    expect(screen.getByRole('alert')).toHaveTextContent('That code is wrong');
    expect(app).toHaveValue('000000');

    // Another method's box says nothing of it until a code is typed there.
    await user.click(screen.getByRole('button', { name: 'Use your recovery code' }));
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
    await user.type(screen.getByLabelText('Recovery code'), 'wrong-code');
    await user.click(screen.getByRole('button', { name: 'Open the vault' }));
    expect(screen.getByRole('alert')).toHaveTextContent('That recovery code is wrong');
  });

  it('says a failed security key beside the key, not under the recovery code box', async () => {
    const user = userEvent.setup({ delay: null });
    renderWithIntl(
      <SecondStep
        methods={['webauthn']}
        source="password"
        error={{ id: 'password.keyRejected' }}
        onCode={vi.fn()}
        onSendMail={vi.fn(async () => undefined)}
        onSecurityKey={vi.fn()}
        onOver={vi.fn()}
      />,
    );
    await user.click(screen.getByRole('button', { name: 'Use your security key' }));
    await user.click(screen.getByRole('button', { name: 'Use your recovery code' }));
    expect(screen.getByRole('textbox')).not.toHaveAccessibleDescription(/security key/);
    expect(screen.getByText(/That security key wasn't accepted/)).toBeInTheDocument();
  });
});
