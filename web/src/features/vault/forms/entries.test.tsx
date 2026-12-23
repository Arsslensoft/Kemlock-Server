import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { renderWithIntl } from '@/test/render';
import type { VaultItem } from '../vault';
import { timeAgo } from '../kinds';
import { itemName } from '../vault';
import { BackupCodesForm, backupCodesDefaults, backupCodesFields, parseCodes } from './backupCodes';
import { CardForm, cardDefaults, cardFields, parseCardExpiry } from './card';
import { IdentityForm, identityDefaults, identityFields } from './identity';
import { OtpForm, otpDefaults, otpFields } from './otp';

function item(kind: string, data: Record<string, unknown>): VaultItem {
  return {
    id: 'i1',
    owner: 'user:u1',
    kind,
    revision: 3,
    keyVersion: 1,
    data,
    sizes: { ciphertext: 0, itemKey: 0 },
  };
}

describe('OtpForm', () => {
  it('wants a valid secret', async () => {
    const onSubmit = vi.fn();
    renderWithIntl(<OtpForm initial={otpDefaults()} onSubmit={onSubmit} onCancel={vi.fn()} submitLabel="Save" />);
    const user = userEvent.setup({ delay: null });
    await user.type(screen.getByLabelText('Issuer'), 'GitHub');
    await user.type(screen.getByLabelText('Secret key'), 'not base32!');
    await user.click(screen.getByRole('button', { name: 'Save' }));
    expect(await screen.findByText(/isn't a valid secret/, {}, { timeout: 4000 })).toBeInTheDocument();
    expect(onSubmit).not.toHaveBeenCalled();
  });

  it('submits a code', async () => {
    const onSubmit = vi.fn();
    renderWithIntl(<OtpForm initial={otpDefaults()} onSubmit={onSubmit} onCancel={vi.fn()} submitLabel="Save" />);
    const user = userEvent.setup({ delay: null });
    await user.type(screen.getByLabelText('Issuer'), 'GitHub');
    await user.type(screen.getByLabelText('Secret key'), 'jbsw y3dp ehpk 3pxp');
    await user.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(onSubmit).toHaveBeenCalledOnce());
    expect(onSubmit.mock.calls[0]?.[0]).toMatchObject({ issuer: 'GitHub', type: 'totp', digits: '6', period: '30' });
  });

  it('writes the keys of OtpAccount.toJson', () => {
    const fields = otpFields({ ...otpDefaults(), issuer: 'GitHub', label: 'sam', secret: 'jbsw y3dp ehpk 3pxp' });
    expect(fields).toMatchObject({
      type: 'totp',
      issuer: 'GitHub',
      label: 'sam',
      secret: 'JBSWY3DPEHPK3PXP',
      algorithm: 'SHA1',
      digits: 6,
      period: 30,
    });
    expect(fields['counter']).toBeUndefined();
    expect(typeof fields['addedAt']).toBe('number');
  });

  it('keeps the id and addedAt of an edited code, and a counter only for HOTP', () => {
    const existing = item('otp', { id: 'a1', addedAt: 5, issuer: 'X', label: '', secret: 'JBSWY3DP', type: 'hotp', counter: 4 });
    const values = otpDefaults(existing);
    expect(values.counter).toBe('4');
    const fields = otpFields({ ...values, counter: '9' }, existing);
    expect(fields['id']).toBeUndefined();
    expect(fields['addedAt']).toBeUndefined();
    expect(fields['counter']).toBe(9);
  });
});

describe('BackupCodesForm', () => {
  it('wants at least one code', async () => {
    const onSubmit = vi.fn();
    renderWithIntl(
      <BackupCodesForm initial={backupCodesDefaults()} onSubmit={onSubmit} onCancel={vi.fn()} submitLabel="Save" />,
    );
    const user = userEvent.setup({ delay: null });
    await user.type(screen.getByLabelText('Service'), 'GitHub');
    await user.click(screen.getByRole('button', { name: 'Save' }));
    expect(await screen.findByText(/This is required/, {}, { timeout: 4000 })).toBeInTheDocument();
    expect(onSubmit).not.toHaveBeenCalled();
  });

  it('writes {code, used} entries and keeps what the app wrote on known codes', () => {
    const existing = item('backup-codes', {
      id: 'b1',
      serviceName: 'GitHub',
      codes: [
        { code: 'aaaa-1111', used: true, usedAt: 99 },
        { code: 'bbbb-2222', used: false },
      ],
    });
    const values = { ...backupCodesDefaults(existing), codes: 'aaaa-1111\n\n cccc-3333 \n' };
    expect(parseCodes(values.codes)).toEqual(['aaaa-1111', 'cccc-3333']);
    expect(backupCodesFields(values, existing)['codes']).toEqual([
      { code: 'aaaa-1111', used: true, usedAt: 99 },
      { code: 'cccc-3333', used: false },
    ]);
  });
});

describe('CardForm', () => {
  it('reads expiry the way the app does', () => {
    expect(parseCardExpiry('05/29')).toEqual({ month: 5, year: 2029 });
    expect(parseCardExpiry('5/2029')).toEqual({ month: 5, year: 2029 });
    expect(parseCardExpiry('0529')).toEqual({ month: 5, year: 2029 });
    expect(parseCardExpiry('13/29')).toEqual({ year: 2029 });
    expect(parseCardExpiry('x')).toEqual({});
  });

  it('wants a number or a cardholder', async () => {
    const onSubmit = vi.fn();
    renderWithIntl(<CardForm initial={cardDefaults()} onSubmit={onSubmit} onCancel={vi.fn()} submitLabel="Save" />);
    const user = userEvent.setup({ delay: null });
    await user.type(screen.getByLabelText('Name'), 'Everyday Visa');
    await user.click(screen.getByRole('button', { name: 'Save' }));
    expect(await screen.findByText(/number or a cardholder/, {}, { timeout: 4000 })).toBeInTheDocument();
    expect(onSubmit).not.toHaveBeenCalled();
  });

  it('writes digits only, expMonth and a four-digit expYear', () => {
    const fields = cardFields({
      ...cardDefaults(),
      name: 'Everyday Visa',
      number: '4111-1111 1111-1111',
      expiry: '05/29',
      code: '123',
    });
    expect(fields).toMatchObject({ name: 'Everyday Visa', number: '4111111111111111', expMonth: 5, expYear: 2029, code: '123' });
    expect(fields['cardholder']).toBeUndefined();
  });

  it('opens with the stored expiry', () => {
    const values = cardDefaults(item('card', { name: 'V', number: '4111', expMonth: 5, expYear: 2029 }));
    expect(values.expiry).toBe('05/2029');
  });
});

describe('IdentityForm', () => {
  it('wants a name and a valid email', async () => {
    const onSubmit = vi.fn();
    renderWithIntl(
      <IdentityForm initial={identityDefaults()} onSubmit={onSubmit} onCancel={vi.fn()} submitLabel="Save" />,
    );
    const user = userEvent.setup({ delay: null });
    await user.type(screen.getByLabelText('Email'), 'nope');
    await user.click(screen.getByRole('button', { name: 'Save' }));
    expect(await screen.findByText(/This is required/, {}, { timeout: 4000 })).toBeInTheDocument();
    expect(onSubmit).not.toHaveBeenCalled();
  });

  it('writes the address object only when it has something, and keeps documents', () => {
    const existing = item('identity', {
      id: 'd1',
      name: 'Sam',
      documents: [{ id: 'x', type: 'passport', number: 'P1' }],
      address: { city: 'Tunis', country: 'TN', extraKey: 1 },
    });
    const values = { ...identityDefaults(existing), line1: '1 Rue X', city: '' };
    const fields = identityFields(values, existing);
    expect(fields['address']).toEqual({ extraKey: 1, lines: ['1 Rue X'], country: 'TN' });
    expect('documents' in fields).toBe(false);
    expect(identityFields({ ...identityDefaults(), name: 'Blank' })['address']).toBeUndefined();
  });
});

describe('what a form cannot show', () => {
  it('keeps a card expiry that is only a month or only a year', () => {
    for (const part of [{ expMonth: 5 }, { expYear: 2031 }]) {
      const card = item('card', { name: 'Visa', cardholder: 'A', ...part });
      expect(cardFields(cardDefaults(card), card)).toMatchObject(part);
    }
    // Both parts are in the box: emptying it removes them.
    const whole = item('card', { name: 'Visa', cardholder: 'A', expMonth: 5, expYear: 2031 });
    const cleared = cardFields({ ...cardDefaults(whole), expiry: '' }, whole);
    expect(cleared['expMonth']).toBeUndefined();
    expect(cleared['expYear']).toBeUndefined();
  });

  it('keeps the address lines after the third', () => {
    const person = item('identity', { name: 'Me', address: { lines: ['a', 'b', 'c', 'd', 'e'] } });
    const fields = identityFields({ ...identityDefaults(person), line2: 'B' }, person);
    expect(fields['address']).toEqual({ lines: ['a', 'B', 'c', 'd', 'e'] });
  });
});

describe('itemName', () => {
  it('names codes by issuer and account, and backup codes by service', () => {
    expect(itemName(item('otp', { issuer: 'GitHub', label: 'sam' }))).toBe('GitHub: sam');
    expect(itemName(item('backup-codes', { serviceName: 'Google' }))).toBe('Google');
    expect(itemName(item('card', {}))).toBe('card');
    expect(itemName(item('passkey', { rpId: 'bank.example' }))).toBe('bank.example');
    expect(itemName(item('passkey', { rpId: 'bank.example', rpName: 'My Bank' }))).toBe('My Bank');
    expect(itemName(item('passkey', { rpId: 'bank.example', rpName: 'My Bank', label: 'Work key' }))).toBe('Work key');
  });
});

describe('entry id', () => {
  it('does not set an entry id of its own; saveItem uses the item id', () => {
    expect(otpFields({ ...otpDefaults(), issuer: 'G', secret: 'JBSWY3DPEHPK3PXP' })['id']).toBeUndefined();
  });
});

describe('timeAgo', () => {
  it('reads epoch ms as well as legacy ISO strings', () => {
    const now = new Date('2026-11-24T12:00:00Z');
    expect(timeAgo(now.getTime() - 2 * 3600 * 1000, now)).toBe('2 hours ago');
    expect(timeAgo('2026-11-24T10:00:00Z', now)).toBe('2 hours ago');
  });
});

describe('secret length', () => {
  it('refuses a secret under 16 characters', async () => {
    const onSubmit = vi.fn();
    renderWithIntl(<OtpForm initial={otpDefaults()} onSubmit={onSubmit} onCancel={vi.fn()} submitLabel="Save" />);
    const user = userEvent.setup({ delay: null });
    await user.type(screen.getByLabelText('Issuer'), 'GitHub');
    await user.type(screen.getByLabelText('Secret key'), 'JBSWY3DP');
    await user.click(screen.getByRole('button', { name: 'Save' }));
    expect(await screen.findByText(/at least 16/, {}, { timeout: 4000 })).toBeInTheDocument();
    expect(onSubmit).not.toHaveBeenCalled();
  });
});

describe('the MFA code form, as the mockup draws it', () => {
  it('can be named, and keeps the name in the body', async () => {
    const onSubmit = vi.fn();
    renderWithIntl(<OtpForm initial={otpDefaults()} onSubmit={onSubmit} onCancel={vi.fn()} submitLabel="Save" />);
    const user = userEvent.setup({ delay: null });
    await user.type(screen.getByLabelText('Name'), 'GitHub code');
    await user.type(screen.getByLabelText('Secret key'), 'JBSWY3DPEHPK3PXP');
    await user.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(onSubmit).toHaveBeenCalledOnce());
    const values = onSubmit.mock.calls[0]?.[0] as Parameters<typeof otpFields>[0];
    expect(otpFields(values)).toMatchObject({ name: 'GitHub code', issuer: '', label: '' });
  });

  it('wants a name, an issuer or an account', async () => {
    const onSubmit = vi.fn();
    renderWithIntl(<OtpForm initial={otpDefaults()} onSubmit={onSubmit} onCancel={vi.fn()} submitLabel="Save" />);
    const user = userEvent.setup({ delay: null });
    await user.type(screen.getByLabelText('Secret key'), 'JBSWY3DPEHPK3PXP');
    await user.click(screen.getByRole('button', { name: 'Save' }));
    expect(await screen.findByText(/This is required/, {}, { timeout: 4000 })).toBeInTheDocument();
    expect(onSubmit).not.toHaveBeenCalled();
  });

  it('offers 6, 7 and 8 digits, and the digits a code has already', () => {
    const steam = item('otp', { issuer: 'Steam', secret: 'JBSWY3DPEHPK3PXP', type: 'steam' });
    renderWithIntl(<OtpForm initial={otpDefaults(steam)} onSubmit={vi.fn()} onCancel={vi.fn()} submitLabel="Save" />);
    const digits = screen.getByLabelText('Digits');
    expect([...digits.querySelectorAll('option')].map((option) => option.textContent)).toEqual(['5', '6', '7', '8']);
    expect(digits).toHaveValue('5');
  });
});

describe('the identity form, as the mockup draws it', () => {
  it('picks the title from a list, takes a date of birth and has no username box', () => {
    renderWithIntl(
      <IdentityForm initial={identityDefaults()} onSubmit={vi.fn()} onCancel={vi.fn()} submitLabel="Save" />,
    );
    const title = screen.getByLabelText('Title');
    expect([...title.querySelectorAll('option')].map((option) => option.textContent)).toEqual([
      'No title',
      'Mr',
      'Mrs',
      'Ms',
      'Mx',
      'Dr',
    ]);
    expect(screen.getByLabelText('Date of birth')).toHaveAttribute('type', 'date');
    expect(screen.getByLabelText('Phone')).toHaveAttribute('type', 'tel');
    expect(screen.queryByLabelText('Username')).not.toBeInTheDocument();
  });

  it('keeps a title that is not in the list, and the username an item already had', () => {
    const existing = item('identity', { id: 'd1', name: 'Sam', title: 'Prof', username: 'sam.r' });
    renderWithIntl(
      <IdentityForm initial={identityDefaults(existing)} onSubmit={vi.fn()} onCancel={vi.fn()} submitLabel="Save" />,
    );
    expect(screen.getByLabelText('Title')).toHaveValue('Prof');
    // The form has no username to change, so it writes none and the item keeps its own.
    expect('username' in identityFields(identityDefaults(existing), existing)).toBe(false);
  });
});

describe('the backup codes form, as the mockup draws it', () => {
  it('can be named and favorited, and keeps the name', () => {
    const fields = backupCodesFields({ ...backupCodesDefaults(), name: 'GitHub recovery codes', serviceName: 'GitHub', codes: 'a\nb', pinned: true });
    expect(fields).toMatchObject({ name: 'GitHub recovery codes', serviceName: 'GitHub', pinned: true });
  });
});

describe('the MFA secret, as the mockup draws it', () => {
  it('is a plain monospaced text box, with no eye', () => {
    renderWithIntl(<OtpForm initial={otpDefaults()} onSubmit={vi.fn()} onCancel={vi.fn()} submitLabel="Save" />);
    const secret = screen.getByLabelText('Secret key');
    expect(secret).toHaveAttribute('type', 'text');
    expect(secret.closest('.field')).toHaveClass('mono');
    expect(screen.queryByRole('button', { name: 'Show the password' })).not.toBeInTheDocument();
  });
});
