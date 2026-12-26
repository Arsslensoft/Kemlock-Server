import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { I18nProvider } from '@/i18n';
import { renderWithIntl } from '@/test/render';
import { SETTINGS, setting } from './fixtures';
import { SettingsView } from './Settings';
import { changesOf, draftOf, errorOf, groupsOf } from './settingsForm';

function view(props: Partial<Parameters<typeof SettingsView>[0]> = {}) {
  const onSave = vi.fn();
  renderWithIntl(<SettingsView settings={SETTINGS} onSave={onSave} {...props} />);
  return { onSave };
}

/** The Save button of the card with this title. */
function saveOf(title: string) {
  return within(screen.getByRole('region', { name: title })).getByRole('button', { name: `Save ${title}` });
}

describe('the settings form', () => {
  it('groups the catalogue in the console\'s order and puts a group it does not know last', () => {
    const extra = setting({ key: 'new_thing', group: 'later', kind: 'bool' });
    expect(groupsOf([extra, ...SETTINGS]).map((g) => g.group)).toEqual([
      'smtp',
      'signups',
      'files',
      'retention',
      'rate-limits',
      'security',
      'later',
    ]);
  });

  it('puts the federation setting in its own group after the security ones, with its words', () => {
    const promotion = setting({
      key: 'federation_promotion',
      group: 'federation',
      kind: 'choice',
      choices: ['hold', 'auto'],
      default: 'hold',
      value: 'hold',
    });
    expect(groupsOf([promotion, ...SETTINGS]).map((g) => g.group).slice(-2)).toEqual(['security', 'federation']);
    view({ settings: [promotion] });
    const card = within(screen.getByRole('region', { name: 'Federation' }));
    expect(card.getByLabelText("When another server makes itself a vault's home")).toHaveValue('hold');
    expect(card.getByRole('option', { name: 'Hold it for me to accept or refuse' })).toBeInTheDocument();
    expect(card.getByRole('option', { name: 'Accept it at once' })).toBeInTheDocument();
    expect(errorOf(promotion, 'auto')).toBeUndefined();
    expect(errorOf(promotion, 'whenever')).toBe('admin.settings.error.choice');
  });

  it('starts from the values in effect, with a secret empty', () => {
    const draft = draftOf(SETTINGS);
    expect(draft['smtp_host']).toBe('smtp.example.org');
    expect(draft['smtp_password']).toBe('');
    expect(draft['signups_allowed']).toBe('false');
  });

  it('checks a typed value against the kind and bounds the server states', () => {
    const port = SETTINGS.find((s) => s.key === 'smtp_port');
    const security = SETTINGS.find((s) => s.key === 'smtp_security');
    if (!port || !security) throw new Error('fixture');
    expect(errorOf(port, '70000')).toBe('admin.settings.error.number');
    expect(errorOf(port, '25.5')).toBe('admin.settings.error.number');
    expect(errorOf(port, '465')).toBeUndefined();
    expect(errorOf(security, 'plain')).toBe('admin.settings.error.choice');
    expect(errorOf(security, 'force_tls')).toBeUndefined();
  });

  it('checks what a few texts need, in words that say what to type', () => {
    const text = (key: string, value: string) => errorOf({ ...SETTINGS[0]!, key, kind: 'text', maxLength: 200 }, value);
    const age = 'age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p';
    expect(text('backup_recipient', age)).toBeUndefined();
    // What age-keygen makes since 1.3 unless told otherwise
    expect(text('backup_recipient', `age1pq1${'q'.repeat(1952)}`)).toBe('error.ageRecipient');
    for (const good of ['backups', 'nas/b', '.hidden']) expect(text('backup_destination', good), good).toBeUndefined();
    for (const bad of ['/mnt/nas', '../up', 'a/../b', 'C:\\b', 's3://bucket']) expect(text('backup_destination', bad), bad).toBe('admin.settings.error.folder');
    expect(text('kemlock_push_relay_url', 'https://push.example.co')).toBeUndefined();
    expect(text('kemlock_push_relay_url', 'http://push.example.co')).toBe('admin.settings.error.https');
    for (const good of ['https://example.co/key.asc', 'openpgp4fpr:0123ABCD', 'dns:key.example.co?type=OPENPGPKEY']) expect(text('security_encryption', good), good).toBeUndefined();
    expect(text('security_encryption', 'example.co/key.asc')).toBe('admin.settings.error.https');
    for (const good of ['a@example.co', 'mailto:a@example.co', 'tel:+1-201-555-0123', 'https://example.co/report']) expect(text('security_contact', good), good).toBeUndefined();
    for (const bad of ['Ask Sam', 'http://example.co', 'example.co']) expect(text('security_contact', bad), bad).toBe('admin.settings.error.contact');
    // Emptied, each goes back to its default
    for (const key of ['backup_recipient', 'backup_destination', 'kemlock_push_relay_url', 'security_encryption', 'security_contact']) expect(text(key, ''), key).toBeUndefined();
  });

  it('asks for a whole number, without a range, when the server states no bounds', () => {
    const open = setting({ key: 'extra_count', group: 'later', kind: 'int' });
    expect(errorOf(open, '2.5')).toBe('admin.settings.error.whole');
    expect(errorOf(open, '12')).toBeUndefined();
  });

  it('sends only what changed, never an environment setting, and a secret only when typed', () => {
    const smtp = groupsOf(SETTINGS)[0]?.settings ?? [];
    expect(changesOf(smtp, draftOf(smtp))).toEqual({ ok: true, changes: {} });
    const edited = { ...draftOf(smtp), smtp_host: ' mail.example.org ', smtp_password: 'hunter2' };
    expect(changesOf(smtp, edited)).toEqual({
      ok: true,
      changes: { smtp_host: 'mail.example.org', smtp_password: 'hunter2' },
    });
    const files = groupsOf(SETTINGS).find((g) => g.group === 'files')?.settings ?? [];
    expect(changesOf(files, { max_file_size_mib: '5' })).toEqual({ ok: true, changes: {} });
    expect(changesOf(smtp, { ...draftOf(smtp), smtp_port: '0' })).toEqual({
      ok: false,
      errors: { smtp_port: 'admin.settings.error.number' },
    });
  });
});

describe('SettingsView', () => {
  it('shows a card for every group', () => {
    view();
    for (const name of ['Email', 'Who can make an account', 'Files', 'Log retention', 'Rate limits', 'Security']) {
      expect(screen.getByRole('heading', { name })).toBeInTheDocument();
    }
  });

  it('words each choice, and shows a value it has no words for as the server sends it', () => {
    view({ settings: [...SETTINGS, setting({ key: 'backup_schedule', group: 'backups', kind: 'choice', choices: ['off', 'every_whim'], value: 'off' })] });
    const security = within(screen.getByLabelText('SMTP security'));
    expect(security.getAllByRole('option').map((option) => option.textContent)).toEqual(['STARTTLS', 'TLS', 'None']);
    const schedule = within(screen.getByLabelText('Schedule'));
    expect(schedule.getAllByRole('option').map((option) => option.textContent)).toEqual(['Off', 'every_whim']);
  });

  it('does not let a choice the environment sets be edited', () => {
    const fixed = setting({ key: 'smtp_security', group: 'smtp', kind: 'choice', choices: ['starttls', 'off'], value: 'off', readOnly: true });
    view({ settings: [fixed] });
    expect(screen.getByLabelText('SMTP security')).toBeDisabled();
  });

  it('words the web vault switch', () => {
    view({ settings: [setting({ key: 'allow_web_vault', group: 'security', kind: 'bool', value: 'true' })] });
    expect(screen.getByText('Allow the web vault')).toBeInTheDocument();
    expect(screen.queryByText('allow_web_vault')).toBeNull();
  });

  it('words the setting for changes from outside Klavidor apps', () => {
    const chained = setting({
      key: 'space_chain_external_changes',
      group: 'security',
      kind: 'choice',
      choices: ['queue', 'refuse'],
      value: 'queue',
    });
    view({ settings: [chained] });
    const select = within(screen.getByLabelText('Member changes made outside Klavidor apps'));
    expect(select.getAllByRole('option').map((option) => option.textContent)).toEqual([
      'Keep for an Owner or Admin to sign',
      'Refuse them',
    ]);
    // What it means is said under the field, not in the label.
    expect(screen.getByText(/waits for an Owner or Admin to sign it, or is refused\./)).toBeInTheDocument();
  });

  it('keeps secrets out of the page', () => {
    view();
    const password = screen.getByLabelText('SMTP password');
    expect(password).toHaveValue('');
    expect(password).toHaveAttribute('placeholder', 'Kept. Type to replace it.');
  });

  it('shows what the environment sets, and does not let it be edited', () => {
    view();
    const largest = screen.getByLabelText('Largest file');
    expect(largest).toHaveValue(250);
    expect(largest).toBeDisabled();
    expect(screen.getByText(/Set by KEMLOCK_MAX_FILE_SIZE_MIB/)).toBeInTheDocument();
    const files = screen.getByRole('region', { name: 'Files' });
    expect(within(files).queryByRole('button', { name: /^Save/ })).not.toBeInTheDocument();
  });

  it('refuses a bad port without sending anything', async () => {
    const { onSave } = view();
    const user = userEvent.setup();
    const port = screen.getByLabelText('SMTP port');
    await user.clear(port);
    await user.type(port, '70000');
    await user.click(saveOf('Email'));
    expect(await screen.findByText(/Type a whole number from 1 to 65535/)).toBeInTheDocument();
    expect(onSave).not.toHaveBeenCalled();
  });

  it('saves one group on its own, with only what changed', async () => {
    const { onSave } = view();
    const user = userEvent.setup();
    const host = screen.getByLabelText('SMTP server');
    await user.clear(host);
    await user.type(host, 'mail.example.org');
    await user.click(saveOf('Email'));
    expect(onSave).toHaveBeenCalledTimes(1);
    expect(onSave).toHaveBeenLastCalledWith({ smtp_host: 'mail.example.org' }, 'smtp');
    await user.type(screen.getByLabelText('SMTP password'), 'hunter2');
    await user.click(saveOf('Email'));
    expect(onSave).toHaveBeenLastCalledWith({ smtp_host: 'mail.example.org', smtp_password: 'hunter2' }, 'smtp');
  });

  it('holds Save of the group that is being saved, and only that one', async () => {
    const { onSave } = view({ savingGroup: 'smtp' });
    const user = userEvent.setup();
    await user.type(screen.getByLabelText('SMTP server'), 'x');
    expect(saveOf('Email')).toBeDisabled();
    await user.click(screen.getByRole('switch', { name: 'Anyone may make an account' }));
    expect(saveOf('Who can make an account')).toBeEnabled();
    await user.type(screen.getByLabelText('SMTP server'), '{Enter}');
    expect(onSave).not.toHaveBeenCalled();
  });

  it('flips a switch and saves it with its group', async () => {
    const { onSave } = view();
    const user = userEvent.setup();
    await user.click(screen.getByRole('switch', { name: 'Anyone may make an account' }));
    await user.click(saveOf('Who can make an account'));
    expect(onSave).toHaveBeenCalledWith({ signups_allowed: 'true' }, 'signups');
  });

  it('says which group was saved', () => {
    view({ savedGroup: 'retention' });
    expect(screen.getAllByText('Saved.')).toHaveLength(1);
  });

  it('blocks Save and marks the field while a value is wrong, then lets go when it is right', async () => {
    const { onSave } = view();
    const user = userEvent.setup();
    const port = screen.getByLabelText('SMTP port');
    await user.clear(port);
    await user.type(port, '0');
    expect(port).toHaveAttribute('aria-invalid', 'true');
    expect(port).toHaveAccessibleDescription(/Type a whole number from 1 to 65535/);
    await user.click(saveOf('Email'));
    expect(onSave).not.toHaveBeenCalled();
    await user.clear(port);
    await user.type(port, '465');
    expect(port).not.toHaveAttribute('aria-invalid');
    await user.click(saveOf('Email'));
    expect(onSave).toHaveBeenCalledWith({ smtp_port: '465' }, 'smtp');
  });

  it('gives the host input a pattern that is valid with the v flag', () => {
    view();
    expect(screen.getByLabelText('SMTP server')).toHaveAttribute('pattern', '[^\\s\\/]+');
    expect(() => new RegExp('^(?:[^\\s\\/]+)$', 'v')).not.toThrow();
  });

  it('refuses a host with a slash', async () => {
    const { onSave } = view();
    const user = userEvent.setup();
    const host = screen.getByLabelText('SMTP server');
    await user.clear(host);
    await user.type(host, 'https://mail.example.org');
    expect(await screen.findByText(/without https:[/][/] or a slash/)).toBeInTheDocument();
    await user.click(saveOf('Email'));
    expect(onSave).not.toHaveBeenCalled();
  });

  it('keeps Save disabled and Discard away while the section is clean', async () => {
    view();
    const user = userEvent.setup();
    const email = screen.getByRole('region', { name: 'Email' });
    expect(saveOf('Email')).toBeDisabled();
    expect(within(email).queryByRole('button', { name: 'Discard' })).not.toBeInTheDocument();
    await user.type(screen.getByLabelText('SMTP server'), 'x');
    expect(saveOf('Email')).toBeEnabled();
    await user.click(within(email).getByRole('button', { name: 'Discard' }));
    expect(screen.getByLabelText('SMTP server')).toHaveValue('smtp.example.org');
    expect(saveOf('Email')).toBeDisabled();
    expect(within(email).queryByRole('button', { name: 'Discard' })).not.toBeInTheDocument();
  });

  it('shows the unit beside a size limit and says 0 means no limit in its description', () => {
    const kib = setting({ key: 'user_attachment_limit_kib', group: 'files', kind: 'int', min: 0, max: 1048576, value: '0' });
    view({ settings: [kib] });
    expect(screen.getByText('KB')).toBeInTheDocument();
    expect(screen.getByLabelText('Attachments per person')).toHaveAccessibleDescription(/0 means no limit/);
  });

  it('says that a 0 the environment sets switches the files off', () => {
    const kib = setting({ key: 'user_attachment_limit_kib', group: 'files', kind: 'int', min: 0, max: 1048576, value: '0', readOnly: true, source: 'env', env: 'KEMLOCK_USER_ATTACHMENT_LIMIT' });
    view({ settings: [kib] });
    expect(screen.getByLabelText('Attachments per person')).toHaveAccessibleDescription(/0 switches these files off/);
    expect(screen.getByLabelText('Attachments per person')).not.toHaveAccessibleDescription(/no limit/);
  });

  it('puts the range in the placeholder, and Saved. under the title of the saved section', () => {
    view({ savedGroup: 'smtp' });
    expect(screen.getByLabelText('SMTP port')).toHaveAttribute('placeholder', '1–65535');
    expect(screen.getByLabelText('SMTP port')).toHaveAttribute('min', '1');
    expect(screen.getByLabelText('SMTP port')).toBeRequired();
    const email = screen.getByRole('region', { name: 'Email' });
    expect(within(email).getByText('Saved.')).toBeInTheDocument();
  });
});

describe('saving one group', () => {
  it('leaves the unsaved edits of the other groups alone', async () => {
    const { rerender } = renderWithIntl(<SettingsView settings={SETTINGS} onSave={vi.fn()} />);
    const user = userEvent.setup();
    const host = screen.getByDisplayValue('smtp.example.org');
    await user.clear(host);
    await user.type(host, 'mail.example.org');
    // The server answers with the retention group saved: its data changes, the smtp group's does not.
    const after = SETTINGS.map((s) => (s.key === 'event_log_days' ? { ...s, value: '400' } : s));
    rerender(
      <I18nProvider>
        <SettingsView settings={after} onSave={vi.fn()} />
      </I18nProvider>,
    );
    expect(screen.getByDisplayValue('mail.example.org')).toBeInTheDocument();
    expect(screen.getByDisplayValue('400')).toBeInTheDocument();
  });

  it('says why a save failed in the card it was pressed in', () => {
    renderWithIntl(<SettingsView settings={SETTINGS} onSave={vi.fn()} error={new Error('no')} failedGroup="retention" />);
    expect(within(screen.getByRole('region', { name: 'Log retention' })).getByRole('alert')).toBeInTheDocument();
    expect(screen.getAllByRole('alert')).toHaveLength(1);
  });

  it('starts the group over when the server sends it back unchanged, as after a secret is replaced', async () => {
    const { rerender } = renderWithIntl(<SettingsView settings={SETTINGS} onSave={vi.fn()} />);
    const password = screen.getByLabelText('SMTP password', { exact: false });
    await userEvent.setup().type(password, 'a-new-password');
    // The password was already set, so the answer to the save is the same as before.
    rerender(
      <I18nProvider>
        <SettingsView settings={SETTINGS} onSave={vi.fn()} savedGroup="smtp" saves={{ smtp: 1 }} />
      </I18nProvider>,
    );
    expect(screen.getByLabelText('SMTP password', { exact: false })).toHaveValue('');
    expect(within(screen.getByRole('region', { name: 'Email' })).getByText('Saved.')).toBeInTheDocument();
  });
});

describe('the hint under each switch', () => {
  const SWITCHES = [
    setting({ key: 'signups_allowed', group: 'signups', kind: 'bool', value: 'false' }),
    setting({ key: 'signups_verify', group: 'signups', kind: 'bool', value: 'true' }),
    setting({ key: 'invitations_allowed', group: 'signups', kind: 'bool', value: 'true' }),
    setting({ key: 'kemlock_push_relay', group: 'push', kind: 'bool', value: 'false' }),
  ];

  it('says what the switch does, in the words of the design', () => {
    view({ settings: SWITCHES });
    const signups = within(screen.getByRole('region', { name: 'Who can make an account' }));
    expect(signups.getByText('When off, people join only by an invitation or through SSO.')).toBeInTheDocument();
    expect(
      signups.getByText("Sends a link to the new address. The account can't sign in or be used until the link is opened, and single sign-on won't link to it by email before then. It needs mail: set up SMTP (a host and a sender address) first, or it does nothing."),
    ).toBeInTheDocument();
    expect(
      signups.getByText('Admins can invite people from Users & spaces, even while sign-up is off.'),
    ).toBeInTheDocument();
  });

  it('warns that turning the web vault off shuts admins out, and says how to undo it', () => {
    view({ settings: [setting({ key: 'allow_web_vault', group: 'security', kind: 'bool', value: 'true' })] });
    expect(screen.getByRole('switch', { name: 'Allow the web vault' })).toHaveAccessibleDescription(
      /admins included.*KEMLOCK_ALLOW_WEB_VAULT=true/,
    );
  });

  it('is the description of its switch, not part of its name', () => {
    view({ settings: SWITCHES });
    const named = (name: string) => screen.getByRole('switch', { name });
    expect(named('Anyone may make an account')).toHaveAccessibleDescription(
      'When off, people join only by an invitation or through SSO.',
    );
    expect(named('Verify the email of a new account')).toHaveAccessibleDescription(
      "Sends a link to the new address. The account can't sign in or be used until the link is opened, and single sign-on won't link to it by email before then. It needs mail: set up SMTP (a host and a sender address) first, or it does nothing.",
    );
    expect(named('Admins may invite people')).toHaveAccessibleDescription(
      'Admins can invite people from Users & spaces, even while sign-up is off.',
    );
  });

  it('has one for every switch the server has, push included', () => {
    view({ settings: SWITCHES });
    for (const switchElement of screen.getAllByRole('switch')) {
      expect(switchElement, switchElement.getAttribute('aria-label') ?? '').toHaveAccessibleDescription(/\S/);
    }
    expect(screen.getAllByRole('switch')).toHaveLength(SWITCHES.length);
  });

  it('says the server pushes itself and the relay is only a fallback, for the push relay', () => {
    view({ settings: SWITCHES });
    const relay = screen.getByRole('switch', { name: 'Register with the push relay' });
    expect(relay).toHaveAccessibleDescription(
      /pushes to Klavidor's iPhones \(Apple push\) and Android phones \(UnifiedPush\) itself/,
    );
    expect(relay).toHaveAccessibleDescription(/only an optional fallback for iPhones on a server with no Apple key/);
    expect(relay).toHaveAccessibleDescription(/never an item or an email/);
    expect(relay).toHaveAccessibleDescription(/to leave the relay, use Turn off on the Overview's Push card/);
  });

  it('keeps the environment note after it when the environment sets the switch', () => {
    view({
      settings: [
        setting({
          key: 'signups_allowed',
          group: 'signups',
          kind: 'bool',
          value: 'true',
          source: 'env',
          readOnly: true,
          env: 'KEMLOCK_SIGNUPS_ALLOWED',
        }),
      ],
    });
    const description = screen.getByRole('switch', { name: 'Anyone may make an account' });
    expect(description).toBeDisabled();
    expect(description).toHaveAccessibleDescription(
      /^When off, people join only by an invitation or through SSO\. Set by KEMLOCK_SIGNUPS_ALLOWED/,
    );
  });
});

describe('the push relay switch', () => {
  const push = (url: string, value = 'false') => [
    setting({ key: 'kemlock_push_relay', group: 'push', kind: 'bool', value }),
    setting({ key: 'kemlock_push_relay_url', group: 'push', kind: 'text', value: url }),
  ];
  const relay = () => screen.getByRole('switch', { name: 'Register with the push relay' });

  it('is off and says why while there is no address, until one is typed', async () => {
    view({ settings: push('') });
    expect(relay()).toBeDisabled();
    expect(relay()).toHaveAccessibleDescription(/Set a push relay address first\./);
    await userEvent.setup().type(screen.getByLabelText('Push relay address'), 'https://relay.example.org');
    expect(relay()).toBeEnabled();
  });

  it('can be turned off when it is on with no address left', () => {
    view({ settings: push('', 'true') });
    expect(relay()).toBeEnabled();
  });
});
