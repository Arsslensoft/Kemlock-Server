import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useState } from 'react';
import type { AdminSetting, ServerAddress, SettingChanges } from '@/api/admin';
import { type MessageId, useT } from '@/i18n';
import { Button } from '@/ui/Button';
import { Notice } from '@/ui/Notice';
import { admin } from './client';
import { useReauth } from './reauth';
import {
  type Draft,
  type SettingErrors,
  changesOf,
  draftOf,
  groupsOf,
  HOST_PATTERN,
  isDirty,
} from './settingsForm';
import { ErrorNotice, LoadFailed, Loading, PageHead, SelectBox, TextBox, Toggle } from './ui';

const GROUP_TITLES: Record<string, MessageId> = {
  smtp: 'admin.settings.group.smtp',
  push: 'admin.settings.group.push',
  backups: 'admin.settings.group.backups',
  signups: 'admin.settings.group.signups',
  files: 'admin.settings.group.files',
  retention: 'admin.settings.group.retention',
  'rate-limits': 'admin.settings.group.rateLimits',
  security: 'admin.settings.group.security',
  federation: 'admin.settings.group.federation',
  reports: 'admin.settings.group.reports',
};

/** The words for each setting the server has today; one it adds later shows under its own key. */
const LABELS: Record<string, MessageId> = {
  smtp_host: 'admin.settings.key.smtp_host',
  smtp_port: 'admin.settings.key.smtp_port',
  smtp_security: 'admin.settings.key.smtp_security',
  smtp_username: 'admin.settings.key.smtp_username',
  smtp_password: 'admin.settings.key.smtp_password',
  smtp_from: 'admin.settings.key.smtp_from',
  smtp_from_name: 'admin.settings.key.smtp_from_name',
  kemlock_push_relay: 'admin.settings.key.kemlock_push_relay',
  kemlock_push_relay_url: 'admin.settings.key.kemlock_push_relay_url',
  backup_schedule: 'admin.settings.key.backup_schedule',
  backup_keep: 'admin.settings.key.backup_keep',
  backup_destination: 'admin.settings.key.backup_destination',
  backup_recipient: 'admin.settings.key.backup_recipient',
  signups_allowed: 'admin.settings.key.signups_allowed',
  signups_verify: 'admin.settings.key.signups_verify',
  signups_domains_whitelist: 'admin.settings.key.signups_domains_whitelist',
  invitations_allowed: 'admin.settings.key.invitations_allowed',
  user_attachment_limit_kib: 'admin.settings.key.user_attachment_limit_kib',
  space_attachment_limit_kib: 'admin.settings.key.space_attachment_limit_kib',
  send_file_limit_kib: 'admin.settings.key.send_file_limit_kib',
  max_file_size_mib: 'admin.settings.key.max_file_size_mib',
  event_log_days: 'admin.settings.key.event_log_days',
  sign_in_log_days: 'admin.settings.key.sign_in_log_days',
  email_log_days: 'admin.settings.key.email_log_days',
  backup_days: 'admin.settings.key.backup_days',
  deleted_account_grace_days: 'admin.settings.key.deleted_account_grace_days',
  rate_sign_in_per_minute: 'admin.settings.key.rate_sign_in_per_minute',
  rate_password_failures_per_15_minutes: 'admin.settings.key.rate_password_failures_per_15_minutes',
  rate_second_step_failures_per_15_minutes: 'admin.settings.key.rate_second_step_failures_per_15_minutes',
  rate_second_step_challenges_per_5_minutes: 'admin.settings.key.rate_second_step_challenges_per_5_minutes',
  rate_register_per_hour: 'admin.settings.key.rate_register_per_hour',
  security_contact: 'admin.settings.key.security_contact',
  security_encryption: 'admin.settings.key.security_encryption',
  space_chain_external_changes: 'admin.settings.key.space_chain_external_changes',
  allow_web_vault: 'admin.settings.key.allow_web_vault',
  federation_promotion: 'admin.settings.key.federation_promotion',
  breach_lookup_enabled: 'admin.settings.key.breach_lookup_enabled',
  hibp_api_key: 'admin.settings.key.hibp_api_key',
  breach_lookup_vault_emails: 'admin.settings.key.breach_lookup_vault_emails',
  report_lists_fetch: 'admin.settings.key.report_lists_fetch',
};

/** The words for each choice of a choice setting, by setting and value; a value without any shows as the server sends it. */
const CHOICE_LABELS: Record<string, Record<string, MessageId>> = {
  smtp_security: {
    starttls: 'admin.settings.choice.smtp_security.starttls',
    force_tls: 'admin.settings.choice.smtp_security.force_tls',
    off: 'admin.settings.choice.smtp_security.off',
  },
  backup_schedule: {
    off: 'admin.settings.choice.backup_schedule.off',
    nightly: 'admin.settings.choice.backup_schedule.nightly',
    '6h': 'admin.settings.choice.backup_schedule.6h',
  },
  space_chain_external_changes: {
    queue: 'admin.settings.choice.space_chain_external_changes.queue',
    refuse: 'admin.settings.choice.space_chain_external_changes.refuse',
  },
  federation_promotion: {
    hold: 'admin.settings.choice.federation_promotion.hold',
    auto: 'admin.settings.choice.federation_promotion.auto',
  },
};

/** The gray line under each switch's label: what turning it on or off does. */
export const SWITCH_HINTS: Record<string, MessageId> = {
  signups_allowed: 'admin.settings.hint.signups_allowed',
  signups_verify: 'admin.settings.hint.signups_verify',
  allow_web_vault: 'admin.settings.hint.allow_web_vault',
  invitations_allowed: 'admin.settings.hint.invitations_allowed',
  kemlock_push_relay: 'admin.settings.hint.kemlock_push_relay',
  breach_lookup_enabled: 'admin.settings.hint.breach_lookup_enabled',
  breach_lookup_vault_emails: 'admin.settings.hint.breach_lookup_vault_emails',
  report_lists_fetch: 'admin.settings.hint.report_lists_fetch',
};

/** The gray line under a box: what may be typed, where the label alone doesn't say. */
const BOX_HINTS: Record<string, MessageId> = {
  security_contact: 'admin.settings.hint.security_contact',
  security_encryption: 'admin.settings.hint.security_encryption',
  kemlock_push_relay_url: 'admin.settings.hint.kemlock_push_relay_url',
  backup_destination: 'admin.settings.hint.backup_destination',
  backup_recipient: 'admin.settings.hint.backup_recipient',
  space_chain_external_changes: 'admin.settings.hint.space_chain_external_changes',
};

/** An example of what goes in a box. */
const EXAMPLES: Record<string, MessageId> = {
  smtp_host: 'setup.server.mailHostPlaceholder',
  smtp_username: 'setup.server.mailUserPlaceholder',
  smtp_from_name: 'ph.fromName',
  security_contact: 'ph.securityContact',
  security_encryption: 'ph.pgpKeyUrl',
  kemlock_push_relay_url: 'ph.relayUrl',
  backup_destination: 'ph.backupFolder',
  backup_recipient: 'ph.ageRecipient',
};

/** What goes in a secret's box while none is kept. */
const SECRET_EXAMPLES: Record<string, MessageId> = {
  smtp_password: 'ph.mailPassword',
  hibp_api_key: 'ph.hibpKey',
};

/** A switch or a list of domains keeps the full width of the grid. */
function isWide(setting: AdminSetting): boolean {
  return setting.kind === 'bool' || setting.kind === 'domains';
}

/** One setting as a control: by its kind, with what the server says about it. */
function Field({
  setting,
  value,
  error,
  onChange,
  blocked,
}: {
  setting: AdminSetting;
  value: string;
  error?: MessageId | undefined;
  /** Why this switch can't be turned on as things are. */
  blocked?: MessageId | undefined;
  onChange: (value: string) => void;
}) {
  const t = useT();
  const labelId = LABELS[setting.key];
  const label = labelId ? t(labelId) : setting.key;
  const range = { min: setting.min ?? 0, max: setting.max ?? 0 };
  const bounded = setting.kind === 'int' && setting.min != null && setting.max != null;
  const placeholder = !bounded
    ? undefined
    : setting.key.endsWith('_days')
      ? t('admin.settings.placeholder.days', range)
      : t('admin.settings.placeholder.range', range);
  const suffix = setting.key.endsWith('_kib') ? 'KB' : setting.key.endsWith('_mib') ? 'MB' : undefined;
  const switchHint = SWITCH_HINTS[setting.key];
  const boxHint = BOX_HINTS[setting.key];
  const example = EXAMPLES[setting.key];
  const hints = [
    boxHint ? t(boxHint) : '',
    setting.kind === 'bool' && switchHint ? t(switchHint) : '',
    blocked ? t(blocked) : '',
    setting.readOnly ? t('admin.settings.env', { name: setting.env }) : '',
    setting.kind === 'secret' ? t('admin.secretHint') : '',
    // Set by the environment, a 0 switches the files off; saved here, it is no limit.
    setting.kind === 'int' && setting.min === 0 && setting.key.endsWith('_kib') && !setting.readOnly ? t('admin.settings.noLimitHint') : '',
    setting.key.endsWith('_kib') && setting.readOnly && setting.value === '0' ? t('admin.settings.offHint') : '',
  ].filter((hint) => hint !== '');
  const hint = hints.length > 0 ? hints.join(' ') : undefined;
  switch (setting.kind) {
    case 'bool':
      return (
        <Toggle
          label={label}
          hint={hint}
          checked={value === 'true'}
          disabled={setting.readOnly || blocked !== undefined}
          onChange={(on) => onChange(on ? 'true' : 'false')}
        />
      );
    case 'choice':
      return (
        <SelectBox
          label={label}
          value={value}
          onChange={onChange}
          hint={hint}
          disabled={setting.readOnly}
          options={(setting.choices ?? []).map((choice) => {
            const words = CHOICE_LABELS[setting.key]?.[choice];
            return { value: choice, label: words ? t(words) : choice };
          })}
        />
      );
    case 'secret':
      return (
        <TextBox
          label={label}
          type="password"
          value={value}
          onChange={onChange}
          placeholder={t(setting.secretSet ? 'admin.secretKept' : (SECRET_EXAMPLES[setting.key] ?? 'ph.secret'))}
          hint={hint}
          disabled={setting.readOnly}
          autoComplete="new-password"
        />
      );
    case 'int':
      return (
        <TextBox
          label={label}
          type="number"
          inputMode="numeric"
          value={value}
          onChange={onChange}
          hint={hint}
          placeholder={placeholder}
          suffix={suffix}
          error={error}
          errorValues={range}
          min={setting.min ?? undefined}
          max={setting.max ?? undefined}
          step={1}
          required
          disabled={setting.readOnly}
        />
      );
    case 'email':
      return (
        <TextBox
          label={label}
          type="email"
          inputMode="email"
          value={value}
          onChange={onChange}
          hint={hint}
          placeholder="name@example.co"
          error={error}
          disabled={setting.readOnly}
        />
      );
    default:
      return (
        <TextBox
          label={label}
          mono={setting.kind === 'domains'}
          value={value}
          onChange={onChange}
          hint={setting.kind === 'domains' ? [hint, t('admin.settings.domainsHint')].filter(Boolean).join(' ') : hint}
          error={error}
          pattern={setting.key === 'smtp_host' ? HOST_PATTERN : undefined}
          maxLength={setting.maxLength ?? undefined}
          placeholder={
            setting.kind === 'domains'
              ? t('setup.server.joinDomainsPlaceholder')
              : example
                ? t(example)
                : undefined
          }
          disabled={setting.readOnly}
        />
      );
  }
}

/** A card with its own Save: groups are saved one at a time, and only what changed is sent. */
function Group({
  group,
  settings,
  saved,
  saving,
  onSave,
  error,
  warning,
}: {
  group: string;
  settings: AdminSetting[];
  saved: boolean;
  /** This group's save is on its way: a second press would send the same changes again. */
  saving: boolean;
  onSave: (changes: SettingChanges, group: string) => void;
  /** Why this group's save failed: said here, as the top of the page may be far out of sight. */
  error?: unknown;
  /** A line to warn the admin with, under the title. */
  warning?: string | undefined;
}) {
  const t = useT();
  const titleId = GROUP_TITLES[group];
  const title = titleId ? t(titleId) : group;
  const [draft, setDraft] = useState<Draft>(() => draftOf(settings));
  const editable = settings.some((setting) => !setting.readOnly);
  const dirty = isDirty(settings, draft);
  // A changed field is checked as it is typed; a clean one has nothing to check.
  const checked = changesOf(settings, draft);
  const errors: SettingErrors = checked.ok ? {} : checked.errors;
  return (
    <section className="card" aria-labelledby={`h-${group}`}>
      <div className="adm-head">
        <h2 id={`h-${group}`}>{title}</h2>
      </div>
      {warning ? (
        <div className="adm-saved">
          <Notice tone="warn" live>
            <p>{warning}</p>
          </Notice>
        </div>
      ) : null}
      {error ? (
        <div className="adm-saved">
          <ErrorNotice error={error} />
        </div>
      ) : null}
      {saved && !dirty ? (
        <div className="adm-saved">
          <Notice tone="info" live>
            <p>{t('admin.saved')}</p>
          </Notice>
        </div>
      ) : null}
      <form
        className="adm-pad"
        noValidate
        onSubmit={(event) => {
          event.preventDefault();
          if (!saving && checked.ok && Object.keys(checked.changes).length > 0) onSave(checked.changes, group);
        }}
      >
        {/* A card with one field keeps it in one column, as the cards beside it do. */}
        <div className="adm-g2 adm-cols-kept">
          {settings.map((setting) => (
            <div key={setting.key} className={isWide(setting) ? 'wide' : undefined}>
              <Field
                setting={setting}
                value={draft[setting.key] ?? ''}
                error={errors[setting.key]}
                // The server refuses the relay with no address; one that is on can still go off.
                blocked={
                  setting.key === 'kemlock_push_relay' &&
                  draft[setting.key] !== 'true' &&
                  !(draft['kemlock_push_relay_url'] ?? '').trim()
                    ? 'admin.settings.relayNoAddress'
                    : undefined
                }
                onChange={(value) => setDraft((d) => ({ ...d, [setting.key]: value }))}
              />
            </div>
          ))}
        </div>
        {editable ? (
          <div className="actions">
            {dirty ? <Button onPress={() => setDraft(draftOf(settings))}>{t('admin.discard')}</Button> : null}
            <Button
              type="submit"
              variant="primary"
              isDisabled={saving || !dirty}
              // Each group has its own Save: the name says which.
              aria-label={t('admin.settings.saveSection', { section: title })}
            >
              {t('action.save')}
            </Button>
          </div>
        ) : null}
      </form>
    </section>
  );
}

/** The address and data folder: configuration, so shown here and not edited. */
export function AddressCard({ address }: { address: ServerAddress }) {
  const t = useT();
  return (
    <section className="card" aria-labelledby="h-address">
      <div className="adm-head">
        <h2 id="h-address">{t('admin.settings.address.title')}</h2>
      </div>
      <div className="adm-pad">
        <dl className="summary">
          <div>
            <dt>{t('admin.settings.address.domain')}</dt>
            <dd className="mono">{address.domain}</dd>
          </div>
          <div>
            <dt>{t('admin.settings.address.recorded')}</dt>
            <dd className="mono">{address.recordedDomain ?? t('admin.settings.address.none')}</dd>
          </div>
          <div>
            <dt>{t('admin.settings.address.folder')}</dt>
            <dd className="mono">{address.dataFolder ?? t('admin.settings.address.none')}</dd>
          </div>
        </dl>
        {address.differs ? (
          <Notice tone="warn" live>
            <p>{t('admin.settings.address.differs')}</p>
          </Notice>
        ) : null}
        <p className="hint">{t('admin.settings.address.note')}</p>
      </div>
    </section>
  );
}

export interface SettingsViewProps {
  settings: AdminSetting[];
  onSave: (changes: SettingChanges, group: string) => void;
  /** The group that was just saved. */
  savedGroup?: string | undefined;
  /** The group whose save is on its way, if any. */
  savingGroup?: string | undefined;
  /** How many times each group has been saved: a save starts the group over, even when the
   *  server sends it back unchanged (a secret replaced by another). */
  saves?: Record<string, number> | undefined;
  error?: unknown;
  /** The group whose save failed with `error`. */
  failedGroup?: string | undefined;
  /** The address and data folder, when the server says. */
  address?: ServerAddress | undefined;
  /** The email breach lookup is on and the server has no mail: anyone with an account could look up addresses. */
  breachLookupWarning?: boolean | undefined;
}

export function SettingsView({ settings, onSave, savedGroup, savingGroup, saves, error, failedGroup, address, breachLookupWarning }: SettingsViewProps) {
  const t = useT();
  return (
    <>
      <PageHead title={t('admin.settings')} lede={t('admin.settings.lede')} />
      {groupsOf(settings).map((view) => (
        <Group
          // A saved group remounts with what the server kept; the others keep their unsaved edits.
          key={`${view.group}:${saves?.[view.group] ?? 0}:${JSON.stringify(view.settings)}`}
          group={view.group}
          settings={view.settings}
          saved={savedGroup === view.group}
          saving={savingGroup === view.group}
          onSave={onSave}
          error={failedGroup === view.group ? error : undefined}
          warning={view.group === 'reports' && breachLookupWarning ? t('admin.settings.reports.warning') : undefined}
        />
      ))}
      {address ? <AddressCard address={address} /> : null}
    </>
  );
}

export default function Settings() {
  const queryClient = useQueryClient();
  const { guard, dialog } = useReauth(admin);
  const settings = useQuery({ queryKey: ['admin', 'settings'], queryFn: () => admin.settings() });
  const [saved, setSaved] = useState<string | undefined>();
  const [saves, setSaves] = useState<Record<string, number>>({});
  // An older server has no such route: the card is left out.
  const address = useQuery({ queryKey: ['admin', 'server-address'], queryFn: () => admin.serverAddress(), retry: false });
  // What the server says beside the settings (the open-lookup warning): read again after every save.
  const notes = useQuery({ queryKey: ['admin', 'settings-notes'], queryFn: () => admin.settingsNotes(), retry: false });
  const save = useMutation({
    mutationFn: async (input: { changes: SettingChanges; group: string }) => {
      const result = await guard((token) => admin.saveSettings(input.changes, token));
      return { group: input.group, result };
    },
    onSuccess: ({ group, result }) => {
      setSaved(group);
      setSaves((counts) => ({ ...counts, [group]: (counts[group] ?? 0) + 1 }));
      // The server answers every setting as it is now: secrets cleared, numbers normalised.
      queryClient.setQueryData(['admin', 'settings'], result);
      void queryClient.invalidateQueries({ queryKey: ['admin', 'settings-notes'] });
    },
  });
  if (settings.isPending) return <Loading />;
  if (!settings.data) return <LoadFailed title="admin.settings" error={settings.error} retrying={settings.isFetching} onRetry={() => void settings.refetch()} />;
  return (
    <>
      <SettingsView
        settings={settings.data}
        onSave={(changes, group) => {
          setSaved(undefined);
          save.mutate({ changes, group });
        }}
        savedGroup={saved}
        savingGroup={save.isPending ? save.variables?.group : undefined}
        saves={saves}
        error={save.error}
        failedGroup={save.variables?.group}
        address={address.data}
        breachLookupWarning={notes.data?.breachLookupWarning}
      />
      {dialog}
    </>
  );
}
