// The settings screen works from the server's own catalogue (`GET /admin/v1/settings`): each
// setting says its kind and bounds, so the form is built from it and checked the way the server
// will check it. Values are text on the wire (`"true"`, `"587"`).
import type { AdminSetting, SettingChanges } from '@/api/admin';
import type { MessageId } from '@/i18n';

/** The console's sections, in the order they are shown; a group the server adds goes after them. */
export const GROUP_ORDER = ['smtp', 'push', 'backups', 'signups', 'files', 'retention', 'rate-limits', 'security', 'federation', 'reports'] as const;

export interface SettingGroupView {
  group: string;
  settings: AdminSetting[];
}

export function groupsOf(settings: AdminSetting[]): SettingGroupView[] {
  const known: string[] = [...GROUP_ORDER];
  const extra = [...new Set(settings.map((s) => s.group))].filter((g) => !known.includes(g));
  return [...known, ...extra]
    .map((group) => ({ group, settings: settings.filter((s) => s.group === group) }))
    .filter((view) => view.settings.length > 0);
}

/** What the person is typing: a setting's key to its text. A secret starts empty, and stays so. */
export type Draft = Record<string, string>;

export function draftOf(settings: AdminSetting[]): Draft {
  const draft: Draft = {};
  for (const setting of settings) {
    draft[setting.key] = setting.kind === 'secret' ? '' : (setting.value ?? '');
  }
  return draft;
}

export type SettingErrors = Record<string, MessageId>;
export type Checked =
  | { ok: true; changes: SettingChanges }
  | { ok: false; errors: SettingErrors };

const WHOLE_NUMBER = /^-?\d+$/;
/** A host name or address: no spaces and no slash, so no `https://` typed by mistake. */
export const HOST_PATTERN = '[^\\s\\/]+';
const HOST = new RegExp(`^${HOST_PATTERN}$`);

/** What a few text settings need beyond their length, as the server asks for it, or as it uses it. */
const TEXT_CHECKS: Record<string, [(value: string) => boolean, MessageId]> = {
  smtp_host: [(value) => HOST.test(value), 'admin.settings.error.host'],
  backup_recipient: [(value) => /^age1[a-z0-9]{58}$/.test(value), 'error.ageRecipient'],
  backup_destination: [(value) => !/^\/|:|(^|[\\/])\.\.?([\\/]|$)/.test(value), 'admin.settings.error.folder'],
  kemlock_push_relay_url: [(value) => /^https:\/\/[^\s/]+\.[^\s/]/.test(value), 'admin.settings.error.https'],
  // security.txt takes the last two as well: a fingerprint, and a record in the DNS.
  security_encryption: [(value) => /^(?:https:\/\/[^\s/]|openpgp4fpr:|dns:)\S*$/.test(value), 'admin.settings.error.https'],
  security_contact: [
    (value) => /^(?:(?:mailto:)?[^\s@:]+@[^\s@]+\.[^\s@]+|tel:\+?[\d().-]+|https:\/\/[^\s/]\S*)$/.test(value),
    'admin.settings.error.contact',
  ],
};

/** Whether the draft differs from what is saved: a typed secret counts. */
export function isDirty(settings: AdminSetting[], draft: Draft): boolean {
  const saved = draftOf(settings);
  return settings.some((setting) => !setting.readOnly && (draft[setting.key] ?? '') !== (saved[setting.key] ?? ''));
}

/** The error a typed value earns, or undefined. The server checks again, so this only spares a trip. */
export function errorOf(setting: AdminSetting, text: string): MessageId | undefined {
  const value = text.trim();
  switch (setting.kind) {
    case 'int': {
      // Without both bounds there is no range to name.
      const wrong = setting.min != null && setting.max != null ? 'admin.settings.error.number' : 'admin.settings.error.whole';
      if (!WHOLE_NUMBER.test(value)) return wrong;
      const n = Number(value);
      if (setting.min != null && n < setting.min) return wrong;
      if (setting.max != null && n > setting.max) return wrong;
      return undefined;
    }
    case 'choice':
      return setting.choices?.includes(value) ? undefined : 'admin.settings.error.choice';
    case 'email':
      return value === '' || /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value) ? undefined : 'error.email';
    case 'text': {
      const check = TEXT_CHECKS[setting.key];
      if (check && value !== '' && !check[0](value)) return check[1];
      return setting.maxLength != null && value.length > setting.maxLength
        ? 'admin.settings.error.tooLong'
        : undefined;
    }
    default:
      return undefined;
  }
}

/**
 * The changes a draft makes to the settings of one group: only what differs from what is saved,
 * never a setting the environment sets, and a secret only when one was typed.
 */
export function changesOf(settings: AdminSetting[], draft: Draft): Checked {
  const changes: SettingChanges = {};
  const errors: SettingErrors = {};
  for (const setting of settings) {
    if (setting.readOnly) continue;
    const typed = draft[setting.key] ?? '';
    if (setting.kind === 'secret') {
      if (typed !== '') changes[setting.key] = typed;
      continue;
    }
    if (typed === (setting.value ?? '')) continue;
    const error = errorOf(setting, typed);
    if (error) errors[setting.key] = error;
    else changes[setting.key] = typed.trim();
  }
  return Object.keys(errors).length > 0 ? { ok: false, errors } : { ok: true, changes };
}
