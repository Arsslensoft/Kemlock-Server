// The account's report settings (docs/security-reports.md, section 7): one synced item of the kind
// `settings`, sealed like every item, with the fields `leakCheck`, `listRefresh` and
// `oldPasswordDays`. Each field merges on its own: the later `changedAt` wins, and on a tie the
// value that sends less over the network does. Fields this version doesn't know are kept. Nothing is
// written until the person changes a setting; with no item every field is at its default.
//
// What stays on this device is the person's confirmation before the first Pwned Passwords request
// (leakConfirmation.ts), never synced.
import type { ItemData, VaultItem } from '@/features/vault/vault';

/** The server kind of the settings item. The lists of items never show it. */
export const SETTINGS_KIND = 'settings';

export const DEFAULT_OLD_PASSWORD_DAYS = 365;

export interface SettingValue<T> {
  value: T;
  /** Epoch ms of the last change; 0 for a default nobody set. */
  changedAt: number;
  /** Keys of the field this version doesn't know. */
  extra: Record<string, unknown>;
}

export interface ReportSettings {
  id: string;
  leakCheck: SettingValue<boolean>;
  listRefresh: SettingValue<boolean>;
  oldPasswordDays: SettingValue<number>;
  /**
   * Sorted, deduplicated UUIDs of spaces this account has seen with a space chain. Kept as a
   * grow-only set in the account's own sealed settings item so a fresh browser refuses `/chain: []`
   * (chain stripping) for spaces known to be chained.
   */
  chainedSpaces: string[];
  /** Keys of the body this version doesn't know. */
  extra: Record<string, unknown>;
}

const KNOWN = ['id', 'leakCheck', 'listRefresh', 'oldPasswordDays', 'chainedSpaces'];

export function defaultSettings(id: string): ReportSettings {
  return {
    id,
    leakCheck: { value: false, changedAt: 0, extra: {} },
    listRefresh: { value: false, changedAt: 0, extra: {} },
    oldPasswordDays: { value: DEFAULT_OLD_PASSWORD_DAYS, changedAt: 0, extra: {} },
    chainedSpaces: [],
    extra: {},
  };
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function without(record: Record<string, unknown>, keys: readonly string[]): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(record)) if (!keys.includes(key)) out[key] = value;
  return out;
}

function changedAtOf(raw: Record<string, unknown>): number {
  const at = raw['changedAt'];
  return typeof at === 'number' && Number.isInteger(at) ? at : 0;
}

function flag(raw: unknown): SettingValue<boolean> {
  if (isRecord(raw) && typeof raw['value'] === 'boolean') {
    return { value: raw['value'], changedAt: changedAtOf(raw), extra: without(raw, ['value', 'changedAt']) };
  }
  return { value: false, changedAt: 0, extra: {} };
}

function days(raw: unknown): SettingValue<number> {
  const value = isRecord(raw) ? raw['value'] : undefined;
  if (isRecord(raw) && typeof value === 'number' && Number.isInteger(value) && value >= 0) {
    return { value, changedAt: changedAtOf(raw), extra: without(raw, ['value', 'changedAt']) };
  }
  return { value: DEFAULT_OLD_PASSWORD_DAYS, changedAt: 0, extra: {} };
}

function readChainedSpaces(raw: unknown): string[] {
  if (!Array.isArray(raw)) return [];
  const ids = new Set<string>();
  for (const entry of raw) {
    if (typeof entry === 'string' && entry.length > 0) ids.add(entry);
  }
  return [...ids].sort();
}

/** The settings a body holds; a field it lacks, or can't be read, is at its default. */
export function readSettings(data: ItemData | null | undefined, id: string): ReportSettings {
  if (!data) return defaultSettings(id);
  return {
    id: typeof data['id'] === 'string' && data['id'] !== '' ? data['id'] : id,
    leakCheck: flag(data['leakCheck']),
    listRefresh: flag(data['listRefresh']),
    oldPasswordDays: days(data['oldPasswordDays']),
    chainedSpaces: readChainedSpaces(data['chainedSpaces']),
    extra: without(data, KNOWN),
  };
}

function valueJson<T>(setting: SettingValue<T>): Record<string, unknown> {
  return { value: setting.value, changedAt: setting.changedAt, ...setting.extra };
}

/** The body to seal. Omits `chainedSpaces` when empty so older settings bodies stay byte-for-byte compatible. */
export function settingsBody(settings: ReportSettings): ItemData {
  return {
    ...settings.extra,
    id: settings.id,
    leakCheck: valueJson(settings.leakCheck),
    listRefresh: valueJson(settings.listRefresh),
    oldPasswordDays: valueJson(settings.oldPasswordDays),
    ...(settings.chainedSpaces.length > 0 ? { chainedSpaces: settings.chainedSpaces } : {}),
  };
}

function pick<T>(a: SettingValue<T>, b: SettingValue<T>, lessSent: (x: T, y: T) => boolean): SettingValue<T> {
  if (a.changedAt !== b.changedAt) return a.changedAt > b.changedAt ? a : b;
  if (lessSent(a.value, b.value)) return a;
  if (lessSent(b.value, a.value)) return b;
  return JSON.stringify(valueJson(a)) >= JSON.stringify(valueJson(b)) ? a : b;
}

function latest(settings: ReportSettings): number {
  return Math.max(settings.leakCheck.changedAt, settings.listRefresh.changedAt, settings.oldPasswordDays.changedAt);
}

/** The settings two copies of the account's item make together. The same whichever copy is first. */
export function mergeSettings(a: ReportSettings, b: ReportSettings): ReportSettings {
  const aLater =
    latest(a) !== latest(b)
      ? latest(a) > latest(b)
      : JSON.stringify(settingsBody(a)) >= JSON.stringify(settingsBody(b));
  const later = aLater ? a : b;
  const earlier = aLater ? b : a;
  return {
    id: later.id,
    leakCheck: pick(a.leakCheck, b.leakCheck, (x, y) => !x && y),
    listRefresh: pick(a.listRefresh, b.listRefresh, (x, y) => !x && y),
    oldPasswordDays: pick(a.oldPasswordDays, b.oldPasswordDays, (x, y) => x < y),
    chainedSpaces: [...new Set([...a.chainedSpaces, ...b.chainedSpaces])].sort(),
    extra: { ...earlier.extra, ...later.extra },
  };
}

/** Returns a copy with `spaceIds` added to the grow-only `chainedSpaces` set. */
export function addChainedSpaces(settings: ReportSettings, spaceIds: readonly string[]): ReportSettings {
  const merged = new Set(settings.chainedSpaces);
  for (const spaceId of spaceIds) {
    if (spaceId.length > 0) merged.add(spaceId);
  }
  if (merged.size === settings.chainedSpaces.length) return settings;
  return { ...settings, chainedSpaces: [...merged].sort() };
}

export interface SettingsChange {
  leakCheck?: boolean;
  listRefresh?: boolean;
  oldPasswordDays?: number;
}

/** A copy with the given settings changed, each one that differs stamped `now`. */
export function changeSettings(settings: ReportSettings, change: SettingsChange, now: number): ReportSettings {
  const next = (old: SettingValue<boolean>, value: boolean | undefined): SettingValue<boolean> =>
    value === undefined || value === old.value ? old : { value, changedAt: now, extra: old.extra };
  const nextDays = (old: SettingValue<number>, value: number | undefined): SettingValue<number> => {
    if (value === undefined) return old;
    const clean = Math.max(0, Math.floor(value));
    return clean === old.value ? old : { value: clean, changedAt: now, extra: old.extra };
  };
  return {
    ...settings,
    leakCheck: next(settings.leakCheck, change.leakCheck),
    listRefresh: next(settings.listRefresh, change.listRefresh),
    oldPasswordDays: nextDays(settings.oldPasswordDays, change.oldPasswordDays),
  };
}

/** The account's own settings item among the items of the kind: the one with its id, not the first of its kind. */
export function settingsItemOf(items: readonly VaultItem[], id: string | undefined): VaultItem | undefined {
  return id === undefined ? undefined : items.find((candidate) => candidate.kind === SETTINGS_KIND && candidate.id === id);
}

/**
 * The id of the account's settings item: the first 16 bytes of `SHA-256("kemlock-settings-v1|" + userId)`
 * with the version nibble set to 8 and the variant to RFC 4122, as a lower-case UUID. Every device of
 * the account computes the same id, so two first writes merge instead of making two items.
 */
export async function settingsItemId(userId: string): Promise<string> {
  const digest = await globalThis.crypto.subtle.digest('SHA-256', new TextEncoder().encode(`kemlock-settings-v1|${userId}`));
  const bytes = new Uint8Array(digest).slice(0, 16);
  bytes[6] = ((bytes[6] ?? 0) & 0x0f) | 0x80;
  bytes[8] = ((bytes[8] ?? 0) & 0x3f) | 0x80;
  const hex = Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}
