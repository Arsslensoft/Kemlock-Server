// `healthIgnore` (docs/security-reports.md, section 6): the findings a person dismissed, kept in the
// item's own sealed body so they sync and every client honours them. This file reads, writes and
// merges them. Reading tolerates anything; writing leaves every other key of the body, and every
// entry it doesn't touch, as it was.
import type { ItemData } from '@/features/vault/vault';
import { type Dismissal, type FindingKind, type HealthIgnore, PASSWORD_KINDS } from './types';

export const HEALTH_IGNORE_KEY = 'healthIgnore';

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** One entry, or undefined when it has no whole-number `at`. */
export function readDismissal(raw: unknown): Dismissal | undefined {
  if (!isRecord(raw)) return undefined;
  const at = raw['at'];
  if (typeof at !== 'number' || !Number.isFinite(at) || !Number.isInteger(at)) return undefined;
  const context = raw['context'];
  return { at, context: typeof context === 'string' ? context : '' };
}

/** The dismissals of a body; an entry that can't be read is left out. */
export function readHealthIgnore(data: ItemData | null | undefined): HealthIgnore {
  const raw = data?.[HEALTH_IGNORE_KEY];
  const out: HealthIgnore = {};
  if (!isRecord(raw)) return out;
  for (const [kind, value] of Object.entries(raw)) {
    const entry = readDismissal(value);
    if (entry) Object.defineProperty(out, kind, { value: entry, enumerable: true, writable: true, configurable: true });
  }
  return out;
}

/**
 * The dismissals of a login as the engine reads them: its `healthIgnore`, plus the older
 * `codeWarning: false`, which counts as a dismissal of `noTwoStep`.
 */
export function effectiveHealthIgnore(data: ItemData | null | undefined): HealthIgnore {
  const out = readHealthIgnore(data);
  if (data?.['codeWarning'] === false && !Object.hasOwn(out, 'noTwoStep')) {
    out['noTwoStep'] = { at: 0, context: '' };
  }
  return out;
}

/** The `healthIgnore` value to store: the raw entries of the body with `kind` set (or removed when `entry` is undefined). */
function nextRaw(data: ItemData | null | undefined, kind: string, entry: Dismissal | undefined): Record<string, unknown> {
  const raw = data?.[HEALTH_IGNORE_KEY];
  const next: Record<string, unknown> = isRecord(raw) ? { ...raw } : {};
  if (entry === undefined) delete next[kind];
  else next[kind] = { at: entry.at, context: entry.context };
  return next;
}

/**
 * The fields to merge into an item to dismiss a finding. `noTwoStep` also writes `codeWarning: false`,
 * so clients that don't read `healthIgnore` still honour it.
 */
export function dismissFields(data: ItemData | null | undefined, kind: FindingKind, entry: Dismissal): ItemData {
  const fields: ItemData = { [HEALTH_IGNORE_KEY]: nextRaw(data, kind, entry) };
  if (kind === 'noTwoStep') fields['codeWarning'] = false;
  return fields;
}

/** The fields to merge into an item to bring a dismissal back; `noTwoStep` clears `codeWarning` too. */
export function restoreFields(data: ItemData | null | undefined, kind: FindingKind): ItemData | undefined {
  const raw = data?.[HEALTH_IGNORE_KEY];
  const has = isRecord(raw) && Object.hasOwn(raw, kind);
  const warned = kind === 'noTwoStep' && data?.['codeWarning'] === false;
  if (!has && !warned) return undefined;
  const next = nextRaw(data, kind, undefined);
  const fields: ItemData = { [HEALTH_IGNORE_KEY]: Object.keys(next).length > 0 ? next : undefined };
  if (warned) fields['codeWarning'] = undefined;
  return fields;
}

/**
 * The fields to merge when a login's password changes: its password-kind dismissals go, since they were
 * about the old password. Undefined when there are none.
 */
export function clearPasswordIgnoreFields(data: ItemData | null | undefined): ItemData | undefined {
  const raw = data?.[HEALTH_IGNORE_KEY];
  if (!isRecord(raw) || !PASSWORD_KINDS.some((kind) => Object.hasOwn(raw, kind))) return undefined;
  const next: Record<string, unknown> = {};
  for (const [kind, value] of Object.entries(raw)) {
    if (!(PASSWORD_KINDS as readonly string[]).includes(kind)) next[kind] = value;
  }
  return { [HEALTH_IGNORE_KEY]: Object.keys(next).length > 0 ? next : undefined };
}

/** Two sets of dismissals as one: the engine takes the union, the later `at` of an entry both hold. */
export function mergeHealthIgnore(a: HealthIgnore, b: HealthIgnore | undefined): HealthIgnore {
  if (!b) return a;
  const out: HealthIgnore = { ...a };
  for (const [kind, entry] of Object.entries(b)) {
    const held = Object.hasOwn(out, kind) ? out[kind] : undefined;
    if (!held || entry.at > held.at) out[kind] = entry;
  }
  return out;
}
