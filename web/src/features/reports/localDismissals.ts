// Device-local dismissals (docs/security-reports.md, section 6): a member without edit rights on an
// item's collection can't write `healthIgnore` into it, so their dismissal has the same shape but
// stays in this browser, per account, and is never synced. The engine takes the union of both.
import { readDismissal } from './healthIgnore';
import type { Dismissal, FindingKind, HealthIgnore } from './types';

const KEY = 'kemlock.reports.dismissals';

export type DismissalStorage = Pick<Storage, 'getItem' | 'setItem'>;

function browserStorage(): DismissalStorage | undefined {
  try {
    return window.localStorage;
  } catch {
    return undefined;
  }
}

type Stored = Record<string, Record<string, unknown>>;

function read(account: string, storage: DismissalStorage | undefined): Stored {
  try {
    const raw = storage?.getItem(`${KEY}.${account}`);
    const parsed: unknown = raw ? JSON.parse(raw) : {};
    return typeof parsed === 'object' && parsed !== null && !Array.isArray(parsed) ? (parsed as Stored) : {};
  } catch {
    return {};
  }
}

function write(account: string, stored: Stored, storage: DismissalStorage | undefined): void {
  try {
    storage?.setItem(`${KEY}.${account}`, JSON.stringify(stored));
  } catch {
    // Blocked storage: the dismissal holds for this page only (the caller keeps it in memory).
  }
}

/** Every item's local dismissals, by item id. An entry that can't be read is left out. */
export function readLocalDismissals(account: string, storage: DismissalStorage | undefined = browserStorage()): Map<string, HealthIgnore> {
  const out = new Map<string, HealthIgnore>();
  for (const [itemId, kinds] of Object.entries(read(account, storage))) {
    if (typeof kinds !== 'object' || kinds === null) continue;
    const ignore: HealthIgnore = {};
    for (const [kind, value] of Object.entries(kinds)) {
      const entry = readDismissal(value);
      if (entry) Object.defineProperty(ignore, kind, { value: entry, enumerable: true, writable: true, configurable: true });
    }
    if (Object.keys(ignore).length > 0) out.set(itemId, ignore);
  }
  return out;
}

export function addLocalDismissal(
  account: string,
  itemId: string,
  kind: FindingKind,
  entry: Dismissal,
  storage: DismissalStorage | undefined = browserStorage(),
): void {
  const stored = read(account, storage);
  stored[itemId] = { ...(stored[itemId] ?? {}), [kind]: { at: entry.at, context: entry.context } };
  write(account, stored, storage);
}

export function removeLocalDismissal(
  account: string,
  itemId: string,
  kind: FindingKind,
  storage: DismissalStorage | undefined = browserStorage(),
): void {
  const stored = read(account, storage);
  const kinds = stored[itemId];
  if (!kinds || !Object.hasOwn(kinds, kind)) return;
  const { [kind]: _gone, ...rest } = kinds;
  if (Object.keys(rest).length === 0) delete stored[itemId];
  else stored[itemId] = rest;
  write(account, stored, storage);
}
