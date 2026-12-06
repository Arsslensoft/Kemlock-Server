// Whether this device may send Pwned Passwords requests (docs/security-reports.md, section 7). The
// synced `leakCheck` says the account wants the check; before this device makes its first request the
// person confirms here once. The decision is kept in this browser per account (confirmed, declined,
// or not asked) and never synced. When the synced value turns false, the confirmation is cleared.
//
// The Health page used to keep a per-account `kemlock.health.hibp.<account>` answer of `on` or
// `off`; `migrateOldChoice` carries it over once.

export type LeakConfirmation = 'confirmed' | 'declined' | undefined;

/** The part of `Storage` this module uses, so tests can pass a fake. */
export type ConfirmationStorage = Pick<Storage, 'getItem' | 'setItem' | 'removeItem'>;

const KEY = 'kemlock.reports.leakCheck';
const OLD_KEY = 'kemlock.health.hibp';

function browserStorage(): ConfirmationStorage | undefined {
  try {
    return window.localStorage;
  } catch {
    return undefined;
  }
}

/**
 * The answer kept for this device, or undefined (not asked) when there is none. It is stored as
 * `{"choice": "confirmed" | "declined", "stamp": <int>}`, where `stamp` is the synced
 * `leakCheck.changedAt` when the person answered; it counts only while `stamp` is still the current
 * `leakCheck.changedAt` (`stamp` here), so another device that turned the check off and on again makes
 * this one ask again. A value of any other shape (the plain word an older version stored) is no answer.
 */
export function readLeakConfirmation(
  account: string,
  stamp: number,
  storage: ConfirmationStorage | undefined = browserStorage(),
): LeakConfirmation {
  try {
    const text = storage?.getItem(`${KEY}.${account}`);
    if (typeof text !== 'string') return undefined;
    const value: unknown = JSON.parse(text);
    if (typeof value !== 'object' || value === null || Array.isArray(value)) return undefined;
    const { choice, stamp: kept } = value as { choice?: unknown; stamp?: unknown };
    if (choice !== 'confirmed' && choice !== 'declined') return undefined;
    if (typeof kept !== 'number' || !Number.isInteger(kept) || kept !== stamp) return undefined;
    return choice;
  } catch {
    return undefined;
  }
}

/**
 * Keeps the person's answer for this device, stamped with the synced `leakCheck.changedAt` of the
 * moment (the new one, when the answer turns the check on); `undefined` clears it (back to "not asked").
 */
export function writeLeakConfirmation(
  account: string,
  value: LeakConfirmation,
  stamp: number,
  storage: ConfirmationStorage | undefined = browserStorage(),
): void {
  try {
    if (value === undefined) storage?.removeItem(`${KEY}.${account}`);
    else storage?.setItem(`${KEY}.${account}`, JSON.stringify({ choice: value, stamp }));
  } catch {
    // The answer holds for this page only; the next visit asks again.
  }
}

/**
 * The answer the Health page kept: `on` (the person said yes there) or `off`. Nothing is written
 * here: the caller turns the synced `leakCheck` on first and records the confirmation with the new
 * stamp, and an `off` needs no answer (the synced setting is off). Undefined when there is none.
 */
export function migrateOldChoice(
  account: string,
  storage: ConfirmationStorage | undefined = browserStorage(),
): 'on' | 'off' | undefined {
  try {
    const old = storage?.getItem(`${OLD_KEY}.${account}`);
    return old === 'on' || old === 'off' ? old : undefined;
  } catch {
    return undefined;
  }
}

/** Drops the old answer, once the synced setting has been written (or needs no writing). */
export function forgetOldChoice(account: string, storage: ConfirmationStorage | undefined = browserStorage()): void {
  try {
    storage?.removeItem(`${OLD_KEY}.${account}`);
  } catch {
    // Nothing to do: the next load finds it again and does the same.
  }
}
