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

export function readLeakConfirmation(account: string, storage: ConfirmationStorage | undefined = browserStorage()): LeakConfirmation {
  try {
    const value = storage?.getItem(`${KEY}.${account}`);
    return value === 'confirmed' || value === 'declined' ? value : undefined;
  } catch {
    return undefined;
  }
}

/** Keeps the person's answer for this device; `undefined` clears it (back to "not asked"). */
export function writeLeakConfirmation(
  account: string,
  value: LeakConfirmation,
  storage: ConfirmationStorage | undefined = browserStorage(),
): void {
  try {
    if (value === undefined) storage?.removeItem(`${KEY}.${account}`);
    else storage?.setItem(`${KEY}.${account}`, value);
  } catch {
    // The answer holds for this page only; the next visit asks again.
  }
}

/**
 * Carries the answer the Health page kept over: `on` is a confirmation here, and the caller turns the
 * synced `leakCheck` on; `off` is a decline here. Returns what it found; `forgetOldChoice` removes the
 * old key once the caller is done, so it runs until then. A device that already has an answer keeps it.
 */
export function migrateOldChoice(
  account: string,
  storage: ConfirmationStorage | undefined = browserStorage(),
): 'on' | 'off' | undefined {
  try {
    const old = storage?.getItem(`${OLD_KEY}.${account}`);
    if (old !== 'on' && old !== 'off') return undefined;
    if (readLeakConfirmation(account, storage) === undefined) {
      writeLeakConfirmation(account, old === 'on' ? 'confirmed' : 'declined', storage);
    }
    return old;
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
