// Nothing reads or writes what this browser keeps sealed before a key replacement that was cut
// short has been finished (`./resealJournal`): read too early, a value still under the old keys
// passes for one no key opens any more, and is dropped. Every such store waits here first. The app
// says what finishing is (`app/keyWiring.ts`); it runs once for each time the vault opens.
//
// Nor does a tab whose keys have been replaced, in this browser or elsewhere, read or write one:
// what it can't open it would take for dropped and drop, and what it seals nothing else would open.
// Each unlock and each replacement says which keys the browser is on now, in the clear: their
// version and public fingerprint. A tab that holds others of an older or the same version locks. A
// tab says keys other than those said, lower or higher, only once the server has said they are the
// account's, as after a server restored from before a replacement.
//
// The server and the code that finishes a replacement are both asked for with no lock held: a slow
// one holds up no other tab.

/**
 * What is left to finish for `account`, or undefined where nothing is. Asked with no lock held, as
 * it may have code to download; what it answers runs with the keys held alone.
 */
type Finisher = (account: string) => Promise<(() => Promise<void>) | undefined>;

let finish: Finisher | undefined;
const runs = new Map<string, Promise<void>>();

/** Which keys: two sets can share a version number, after a server restore. */
export interface KeyMark {
  version: number;
  /** Their public fingerprint, where it can be told. */
  id?: string;
}

export interface KeyWatch {
  /**
   * The key version of the keys this tab holds for `account`; rejects while it holds none, and with
   * `OtherAccountError` where it is signed in as someone else.
   */
  held(account: string): Promise<number>;
  /** The fingerprint of those keys. */
  identify?(account: string): Promise<string>;
  /** The account's keys as the server has them now; rejects where it can't be asked. */
  served?(account: string): Promise<KeyMark>;
  /** The keys said last for `account` in this browser, by any tab. */
  marked(account: string): Promise<KeyMark | undefined>;
  mark(account: string, keys: KeyMark): Promise<void>;
  /** This tab's keys are not the browser's: it locks. */
  behind(): void;
}

/** A sealed store was asked for by a tab whose keys were replaced. */
export class StaleKeysError extends Error {
  constructor() {
    super('the account keys were replaced');
    this.name = 'StaleKeysError';
  }
}

/**
 * A sealed store was asked for one account while the tab is signed in as another: the keys held say
 * nothing of what is kept for the first, and must neither open nor drop it.
 */
export class OtherAccountError extends Error {
  constructor() {
    super('another account is signed in');
    this.name = 'OtherAccountError';
  }
}

/** How long the server is waited for when asked whose keys are current. */
export const ASK_SERVER_MS = 5000;

let watch: KeyWatch | undefined;
const claims = new Map<string, Promise<void>>();
/**
 * What the server bore out for this unlock: `held` are its keys though `seen` was said. It stands in
 * for the mark where storage refused that, and no longer once anything else is said.
 */
const borneOut = new Map<string, { held: KeyMark; seen: KeyMark }>();

export function setKeyWatch(next: KeyWatch | undefined): void {
  watch = next;
  claims.clear();
  borneOut.clear();
}

export function setResealFinisher(run: Finisher | undefined): void {
  finish = run;
  runs.clear();
}

/** The vault opened again, under keys that may be new: the next access looks once more. */
export function resealAgain(): void {
  runs.clear();
  claims.clear();
  borneOut.clear();
}

/** Writers share this lock; saying which keys the browser is on, and moving to them, hold it alone. */
async function underKeys<T>(account: string, mode: 'shared' | 'exclusive', run: () => Promise<T>): Promise<T> {
  const locks = typeof navigator === 'undefined' ? undefined : navigator.locks;
  return locks ? ((await locks.request(`kemlock-keys/${account}`, { mode }, run)) as T) : run();
}

const otherSet = (a: KeyMark, b: KeyMark) =>
  a.version === b.version && a.id !== undefined && b.id !== undefined && a.id !== b.id;

/** Whether `a` and `b` are not the same keys. */
const differ = (a: KeyMark, b: KeyMark) => a.version !== b.version || otherSet(a, b);

/** Whether `held` are not the keys `marked` says: older ones, or another set of that version. */
const notThose = (held: KeyMark, marked: KeyMark) => held.version < marked.version || otherSet(held, marked);

const sameMark = (a: KeyMark, b: KeyMark) => a.version === b.version && a.id === b.id;

/** The keys this tab holds for `account`, or undefined while it holds none. */
async function holding(watching: KeyWatch, account: string): Promise<KeyMark | undefined> {
  // Another account's keys are not "no keys": a store would run with them.
  const none = (error: unknown): undefined => {
    if (error instanceof OtherAccountError) throw error;
    return undefined;
  };
  const version = await watching.held(account).catch(none);
  if (version === undefined) return undefined;
  const id = await watching.identify?.(account).catch(none);
  return id === undefined ? { version } : { version, id };
}

/** Rejects where the tab's keys are another account's: what doesn't open under them says nothing. */
export async function assertKeysOf(account: string): Promise<void> {
  if (watch) await holding(watch, account);
}

/**
 * The keys said last, or undefined where it can't be told. A browser whose storage fails must
 * still read what it keeps: not knowing locks no tab.
 */
const lastMark = (watching: KeyWatch, account: string) => watching.marked(account).catch(() => undefined);

/** Says it where storage takes it: the next access that finds another version says it again. */
const say = (watching: KeyWatch, account: string, keys: KeyMark) =>
  watching.mark(account, keys).catch(() => undefined);

/** `asked`, or a rejection once it has taken too long. */
function inTime<T>(asked: Promise<T>): Promise<T> {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('the server did not answer')), ASK_SERVER_MS);
    void asked.then(resolve, reject).finally(() => clearTimeout(timer));
  });
}

/**
 * Says which keys the tab holds, where that is news. Where they differ from those said last, only
 * the server knows whose are current: it is asked with no lock held, and for a few seconds only,
 * and its answer counts while what is said stays as it was when it was asked. `replaced` where it
 * names others, and nothing is said; `none` while the tab holds no keys.
 */
async function settle(watching: KeyWatch, account: string): Promise<'done' | 'replaced' | 'none'> {
  let answer: { seen: KeyMark; served: KeyMark } | undefined;
  for (;;) {
    const next = await underKeys<'done' | 'replaced' | 'none' | KeyMark>(account, 'exclusive', async () => {
      const held = await holding(watching, account);
      if (!held) return 'none';
      const marked = await lastMark(watching, account);
      // Written only where it says something new: an unlock that changes nothing needs no room.
      if (marked?.version === held.version && (held.id === undefined || marked.id === held.id)) return 'done';
      // Lower than what was said, higher, or another set of that version: a tab left open since
      // before a replacement or a server restore, or keys fetched just before another tab's.
      if (marked && differ(held, marked) && watching.served) {
        if (!answer || !sameMark(answer.seen, marked)) return marked;
        if (differ(held, answer.served)) return 'replaced';
        borneOut.set(account, { held, seen: answer.seen });
      }
      await say(watching, account, held);
      return 'done';
    });
    if (typeof next === 'string') return next;
    answer = { seen: next, served: await inTime(watching.served!(account)) };
  }
}

/** Says, once for each unlock, that the browser is on the keys just opened. */
function claim(account: string): Promise<void> {
  const watching = watch;
  if (!watching) return Promise.resolve();
  let made = claims.get(account);
  if (!made) {
    made = settle(watching, account).then((said) => {
      if (said === 'none') claims.delete(account);
    });
    claims.set(account, made);
    made.catch(() => claims.delete(account));
  }
  return made;
}

/**
 * Resolves once nothing is left to finish for `account`; rejects where that couldn't be done.
 * Finishing holds the keys alone, as a replacement does: beside a tab that writes, the kept copy of
 * a value would go over what was written since. What finishes must not ask for `withKeys`.
 */
export async function localReady(account: string | undefined): Promise<void> {
  if (!account) return;
  await claim(account);
  if (!finish) return;
  let run = runs.get(account);
  if (!run) {
    run = finish(account).then((work) => (work ? underKeys(account, 'exclusive', work) : undefined));
    runs.set(account, run);
    run.catch(() => runs.delete(account));
  }
  return run;
}

/** Runs a read or a write of a sealed store, unless the browser has moved on from this tab's keys. */
export async function withKeys<T>(account: string | undefined, run: () => Promise<T>): Promise<T> {
  await localReady(account);
  const watching = watch;
  if (!watching || !account) return run();
  // With no keys nothing seals or opens anyway: the store says so itself.
  const keys = () => Promise.all([holding(watching, account), lastMark(watching, account)] as const);
  const replaced = () => {
    watching.behind();
    return new StaleKeysError();
  };
  const known = (held: KeyMark | undefined, marked: KeyMark | undefined): boolean => {
    const borne = borneOut.get(account);
    return Boolean(borne && held && marked && !differ(held, borne.held) && sameMark(marked, borne.seen));
  };
  const [newer, last] = await keys();
  // Keys newer than any said: of a sign-in not yet counted as an unlock, or of a tab left open
  // since before a server restore, which must not speak over the tab that has the right ones.
  if (newer && last && newer.version > last.version && !known(newer, last) && (await settle(watching, account)) === 'replaced') {
    throw replaced();
  }
  return underKeys(account, 'shared', async () => {
    const [held, marked] = await keys();
    // Higher than what is said passes only where saying it failed: not where another tab has
    // said something since this one looked.
    const spoken = held && marked && last && held.version > marked.version && !sameMark(marked, last);
    if (held && marked && !known(held, marked) && (notThose(held, marked) || spoken)) throw replaced();
    return run();
  });
}

/**
 * Runs a replacement's move to `version` with no other tab at the stores, and none with the old
 * keys after it. `run` must not ask for `withKeys`: it would wait for itself.
 */
export function replacingKeys<T>(account: string, version: number, run: () => Promise<T>): Promise<T> {
  const watching = watch;
  if (!watching) return run();
  return underKeys(account, 'exclusive', async () => {
    // The server has the new keys whether or not this is said.
    await say(watching, account, { version });
    const result = await run();
    // The worker holds the new keys now: their fingerprint tells them from another set of the
    // same version.
    // The replacement is made whether or not the tab is still this account's to ask.
    const held = await holding(watching, account).catch(() => undefined);
    if (held?.version === version) await say(watching, account, held);
    return result;
  });
}
