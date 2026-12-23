// What this browser holds that a restored server may lack (restore.ts), kept in IndexedDB sealed by
// the worker under the account's user key (`sealLocal`), the way the manifest records are
// (src/manifest/records.ts). It is put by before the page lets go of anything, and it outlives the
// tab and the lock on purpose: these may be the only copies there are. Nothing is ever stored
// unsealed, and no key stays with it.
import { withKeys } from '@/local/gate';
import { type Reseal, registerLocalStore } from '@/local/registry';
import type { LocalSeal } from '@/spaces/anchors';
import type { ItemData } from './vault';

/** An item put by: to be written back, or deleted again. */
export interface Unsent {
  id: string;
  owner: string;
  kind: string;
  /** The revision the page had; of a deletion, the tombstone's. */
  revision: number;
  collectionId?: string;
  data: ItemData;
  deleted?: boolean;
  /** The server has something else at this revision or a higher one. */
  differs?: boolean;
  /** The server has a newer copy put by of this item: this one is never written over it. */
  otherSent?: boolean;
  /** Deleted on the server since: never sent as it is. */
  gone?: boolean;
  /** The signed list names a newer version than this one, so it isn't sent over it. */
  newerListed?: boolean;
  /** Written, and not named by a stored signed list yet: kept until one does. */
  unlisted?: boolean;
  /** The server turned it down. */
  refused?: boolean;
  /** When this copy was first put by. */
  putAt?: number;
  /** Of a deletion: when this browser first saw it, to tell what was written since. */
  seenAt?: number;
  /** A deletion waiting for the person: more than a few would be made again at once. */
  ask?: boolean;
  /** The person said to make this deletion again. */
  approved?: boolean;
}

export interface RestoreState {
  /** Every owner's, whether the person has said its server was restored or not. */
  items: Unsent[];
  /**
   * The owners the person said were restored, whose entries are sent; `read` once everything was
   * read again from that server.
   */
  accepted: Record<string, { read?: boolean }>;
}

export interface OutboxStore {
  load(account: string): Promise<RestoreState | null>;
  /**
   * Reads, changes and keeps what is put by, in one step that no other tab of this browser comes
   * between. False when the browser's storage didn't take it: only this page holds it then. Throws
   * when it can't be sealed, and nothing may be let go of.
   */
  update(account: string, change: (state: RestoreState) => RestoreState): Promise<boolean>;
  /** How many sealed sets of items here open under no key in use, so can't be offered. */
  aside(account: string): Promise<number>;
  /** The person says to delete those. */
  dropAside(account: string): Promise<void>;
}

const DATABASE = 'kemlock-restore';
const STORE = 'outbox';
const labelOf = (account: string) => `restore/${account}`;
/** Where a value that opens under no key in use now is set aside, so it isn't written over. */
const asideKey = (account: string) => `${account}|unreadable`;

const nothing = (): RestoreState => ({ items: [], accepted: {} });

function open(factory: IDBFactory): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const req = factory.open(DATABASE, 1);
    req.onupgradeneeded = () => req.result.createObjectStore(STORE);
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error ?? new Error('indexeddb'));
    req.onblocked = () => reject(new Error('indexeddb'));
  });
}

async function withStore<T>(
  factory: IDBFactory,
  mode: IDBTransactionMode,
  run: (store: IDBObjectStore) => IDBRequest<T>,
): Promise<T> {
  const db = await open(factory);
  try {
    return await new Promise<T>((resolve, reject) => {
      const tx = db.transaction(STORE, mode);
      const req = run(tx.objectStore(STORE));
      tx.oncomplete = () => resolve(req.result);
      tx.onerror = () => reject(tx.error ?? new Error('indexeddb'));
      tx.onabort = () => reject(tx.error ?? new Error('indexeddb'));
    });
  } finally {
    db.close();
  }
}

export function createOutboxStore(factory: IDBFactory | undefined, seal: LocalSeal): OutboxStore {
  /** By account, the sealed text storage didn't take (null: a removal it didn't take). */
  const pageOnly = new Map<string, string | null>();
  /** Accounts whose page copy was made without reading storage: the two are joined once it reads. */
  const blind = new Set<string>();
  let tail: Promise<unknown> = Promise.resolve();

  /** One at a time, in this tab and across tabs. */
  function alone<T>(account: string, run: () => Promise<T>): Promise<T> {
    const locks = typeof navigator === 'undefined' ? undefined : navigator.locks;
    const held = async (): Promise<T> =>
      locks ? ((await locks.request(`kemlock-restore/${account}`, run)) as T) : run();
    const next = tail.then(held, held);
    tail = next.catch(() => undefined);
    return next;
  }

  async function stored(key: string): Promise<string | null> {
    if (!factory) return null;
    const raw: unknown = await withStore(factory, 'readonly', (s) => s.get(key));
    return typeof raw === 'string' ? raw : null;
  }

  async function sealedOf(account: string): Promise<string | null> {
    const mine = pageOnly.get(account);
    return mine !== undefined ? mine : stored(account);
  }

  const parse = async (account: string, sealed: string): Promise<RestoreState> =>
    JSON.parse(await seal.openLocal(labelOf(account), sealed)) as RestoreState;

  /** The sealed values set aside because no key in use opened them. */
  async function setAsideOf(account: string): Promise<string[]> {
    const raw = await stored(asideKey(account));
    if (raw === null) return [];
    try {
      const list: unknown = JSON.parse(raw);
      if (Array.isArray(list)) return list as string[];
    } catch {
      // One value, not a list of them.
    }
    return [raw];
  }

  async function setAside(account: string, sealed: string, error: unknown): Promise<void> {
    // Locked: this throws too, and nothing is touched.
    await seal.sealLocal(labelOf(account), '{}');
    if (!factory) throw error;
    const kept = await setAsideOf(account);
    if (kept.includes(sealed)) return;
    await withStore(factory, 'readwrite', (s) => s.put(JSON.stringify([...kept, sealed]), asideKey(account)));
  }

  /** `over` and what only `under` holds. */
  function joined(under: RestoreState, over: RestoreState): RestoreState {
    const have = new Set(over.items.map((entry) => JSON.stringify(entry)));
    return {
      items: [...over.items, ...under.items.filter((entry) => !have.has(JSON.stringify(entry)))],
      accepted: { ...under.accepted, ...over.accepted },
    };
  }

  /** True when what is here now opens under no key in use; throws when locked. */
  async function shut(account: string, sealed: string | null): Promise<boolean> {
    if (sealed === null) return false;
    try {
      await parse(account, sealed);
      return false;
    } catch {
      await seal.sealLocal(labelOf(account), '{}');
      return true;
    }
  }

  return {
    load: (account) =>
      withKeys(account, async () => {
        // Storage that can't be read holds nothing this page can send.
        const sealed = await sealedOf(account).catch(() => null);
        const state = sealed === null ? null : await parse(account, sealed);
        if (!blind.has(account)) return state;
        const under = await stored(account).catch(() => null);
        return under === null ? state : joined(await parse(account, under), state ?? nothing());
      }),
    async update(account, change) {
      // The keys' lock outside the outbox's own, as a replacement takes them.
      return withKeys(account, () => alone(account, async () => {
        let durable = factory !== undefined;
        const mine = pageOnly.get(account);
        let under: string | null = null;
        // What can't be read is not written over: this page holds its own until it can.
        let unread = false;
        if (mine === undefined || blind.has(account)) {
          under = await stored(account).catch(() => {
            unread = true;
            return null;
          });
        }
        let state = nothing();
        for (const sealed of [under, mine ?? null]) {
          if (sealed === null) continue;
          try {
            state = joined(state, await parse(account, sealed));
          } catch (error) {
            // The account's keys were replaced elsewhere: set aside, and a new one is begun.
            await setAside(account, sealed, error);
          }
        }
        const next = change(state);
        const empty = next.items.length === 0 && Object.keys(next.accepted).length === 0;
        const value = empty ? null : await seal.sealLocal(labelOf(account), JSON.stringify(next));
        try {
          if (!factory || unread) throw new Error('indexeddb');
          if (value === null) await withStore(factory, 'readwrite', (s) => s.delete(account));
          else await withStore(factory, 'readwrite', (s) => s.put(value, account));
          pageOnly.delete(account);
          blind.delete(account);
        } catch {
          pageOnly.set(account, value);
          if (unread) blind.add(account);
          else blind.delete(account);
          // Nothing to keep is nothing lost, where it is known what was there.
          durable = empty && !unread;
        }
        return durable;
      }));
    },
    aside: (account) =>
      withKeys(account, async () => {
        const kept = await setAsideOf(account);
        return kept.length + ((await shut(account, await sealedOf(account))) ? 1 : 0);
      }),
    async dropAside(account) {
      return withKeys(account, () => alone(account, async () => {
        if (!factory) return;
        if (await shut(account, await sealedOf(account))) {
          pageOnly.delete(account);
          await withStore(factory, 'readwrite', (s) => s.delete(account));
        }
        await withStore(factory, 'readwrite', (s) => s.delete(asideKey(account)));
      }));
    },
  };
}

/** Seals again what is kept for `account`, during a root-key rotation (src/local/registry.ts). */
export async function resealOutbox(factory: IDBFactory, account: string, reseal: Reseal): Promise<void> {
  const move = async () => {
    const raw: unknown = await withStore(factory, 'readonly', (s) => s.get(account));
    if (typeof raw !== 'string') return;
    let moved: string;
    try {
      moved = await reseal(labelOf(account), raw);
    } catch {
      // Doesn't open now: left as it is.
      return;
    }
    await withStore(factory, 'readwrite', (s) => s.put(moved, account));
  };
  const locks = typeof navigator === 'undefined' ? undefined : navigator.locks;
  if (locks) await locks.request(`kemlock-restore/${account}`, move);
  else await move();
}

registerLocalStore({
  name: 'restore',
  async resealAll(account, reseal) {
    if (typeof indexedDB === 'undefined') return;
    await resealOutbox(indexedDB, account, reseal);
  },
});
