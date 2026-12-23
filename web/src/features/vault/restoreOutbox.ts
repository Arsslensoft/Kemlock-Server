// What this browser holds that a restored server may lack (restore.ts), kept in IndexedDB sealed by
// the worker under the account's user key (`sealLocal`), the way the manifest records are
// (src/manifest/records.ts). It is put by before the page lets go of anything, and it outlives the
// tab and the lock on purpose: these may be the only copies there are. Nothing is ever stored
// unsealed, and no key stays with it.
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

  async function sealedOf(account: string): Promise<string | null> {
    const mine = pageOnly.get(account);
    if (mine !== undefined) return mine;
    if (!factory) return null;
    const raw: unknown = await withStore(factory, 'readonly', (s) => s.get(account));
    return typeof raw === 'string' ? raw : null;
  }

  const parse = async (account: string, sealed: string): Promise<RestoreState> =>
    JSON.parse(await seal.openLocal(labelOf(account), sealed)) as RestoreState;

  return {
    async load(account) {
      // Storage that can't be read holds nothing this page can send.
      const sealed = await sealedOf(account).catch(() => null);
      return sealed === null ? null : parse(account, sealed);
    },
    update(account, change) {
      return alone(account, async () => {
        let durable = factory !== undefined;
        const sealed = await sealedOf(account).catch(() => {
          durable = false;
          return null;
        });
        let state = nothing();
        if (sealed !== null) {
          try {
            state = await parse(account, sealed);
          } catch (error) {
            // Locked: this throws too, and nothing is touched. Else no key in use opens it (the
            // account's keys were replaced elsewhere): set aside, and a new one is begun.
            await seal.sealLocal(labelOf(account), '{}');
            if (!factory) throw error;
            await withStore(factory, 'readwrite', (s) => s.put(sealed, asideKey(account)));
          }
        }
        const next = change(state);
        const empty = next.items.length === 0 && Object.keys(next.accepted).length === 0;
        const value = empty ? null : await seal.sealLocal(labelOf(account), JSON.stringify(next));
        try {
          if (!factory) throw new Error('indexeddb');
          if (value === null) await withStore(factory, 'readwrite', (s) => s.delete(account));
          else await withStore(factory, 'readwrite', (s) => s.put(value, account));
          pageOnly.delete(account);
        } catch {
          pageOnly.set(account, value);
          // Nothing to keep is nothing lost.
          durable = empty;
        }
        return durable;
      });
    },
  };
}

/** Seals again what is kept for `account`, during a root-key rotation (src/local/registry.ts). */
export async function resealOutbox(factory: IDBFactory, account: string, reseal: Reseal): Promise<void> {
  const raw: unknown = await withStore(factory, 'readonly', (s) => s.get(account));
  if (typeof raw !== 'string') return;
  const moved = await reseal(labelOf(account), raw);
  await withStore(factory, 'readwrite', (s) => s.put(moved, account));
}

registerLocalStore({
  name: 'restore',
  async resealAll(account, reseal) {
    if (typeof indexedDB === 'undefined') return;
    await resealOutbox(indexedDB, account, reseal);
  },
});
