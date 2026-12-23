// What this browser remembers of each owner's manifest: the last one it accepted, so a server that
// later serves a lower counter (or none) is caught, and the ids it saw deleted. It lives in
// IndexedDB, sealed by the worker under the account's user key (`sealLocal`) the way space anchors
// and key boxes are (src/spaces/anchors.ts, src/spaces/boxstore.ts), and outlives the session on
// purpose: a rollback is a comparison with what was seen before. The in-memory fallback is cleared
// on lock and sign-out (`onForget`).
import { onForget } from '@/app/forget';
import { withKeys } from '@/local/gate';
import { type Reseal, registerLocalStore } from '@/local/registry';
import type { LocalSeal } from '@/spaces/anchors';
import type { DeletedRecord } from './compare';

export interface ManifestRecord {
  /** base64url of the exact bytes of the last accepted manifest. */
  manifest: string;
  counter: number;
  deleted: DeletedRecord;
  /** The manifest was signed by a member who may no longer write: it vouches for nothing by itself. */
  byFormer?: boolean;
  /** With `byFormer`: the last manifest accepted before it that was not so signed, base64url. */
  trusted?: string;
}

export interface RecordStore {
  get(key: string): Promise<ManifestRecord | undefined>;
  /**
   * Keeps `record` unless the one held has a higher counter: the highest counter seen is what a
   * server is held to, so a stale tab or a slow write can never lower it. The comparison and the
   * write are atomic against concurrent tabs.
   */
  put(key: string, record: ManifestRecord): Promise<void>;
  /** Forgets the record, so a lower counter is taken: only on the person's word (a restore). */
  remove(key: string): Promise<void>;
}

export interface MemoryRecordStore extends RecordStore {
  clear(): void;
}

export function memoryRecordStore(): MemoryRecordStore {
  const records = new Map<string, ManifestRecord>();
  return {
    get: async (key) => records.get(key),
    put: async (key, record) => {
      const held = records.get(key);
      if (!held || held.counter <= record.counter) records.set(key, record);
    },
    remove: async (key) => {
      records.delete(key);
    },
    clear: () => records.clear(),
  };
}

const DATABASE = 'kemlock-manifests';
const STORE = 'records';

const labelOf = (key: string) => `manifest/${key}`;
/** Keys have the shape `<account>|<owner>`. */
const accountOf = (key: string) => key.split('|')[0];

function isManifestRecord(value: unknown): value is ManifestRecord {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return false;
  const v = value as Record<string, unknown>;
  return (
    typeof v.manifest === 'string' &&
    typeof v.counter === 'number' &&
    Number.isSafeInteger(v.counter) &&
    typeof v.deleted === 'object' &&
    v.deleted !== null &&
    !Array.isArray(v.deleted)
  );
}

/** Reads a kept manifest record from its sealed JSON text; anything else is an error. */
export function parseManifestRecord(text: string): ManifestRecord {
  const value: unknown = JSON.parse(text);
  if (!isManifestRecord(value)) throw new Error('the kept manifest record is damaged');
  return {
    manifest: value.manifest,
    counter: value.counter,
    deleted: value.deleted,
    ...(value.byFormer === true ? { byFormer: true } : {}),
    ...(typeof value.trusted === 'string' ? { trusted: value.trusted } : {}),
  };
}

function request<T>(req: IDBRequest<T>): Promise<T> {
  return new Promise((resolve, reject) => {
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error ?? new Error('indexeddb'));
  });
}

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
    return await request(run(db.transaction(STORE, mode).objectStore(STORE)));
  } finally {
    db.close();
  }
}

/**
 * The records in IndexedDB, sealed by `seal`. A read or write that fails is an error for the caller
 * to weigh. Legacy unsealed records written by an older version are read and re-sealed on write.
 */
export function indexedDbRecordStore(factory: IDBFactory, seal: LocalSeal): RecordStore {
  async function decodeRaw(key: string, raw: unknown): Promise<ManifestRecord | undefined> {
    if (raw === undefined) return undefined;
    if (typeof raw === 'string') {
      const text = await seal.openLocal(labelOf(key), raw);
      return parseManifestRecord(text);
    }
    // Upgrade path for records stored before sealing: accept once and let the next write seal them.
    if (isManifestRecord(raw)) return raw;
    throw new Error('the kept manifest record is damaged');
  }

  async function getNow(key: string): Promise<ManifestRecord | undefined> {
    const raw: unknown = await withStore(factory, 'readonly', (s) => s.get(key));
    const record = await decodeRaw(key, raw);
    if (record && typeof raw !== 'string') {
      // Best-effort in-place migration from legacy plaintext to sealed storage. Not waited for:
      // it takes the lock this read holds.
      void put(key, record).catch(() => undefined);
    }
    return record;
  }

  async function putNow(key: string, record: ManifestRecord): Promise<void> {
    const sealed = await seal.sealLocal(labelOf(key), JSON.stringify(record));
    // Compare-and-swap loop: never hold an IndexedDB transaction open across worker crypto calls,
    // while ensuring a concurrent higher-counter write from another tab is never overwritten.
    for (let attempt = 0; attempt < 4; attempt++) {
      const rawBefore: unknown = await withStore(factory, 'readonly', (s) => s.get(key));
      let held: ManifestRecord | undefined;
      try {
        held = await decodeRaw(key, rawBefore);
      } catch {
        // A record sealed under old keys after rotation on another device is replaced by the new one.
        held = undefined;
      }
      if (held && held.counter > record.counter) return;

      const db = await open(factory);
      let written = false;
      try {
        await new Promise<void>((resolve, reject) => {
          const tx = db.transaction(STORE, 'readwrite');
          const store = tx.objectStore(STORE);
          const read = store.get(key);
          read.onsuccess = () => {
            if (read.result === rawBefore) {
              store.put(sealed, key);
              written = true;
            }
          };
          tx.oncomplete = () => resolve();
          tx.onerror = () => reject(tx.error ?? new Error('indexeddb'));
          tx.onabort = () => reject(tx.error ?? new Error('indexeddb'));
        });
      } finally {
        db.close();
      }
      if (written) return;
    }
  }

  const put = (key: string, record: ManifestRecord): Promise<void> =>
    withKeys(accountOf(key), () => putNow(key, record));

  return {
    async remove(key) {
      await withKeys(accountOf(key), () => withStore(factory, 'readwrite', (s) => s.delete(key)));
    },
    get: (key) => withKeys(accountOf(key), () => getNow(key)),
    put,
  };
}

/**
 * Seals again, through `reseal`, every value kept for `account` in `kemlock-manifests`. A value
 * that doesn't open is left as it is. Used by a root-key rotation while the worker holds both the
 * old and the new keys.
 */
export async function resealManifestRecords(factory: IDBFactory, account: string, reseal: Reseal): Promise<void> {
  const db = await open(factory);
  try {
    const keys = await request<IDBValidKey[]>(db.transaction(STORE, 'readonly').objectStore(STORE).getAllKeys());
    const values = await request<unknown[]>(db.transaction(STORE, 'readonly').objectStore(STORE).getAll());
    const moved: Array<[string, string]> = [];
    for (const [i, key] of keys.entries()) {
      const value = values[i];
      if (typeof key !== 'string' || accountOf(key) !== account || typeof value !== 'string') continue;
      try {
        moved.push([key, await reseal(labelOf(key), value)]);
      } catch {
        // Doesn't open now: not this account's, or damaged. Left as it is.
      }
    }
    if (moved.length === 0) return;
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction(STORE, 'readwrite');
      const objects = tx.objectStore(STORE);
      for (const [key, value] of moved) objects.put(value, key);
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error ?? new Error('indexeddb'));
      tx.onabort = () => reject(tx.error ?? new Error('indexeddb'));
    });
  } finally {
    db.close();
  }
}

registerLocalStore({
  name: 'manifests',
  async resealAll(account, reseal) {
    if (typeof indexedDB === 'undefined') return;
    await resealManifestRecords(indexedDB, account, reseal);
  },
});

/**
 * The store the app uses: IndexedDB (sealed by the worker) when the browser has it, with the page's
 * own memory behind it (cleared on lock/sign-out), so a browser that blocks storage still checks a
 * manifest against the one it saw a moment ago.
 */
export function browserRecordStore(factory: IDBFactory | undefined, seal: LocalSeal): RecordStore {
  const memory = memoryRecordStore();
  onForget(() => memory.clear());
  if (!factory) return memory;
  const persistent = indexedDbRecordStore(factory, seal);
  return {
    async get(key) {
      const local = await memory.get(key);
      let stored: ManifestRecord | undefined;
      try {
        stored = await persistent.get(key);
      } catch {
        return local;
      }
      // Whichever saw the higher counter is the one to hold the server to.
      return local && (!stored || local.counter > stored.counter) ? local : stored;
    },
    async put(key, record) {
      await memory.put(key, record);
      try {
        await persistent.put(key, record);
      } catch {
        // Storage that is blocked or full leaves only this page's memory.
      }
    },
    async remove(key) {
      await memory.remove(key);
      // A record left behind would refuse the server again: the caller is told.
      await persistent.remove(key);
    },
  };
}
