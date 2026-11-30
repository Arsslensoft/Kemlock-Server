import { describe, expect, it, vi } from 'vitest';
import { forgetLoaded } from '@/app/forget';
import { registeredLocalStores } from '@/local/registry';
import '@/local/stores';
import type { LocalSeal } from '@/spaces/anchors';
import {
  browserRecordStore,
  indexedDbRecordStore,
  memoryRecordStore,
  resealManifestRecords,
} from './records';

const record = (counter: number) => ({ manifest: `m${counter}`, counter, deleted: {} });

/** A deterministic fake local sealer: binds each ciphertext to its label. */
function fakeSeal(prefix = 'v1'): LocalSeal {
  return {
    sealLocal: async (label, text) => `${prefix}:${label}:${btoa(text)}`,
    openLocal: async (label, sealed) => {
      const expected = `${prefix}:${label}:`;
      if (!sealed.startsWith(expected)) throw new Error('cannot open');
      return atob(sealed.slice(expected.length));
    },
  };
}

describe('the record stores', () => {
  it('keep what was put, per key', async () => {
    const store = memoryRecordStore();
    expect(await store.get('a')).toBeUndefined();
    await store.put('a', record(1));
    await store.put('b', record(2));
    expect(await store.get('a')).toEqual(record(1));
    expect(await store.get('b')).toEqual(record(2));
  });

  it('keep to the page’s own memory in a browser with no IndexedDB, and clear on lock/sign-out', async () => {
    const store = browserRecordStore(undefined, fakeSeal());
    await store.put('a', record(3));
    expect(await store.get('a')).toEqual(record(3));
    forgetLoaded();
    expect(await store.get('a')).toBeUndefined();
  });

  it('keep to the page’s own memory when IndexedDB will not open, and never throw for it', async () => {
    const factory = {
      open: vi.fn(() => {
        throw new Error('blocked');
      }),
    } as unknown as IDBFactory;
    const store = browserRecordStore(factory, fakeSeal());
    await expect(store.put('a', record(4))).resolves.toBeUndefined();
    expect(await store.get('a')).toEqual(record(4));
    forgetLoaded();
    expect(await store.get('a')).toBeUndefined();
  });

  it('seals records before writing to IndexedDB and registers for key rotation', async () => {
    expect(registeredLocalStores()).toContain('manifests');
    const data = new Map<string, unknown>();
    const seal = fakeSeal('v1');
    const store = indexedDbRecordStore(fakeIndexedDb(data), seal);
    const sensitive = {
      manifest: 'secret-manifest-bytes',
      counter: 2,
      deleted: { 'item-uuid-1234': { revision: 1, seenAt: 100 } },
    };
    await store.put('acct-1|user:acct-1', sensitive);
    const raw = data.get('acct-1|user:acct-1');
    expect(typeof raw).toBe('string');
    expect(raw as string).not.toContain('item-uuid-1234');
    expect(raw as string).not.toContain('secret-manifest-bytes');
    expect(await store.get('acct-1|user:acct-1')).toEqual(sensitive);
  });

  it('reseals only the rotating account’s records in IndexedDB', async () => {
    const data = new Map<string, unknown>();
    const v1 = fakeSeal('v1');
    const v2 = fakeSeal('v2');
    const factory = fakeIndexedDb(data);
    const storeV1 = indexedDbRecordStore(factory, v1);
    await storeV1.put('acct-1|user:acct-1', record(1));
    await storeV1.put('acct-2|user:acct-2', record(2));

    await resealManifestRecords(factory, 'acct-1', async (label, sealed) =>
      v2.sealLocal(label, await v1.openLocal(label, sealed)),
    );

    const storeV2 = indexedDbRecordStore(factory, v2);
    expect(await storeV2.get('acct-1|user:acct-1')).toEqual(record(1));
    // The other account stays sealed under v1.
    expect(await storeV1.get('acct-2|user:acct-2')).toEqual(record(2));
  });
});

/** Just enough of IndexedDB for the store: one object store, requests that answer a tick later. */
function fakeIndexedDb(data = new Map<string, unknown>()): IDBFactory {
  type Callback = { onsuccess?: () => void; result?: unknown };
  const later = (run: () => void) => queueMicrotask(run);
  const db = {
    close: () => undefined,
    transaction: () => {
      const tx: { oncomplete?: () => void; objectStore?: () => unknown } = {};
      const objectStore = {
        get: (key: string) => {
          const request: Callback = { result: data.get(key) };
          later(() => request.onsuccess?.());
          return request;
        },
        put: (value: unknown, key: string) => {
          data.set(key, value);
          const request: Callback = {};
          later(() => request.onsuccess?.());
          return request;
        },
        getAllKeys: () => {
          const request: Callback = { result: [...data.keys()] };
          later(() => request.onsuccess?.());
          return request;
        },
        getAll: () => {
          const request: Callback = { result: [...data.values()] };
          later(() => request.onsuccess?.());
          return request;
        },
      };
      tx.objectStore = () => objectStore;
      // The transaction completes after the requests inside it have answered.
      later(() => later(() => later(() => tx.oncomplete?.())));
      return tx;
    },
  };
  return {
    open: () => {
      const request: Callback & { onupgradeneeded?: () => void } = {};
      later(() => {
        request.result = { ...db, createObjectStore: () => undefined };
        request.onupgradeneeded?.();
        request.onsuccess?.();
      });
      return request;
    },
  } as unknown as IDBFactory;
}

describe('a record is never lowered', () => {
  it('by the page memory', async () => {
    const store = memoryRecordStore();
    await store.put('a', record(5));
    await store.put('a', record(4));
    expect(await store.get('a')).toEqual(record(5));
    await store.put('a', { ...record(5), deleted: { x: { revision: 1, seenAt: 1 } } });
    expect((await store.get('a'))?.deleted).toEqual({ x: { revision: 1, seenAt: 1 } });
  });

  it('by IndexedDB, never letting a lower counter overwrite a higher one', async () => {
    const data = new Map<string, unknown>();
    const seal = fakeSeal();
    const store = indexedDbRecordStore(fakeIndexedDb(data), seal);
    await store.put('a', record(5));
    // Another tab, behind, writes what it has.
    await store.put('a', record(4));
    expect(await store.get('a')).toEqual(record(5));
    await store.put('a', record(6));
    expect(await store.get('a')).toEqual(record(6));
  });

  it('by the browser store, whichever of memory and IndexedDB is behind', async () => {
    const seal = fakeSeal();
    const data = new Map<string, unknown>([['a', await seal.sealLocal('manifest/a', JSON.stringify(record(7)))]]);
    const store = browserRecordStore(fakeIndexedDb(data), seal);
    expect(await store.get('a')).toEqual(record(7));
    await store.put('a', record(3));
    expect(await store.get('a')).toEqual(record(7));
    expect(await indexedDbRecordStore(fakeIndexedDb(data), seal).get('a')).toEqual(record(7));
  });
});
