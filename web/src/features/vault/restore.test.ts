// What a page sends again after the server was restored from a backup, and keeps until it is sent.
import { beforeEach, describe, expect, it } from 'vitest';
import type { PutResult } from '@/api/client';
import { ApiError, NetworkError } from '@/api/errors';
import type { ItemDto } from '@/api/types';
import { utf8 } from '@/lib/b64url';
import { NotStored, SpaceWritesHeldError } from '@/lib/errors';
import { crypto, resetFakeCrypto } from '@/test/fake-crypto';
import {
  MANY_DELETIONS,
  type RestoreEnv,
  deleteAgain,
  discardKept,
  dropConfirmed,
  keepBroughtBack,
  putBy,
  restore,
  sendOld,
  restoreOffered,
  saveAsCopies,
  sendKept,
  sendUnsent,
  unsentOf,
} from './restore';
import { type Unsent, createOutboxStore } from './restoreOutbox';
import { type VaultDeps, type VaultItem, VaultStore } from './vault';

const ACCOUNT = '99999999-9999-4999-8999-999999999999';
const OWNER = `user:${ACCOUNT}`;
const SPACE = 'space:44444444-4444-4444-8444-444444444444';
const COLLECTION = '55555555-5555-4555-8555-555555555555';
const spaceItem = (id: string, revision: number): VaultItem => ({
  ...item(id, revision),
  owner: SPACE,
  collectionId: COLLECTION,
});
const item = (id: string, revision: number, name = id): VaultItem => ({
  id,
  owner: OWNER,
  kind: 'login',
  format: 'kem1',
  revision,
  keyVersion: 1,
  data: { name },
  opened: true,
  sizes: { ciphertext: 1, itemKey: 1 },
});
/** An item as the server holds it from before its deletion was seen. */
const before = (id: string, revision: number, name = id): VaultItem => ({
  ...item(id, revision, name),
  data: { name, updatedAt: 1000 },
});
const del = (revision: number) => ({ revision, seenAt: 1_000_000 });
const unsent = (id: string, revision: number, name = id): Unsent => ({
  id,
  owner: OWNER,
  kind: 'login',
  revision,
  data: { name },
});

const seal = {
  sealLocal: async (label: string, text: string) => `${label}\n${text}`,
  openLocal: async (label: string, sealed: string) => sealed.slice(label.length + 1),
};

beforeEach(async () => {
  resetFakeCrypto();
  await crypto.unlock(ACCOUNT, utf8(`wrapped:${ACCOUNT}`), new Uint8Array(), new Uint8Array());
});

/** Just enough of IndexedDB for what is put by; `full` refuses every write. */
function storage(data = new Map<string, string>(), full = false): IDBFactory {
  const later = (run: () => void) => queueMicrotask(run);
  const request = (result: unknown) => ({ result });
  const db = {
    close: () => undefined,
    transaction: (_name: string, mode: string) => {
      const tx: { oncomplete?: () => void; onabort?: () => void; error?: Error; objectStore?: () => unknown } = {};
      tx.objectStore = () => ({
        get: (key: string) => request(data.get(key)),
        put: (value: string, key: string) => {
          if (!full) data.set(key, value);
          return request(undefined);
        },
        delete: (key: string) => {
          if (!full) data.delete(key);
          return request(undefined);
        },
      });
      later(() => (full && mode === 'readwrite' ? tx.onabort?.() : tx.oncomplete?.()));
      return tx;
    },
  };
  return {
    open: () => {
      const opening: { onsuccess?: () => void; result?: unknown } = {};
      later(() => {
        opening.result = db;
        opening.onsuccess?.();
      });
      return opening;
    },
  } as unknown as IDBFactory;
}

/** A server that fails a write with `fail[id]`, and holds `served` after everything is read again. */
function setup(served: VaultItem[] = [], fail: Record<string, unknown> = {}, factory: IDBFactory = storage()) {
  const puts: Array<[string, number, unknown, boolean]> = [];
  const api: VaultDeps['api'] = {
    async putItem(dto: ItemDto, condition): Promise<PutResult> {
      const error = fail[dto.id];
      if (error) throw error;
      puts.push([dto.id, dto.revision, condition, dto.deleted ?? false]);
      return { item: dto, etag: null };
    },
    async putBatch() {
      return [];
    },
    async sync() {
      return { notModified: true, cursor: null };
    },
  };
  const store = new VaultStore();
  const read: string[][] = [];
  const gone: Record<string, { revision: number; seenAt: number }> = {};
  const forgotten: Array<[string, string[]]> = [];
  const notReady = new Set<string>();
  const outbox = createOutboxStore(factory, seal);
  const env: RestoreEnv = {
    account: ACCOUNT,
    deps: { api, crypto },
    store,
    outbox,
    accept: async () => gone,
    ready: async (owner) => !notReady.has(owner),
    forget: async (owner, ids) => void forgotten.push([owner, ids]),
    async readAgain(owners) {
      read.push(owners);
      store.reset();
      for (const one of served) store.items.set(one.id, one);
    },
  };
  return { env, store, puts, fail, gone, read, outbox, forgotten, notReady };
}

describe('sending again what a restored server lacks', () => {
  it('writes what it serves older or not at all, and nothing it has', async () => {
    const { env, store, puts } = setup();
    store.items.set('older', item('older', 2));
    store.items.set('same', item('same', 4));
    const result = await sendUnsent(env.deps, store, [unsent('older', 5), unsent('same', 4), unsent('new', 3)]);
    expect(result).toEqual({ sent: 2, left: [], deletedAgain: [] });
    expect(puts).toEqual([
      ['older', 3, { ifMatch: 2 }, false],
      ['new', 1, { ifNoneMatch: true }, false],
    ]);
    expect(store.items.get('older')?.data).toEqual({ name: 'older' });
    expect(store.items.get('new')?.revision).toBe(1);
  });

  it('keeps everything it could not send, and says which the server refused or has otherwise', async () => {
    const { env, store } = setup([], { no: new ApiError(403, undefined), down: new NetworkError('offline') });
    store.items.set('other', item('other', 7, 'edited elsewhere'));
    const entries = [unsent('no', 2), unsent('other', 7), unsent('down', 2), unsent('after', 2)];
    const result = await sendUnsent(env.deps, store, entries);
    expect(result.sent).toBe(0);
    expect(result.left).toEqual([
      { ...unsent('no', 2), refused: true },
      { ...unsent('other', 7), differs: true },
      unsent('down', 2),
      unsent('after', 2),
    ]);
  });

  it('writes and deletes nothing over an item the server holds back', async () => {
    const { env, store, puts } = setup();
    const aside = { id: 'held', owner: SPACE, kind: 'login', format: 'kem1' as const, revision: 3, keyVersion: 1, deleted: false };
    store.held.set('held', { dto: aside, verdict: 'held' });
    store.items.set('held', { ...spaceItem('held', 2), held: true });
    const entry = { ...unsent('held', 5), owner: SPACE, collectionId: COLLECTION };
    const result = await sendUnsent(env.deps, store, [entry]);
    expect(result).toEqual({ sent: 0, left: [entry], deletedAgain: [] });
    expect(puts).toEqual([]);
  });

  it('leaves to the person a new item the server refuses for what it does not show', async () => {
    const stale = new ApiError(409, {
      type: 'urn:kemlock:problem:stale-revision',
      title: 'stale',
      status: 409,
      currentRevision: 2,
    } as never);
    const { env, store } = setup([], { unseen: stale });
    const result = await sendUnsent(env.deps, store, [unsent('unseen', 5)]);
    expect(result).toEqual({ sent: 0, left: [{ ...unsent('unseen', 5), differs: true }], deletedAgain: [] });
  });

  it('does not call a write refused while nothing is written to its space', async () => {
    const { env, store } = setup([], { held: new SpaceWritesHeldError() });
    const result = await sendUnsent(env.deps, store, [unsent('held', 2), unsent('next', 2)]);
    expect(result).toEqual({ sent: 1, left: [unsent('held', 2)], deletedAgain: [] });
  });

  it('puts by what the page held before anything is let go of, and keeps it through failures', async () => {
    const run = setup([], { a: new ApiError(503, undefined) });
    run.store.beforeFullSync.set('a', item('a', 3));
    await restore(run.env, [OWNER]);
    expect((await run.outbox.load(ACCOUNT))?.items).toMatchObject([unsent('a', 3)]);

    // The tab was closed: nothing is held, and what was put by is still sent.
    delete run.fail['a'];
    run.store.reset();
    const result = await sendKept(run.env);
    expect(result).toEqual({ sent: 1, left: [], deletedAgain: [] });
    expect(run.puts).toEqual([['a', 1, { ifNoneMatch: true }, false]]);
    expect(await run.outbox.load(ACCOUNT)).toBeNull();
    // Read again as restored only until it was read once.
    expect(run.read).toEqual([[OWNER], []]);
  });

  it('loses nothing when reading the server again fails', async () => {
    const run = setup();
    run.store.items.set('a', item('a', 3));
    await expect(
      restore(
        {
          ...run.env,
          readAgain: async () => {
            run.store.reset();
            throw new NetworkError('offline');
          },
        },
        [OWNER],
      ),
    ).rejects.toBeInstanceOf(NetworkError);
    expect((await run.outbox.load(ACCOUNT))?.items).toMatchObject([unsent('a', 3)]);
    await sendKept(run.env);
    expect(run.read).toEqual([[OWNER]]);
    expect(run.puts).toHaveLength(1);
  });

  it('deletes again what the restored server brought back, and names it', async () => {
    const run = setup([before('back', 2, 'Old router'), before('remade', 9)]);
    Object.assign(run.gone, { back: del(4), remade: del(4), absent: del(4) });
    const result = await restore(run.env, [OWNER]);
    expect(result).toEqual({ sent: 0, left: [], deletedAgain: ['Old router'], waiting: [] });
    expect(run.puts).toEqual([['back', 3, { ifMatch: 2 }, true]]);
    // What the server holds again is now this list's to delete.
    expect(run.forgotten).toEqual([[OWNER, ['back', 'remade']]]);
    expect(run.store.items.has('back')).toBe(false);
    expect(run.store.items.has('remade')).toBe(true);
  });

  it('keeps the page version as a copy beside the server’s, or gives it up when told', async () => {
    const run = setup([item('a', 5, 'theirs')]);
    run.store.items.set('a', item('a', 5, 'mine'));
    const result = await restore(run.env, [OWNER]);
    expect(result.left).toMatchObject([{ ...unsent('a', 5, 'mine'), differs: true }]);
    await saveAsCopies(run.env);
    expect(run.puts).toHaveLength(1);
    const [id, revision] = run.puts[0] ?? [];
    expect(id).not.toBe('a');
    expect(revision).toBe(1);
    expect(run.store.items.get('a')?.data).toEqual({ name: 'theirs' });
    expect(await run.outbox.load(ACCOUNT)).toBeNull();

    await run.outbox.update(ACCOUNT, () => ({ items: [unsent('b', 1)], accepted: { [OWNER]: {} } }));
    await discardKept(run.env);
    expect(await run.outbox.load(ACCOUNT)).toBeNull();
  });
});

describe('what is put by for more than one owner', () => {
  it('keeps another owner’s newer copy until its own server is said to be restored', async () => {
    const run = setup();
    run.store.items.set('mine', item('mine', 3));
    run.store.items.set('shared', spaceItem('shared', 3));
    await restore(run.env, [OWNER]);
    expect(run.puts.map(([id]) => id)).toEqual(['mine']);
    const kept = await run.outbox.load(ACCOUNT);
    expect(kept?.items.map((entry) => entry.id)).toEqual(['shared']);
    expect(unsentOf(kept)).toEqual([]);

    run.store.reset();
    await restore(run.env, [SPACE]);
    expect(run.puts.map(([id]) => id)).toEqual(['mine', 'shared']);
    expect(await run.outbox.load(ACCOUNT)).toBeNull();
  });

  it('leaves a space that is not ready as it is, and its copies put by', async () => {
    const run = setup();
    run.notReady.add(SPACE);
    run.store.items.set('mine', item('mine', 3));
    run.store.items.set('shared', spaceItem('shared', 3));
    const result = await restore(run.env, [OWNER, SPACE]);
    expect(result.waiting).toEqual([SPACE]);
    expect(run.read).toEqual([[OWNER]]);
    expect((await run.outbox.load(ACCOUNT))?.items.map((entry) => entry.id)).toEqual(['shared']);
  });

  it('is there for another tab, which adds to it and writes over nothing', async () => {
    const data = new Map<string, string>();
    const one = createOutboxStore(storage(data), seal);
    const two = createOutboxStore(storage(data), seal);
    await putBy({ account: ACCOUNT, outbox: one }, [item('a', 2)]);
    await putBy({ account: ACCOUNT, outbox: two }, [spaceItem('s', 2)]);
    expect((await one.load(ACCOUNT))?.items.map((entry) => entry.id)).toEqual(['a', 's']);
    // A second rollback: the newer copy stays, the higher revision of the same one stands.
    await putBy({ account: ACCOUNT, outbox: two }, [item('a', 1), { ...item('a', 1), data: { name: 'earlier' } }]);
    expect((await one.load(ACCOUNT))?.items.map((entry) => [entry.id, entry.revision, entry.data['name']])).toEqual([
      ['a', 2, 'a'],
      ['s', 2, 's'],
      ['a', 1, 'earlier'],
    ]);
  });

  it('says so before anything is let go of when the storage is full', async () => {
    const run = setup([], {}, storage(new Map(), true));
    run.store.items.set('a', item('a', 3));
    await expect(restore(run.env, [OWNER])).rejects.toBeInstanceOf(NotStored);
    expect(run.read).toEqual([]);
    expect(run.store.items.has('a')).toBe(true);
    expect(await putBy(run.env, [item('a', 3)])).toBe(false);
    await restore(run.env, [OWNER], { unstored: true });
    expect(run.puts.map(([id]) => id)).toEqual(['a']);
  });
});

describe('what was put by of an owner nothing was said of', () => {
  const drop = (run: ReturnType<typeof setup>, clean: boolean, seen: Record<string, number> = {}) =>
    dropConfirmed({
      account: ACCOUNT,
      outbox: run.outbox,
      store: run.store,
      // The list itself is good here; a real keeper's answers are in restoreOffer.test.ts.
      listed: async () => true,
      clean: async () => clean,
      deletions: async () =>
        Object.fromEntries(Object.entries(seen).map(([id, revision]) => [id, { revision, seenAt: 0 }])),
    });

  it('goes once the server has it, and not on a server that lists otherwise', async () => {
    const run = setup();
    await putBy(run.env, [item('same', 2), item('newer', 2), item('gone', 2), item('lost', 2)]);
    run.store.cursor = 'c';
    run.store.items.set('same', item('same', 2));
    run.store.items.set('newer', item('newer', 3, 'changed'));
    run.store.deletedServed.set(`${OWNER}|gone`, 3);
    const left = async () => (await run.outbox.load(ACCOUNT))?.items.map((entry) => entry.id);
    await drop(run, false);
    expect(await left()).toEqual(['newer', 'gone', 'lost']);
    await drop(run, true);
    expect(await left()).toEqual(['lost']);
    // The server's list is good and it lacks this one: it is shown and asked about.
    expect(restoreOffered.get().map((entry) => entry.id)).toEqual(['lost']);
    await drop(run, true, { lost: 3 });
    expect(await run.outbox.load(ACCOUNT)).toBeNull();
  });
});

describe('more deletions than a few', () => {
  const ids = Array.from({ length: MANY_DELETIONS + 1 }, (_, index) => `gone-${index}`);
  const brought = () => {
    const run = setup(ids.map((id) => before(id, 2)));
    for (const id of ids) run.gone[id] = del(3);
    return run;
  };

  it('are asked about first, and made when the person says to', async () => {
    const run = brought();
    const result = await restore(run.env, [OWNER]);
    expect(run.puts).toEqual([]);
    expect(result.left.map((entry) => entry.ask)).toEqual(ids.map(() => true));
    const again = await deleteAgain(run.env);
    expect(again.deletedAgain).toHaveLength(ids.length);
    // Each deleted once, and none written again by what the page still held of it.
    expect(run.puts).toEqual(ids.map((id) => [id, 3, { ifMatch: 2 }, true]));
    expect(await run.outbox.load(ACCOUNT)).toBeNull();
  });

  it('are left alone when the person keeps the items', async () => {
    const run = brought();
    await restore(run.env, [OWNER]);
    await keepBroughtBack(run.env);
    expect(run.puts).toEqual([]);
    expect(await run.outbox.load(ACCOUNT)).toBeNull();
  });
});

describe('a deletion made again after a restore', () => {
  it('leaves what was edited since, and asks where the time is not known', async () => {
    const edited: VaultItem = { ...item('edited', 2), data: { name: 'edited', updatedAt: 2_000_000 } };
    const run = setup([edited, item('timeless', 2), before('old', 2)]);
    Object.assign(run.gone, { edited: del(3), timeless: del(3), old: del(3) });
    const result = await restore(run.env, [OWNER]);
    expect(run.puts.map(([id]) => id)).toEqual(['old']);
    expect(result.left.map((entry) => [entry.id, entry.ask])).toEqual([['timeless', true]]);
    expect(run.store.items.has('edited')).toBe(true);
  });
});

describe('trying again', () => {
  it('does not take the restored server’s own old copies for the person’s', async () => {
    const run = setup([item('a', 3, 'old')], { a: new NetworkError('offline') });
    run.store.items.set('a', item('a', 7, 'mine'));
    await restore(run.env, [OWNER]);
    delete run.fail['a'];
    const result = await sendKept(run.env);
    expect(result).toEqual({ sent: 1, left: [], deletedAgain: [] });
    expect(run.puts).toEqual([['a', 4, { ifMatch: 3 }, false]]);
    expect(await run.outbox.load(ACCOUNT)).toBeNull();
  });
});

describe('a second restore', () => {
  it('puts by what was held before the read even below a copy kept from the first', async () => {
    const run = setup();
    await run.outbox.update(ACCOUNT, () => ({ items: [unsent('a', 7, 'first')], accepted: {} }));
    // Edited after the first restore, and the 410's own put-by did not take it.
    run.store.beforeFullSync.set('a', item('a', 5, 'edited since'));
    run.store.items.set('a', item('a', 3, 'the server’s'));
    await restore(run.env, []);
    const kept = (await run.outbox.load(ACCOUNT))?.items.map((entry) => [entry.revision, entry.data['name']]);
    expect(kept).toEqual([
      [7, 'first'],
      [5, 'edited since'],
    ]);
  });
});

describe('a copy put by longer ago than a tombstone lasts', () => {
  it('is named and asked about, and sent only when the person says to', async () => {
    const run = setup();
    const long = Date.now() - 181 * 24 * 3600 * 1000;
    await run.outbox.update(ACCOUNT, () => ({ items: [{ ...unsent('a', 3), putAt: long }], accepted: { [OWNER]: {} } }));
    const result = await sendKept(run.env);
    expect(run.puts).toEqual([]);
    expect(result.left.map((entry) => entry.ask)).toEqual([true]);
    await sendOld(run.env);
    expect(run.puts.map(([id]) => id)).toEqual(['a']);
    expect(await run.outbox.load(ACCOUNT)).toBeNull();
  });
});

describe('what was deleted on the restored server since', () => {
  it('is not sent, then or once the tombstone is gone, and can be kept as a copy', async () => {
    const run = setup();
    run.store.deletedServed.set(`${OWNER}|a`, 4);
    const first = await sendUnsent(run.env.deps, run.store, [unsent('a', 3)]);
    expect(first.left).toMatchObject([{ id: 'a', differs: true, gone: true }]);
    run.store.deletedServed.clear();
    const again = await sendUnsent(run.env.deps, run.store, first.left);
    expect(again.left).toMatchObject([{ id: 'a', gone: true }]);
    expect(run.puts).toEqual([]);
  });
});

describe('what is put by when storage or keys fail', () => {
  it('writes over nothing it could not read, and joins the two once it can', async () => {
    const data = new Map<string, string>();
    await putBy({ account: ACCOUNT, outbox: createOutboxStore(storage(data), seal) }, [item('a', 2)]);
    const factory = storage(data);
    let broken = true;
    const flaky = {
      open: (...args: Parameters<IDBFactory['open']>) => {
        if (broken) throw new Error('indexeddb');
        return factory.open(...args);
      },
    } as unknown as IDBFactory;
    const outbox = createOutboxStore(flaky, seal);
    expect(await putBy({ account: ACCOUNT, outbox }, [item('b', 2)])).toBe(false);
    broken = false;
    await putBy({ account: ACCOUNT, outbox }, [item('c', 2)]);
    expect((await outbox.load(ACCOUNT))?.items.map((entry) => entry.id).sort()).toEqual(['a', 'b', 'c']);
  });

  it('keeps every set no key opens, says how many, and deletes them when told', async () => {
    const data = new Map<string, string>();
    let key = 'one';
    const keyed = {
      sealLocal: async (label: string, text: string) => `${key}\n${label}\n${text}`,
      openLocal: async (label: string, sealed: string) => {
        if (!sealed.startsWith(`${key}\n`)) throw new Error('wrong key');
        return sealed.slice(key.length + label.length + 2);
      },
    };
    const outbox = createOutboxStore(storage(data), keyed);
    await putBy({ account: ACCOUNT, outbox }, [item('a', 2)]);
    key = 'two';
    await putBy({ account: ACCOUNT, outbox }, [item('b', 2)]);
    key = 'three';
    await putBy({ account: ACCOUNT, outbox }, [item('c', 2)]);
    expect(await outbox.aside(ACCOUNT)).toBe(2);
    await outbox.dropAside(ACCOUNT);
    expect(await outbox.aside(ACCOUNT)).toBe(0);
    expect((await outbox.load(ACCOUNT))?.items.map((entry) => entry.id)).toEqual(['c']);
  });
});

describe('keeping several versions as copies', () => {
  it('goes on past one the server refuses, and says so', async () => {
    const run = setup();
    const differing = [unsent('a', 3), unsent('b', 3)].map((entry) => ({ ...entry, differs: true }));
    await run.outbox.update(ACCOUNT, () => ({ items: differing, accepted: { [OWNER]: {} } }));
    const put = run.env.deps.api.putItem;
    let calls = 0;
    run.env.deps.api.putItem = async (...args) => {
      calls += 1;
      if (calls === 1) throw new ApiError(400, undefined, 'refused');
      return put(...args);
    };
    await expect(saveAsCopies(run.env)).rejects.toBeInstanceOf(ApiError);
    expect((await run.outbox.load(ACCOUNT))?.items.map((entry) => entry.id)).toEqual(['a']);
  });
});

describe('the copy edited last, at a lower revision', () => {
  const at = (entry: Unsent, updatedAt: number): Unsent => ({ ...entry, data: { ...entry.data, updatedAt } });
  const served = (revision: number, data: VaultItem['data']): VaultItem => ({ ...item('a', revision), data });

  it('is the one sent, and the other is kept beside', async () => {
    const run = setup();
    await run.outbox.update(ACCOUNT, () => ({
      items: [at(unsent('a', 7, 'first'), 1000), at(unsent('a', 5, 'edited since'), 2000)],
      accepted: { [OWNER]: {} },
    }));
    const result = await sendKept(run.env);
    expect(run.store.items.get('a')?.data).toMatchObject({ name: 'edited since' });
    expect(result.left).toMatchObject([{ revision: 7, differs: true, otherSent: true }]);
  });

  it('is offered, not dropped, where the server holds an older edit at a higher revision', async () => {
    const run = setup();
    await run.outbox.update(ACCOUNT, () => ({ items: [at(unsent('a', 3, 'edited since'), 2000)], accepted: {} }));
    run.store.cursor = 'c';
    run.store.items.set('a', served(4, { name: 'first', updatedAt: 1000 }));
    restoreOffered.set([]);
    await dropConfirmed({ ...run.env, listed: async () => true, clean: async () => true, deletions: async () => ({}) });
    expect(restoreOffered.get()).toMatchObject([{ revision: 3 }]);
    restoreOffered.set([]);
  });

  it('merges the settings item instead of choosing one copy', async () => {
    const run = setup();
    const settings = (leak: [boolean, number], days: [number, number]) => ({
      id: 's',
      leakCheck: { value: leak[0], changedAt: leak[1] },
      listRefresh: { value: false, changedAt: 0 },
      oldPasswordDays: { value: days[0], changedAt: days[1] },
    });
    run.store.items.set('s', { ...item('s', 9), kind: 'settings', data: settings([false, 1], [30, 500]) });
    const copy: Unsent = { ...unsent('s', 2), kind: 'settings', data: settings([true, 900], [365, 0]) };

    const result = await sendUnsent(run.env.deps, run.store, [copy]);

    expect(result.left).toEqual([]);
    expect(run.puts.map(([id, revision]) => [id, revision])).toEqual([['s', 10]]);
    expect(run.store.items.get('s')?.data).toMatchObject({
      leakCheck: { value: true, changedAt: 900 },
      oldPasswordDays: { value: 30, changedAt: 500 },
    });
    // Sent again, it adds nothing and writes nothing.
    await sendUnsent(run.env.deps, run.store, [copy]);
    expect(run.puts).toHaveLength(1);
  });

  it('says so where Klavidor’s own data differs, rather than dropping the copy', async () => {
    const run = setup();
    run.store.items.set('h', { ...item('h', 3, 'theirs'), kind: 'space-anchors' });
    const copy: Unsent = { ...unsent('h', 2, 'mine'), kind: 'space-anchors' };
    const result = await sendUnsent(run.env.deps, run.store, [copy]);
    expect(run.puts).toEqual([]);
    expect(result.left).toMatchObject([{ id: 'h', differs: true }]);
  });
});

describe('two copies of one item', () => {
  const checks = { listed: async () => true, clean: async () => false, deletions: async () => ({}) };

  it('sends the newer and never writes the older over it, in this run or a later one', async () => {
    const run = setup();
    run.store.items.set('a', item('a', 3));
    const first = await sendUnsent(run.env.deps, run.store, [unsent('a', 7, 'newer'), unsent('a', 5, 'older')]);
    expect(run.puts.map(([id, revision]) => [id, revision])).toEqual([['a', 4]]);
    expect(first.left).toMatchObject([{ revision: 5, differs: true, otherSent: true }]);
    await sendUnsent(run.env.deps, run.store, first.left);
    expect(run.puts).toHaveLength(1);
  });

  it('marks the older one where the run stops before reaching it', async () => {
    const run = setup([], { b: new NetworkError('offline') });
    const result = await sendUnsent(run.env.deps, run.store, [
      unsent('a', 7, 'newer'),
      unsent('b', 2),
      unsent('a', 5, 'older'),
    ]);
    expect(result.left.map((one) => [one.id, Boolean(one.otherSent)])).toEqual([
      ['b', false],
      ['a', true],
    ]);
  });

  it('keeps the older one beside, where the server is found to have the newer', async () => {
    const run = setup();
    await putBy(run.env, [item('a', 7, 'newer'), item('a', 5, 'older')]);
    run.store.cursor = 'c';
    run.store.items.set('a', item('a', 4, 'newer'));
    restoreOffered.set([]);
    await dropConfirmed({ ...run.env, ...checks });
    expect(restoreOffered.get()).toMatchObject([{ revision: 5, differs: true, otherSent: true }]);
    expect((await run.outbox.load(ACCOUNT))?.items).toMatchObject([{ revision: 5, otherSent: true }]);
    restoreOffered.set([]);
  });
});
