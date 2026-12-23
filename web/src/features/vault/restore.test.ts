// What a page sends again after the server was restored from a backup, and keeps until it is sent.
import { beforeEach, describe, expect, it } from 'vitest';
import type { PutResult } from '@/api/client';
import { ApiError, NetworkError } from '@/api/errors';
import type { ItemDto } from '@/api/types';
import { utf8 } from '@/lib/b64url';
import { SpaceWritesHeldError } from '@/lib/errors';
import { crypto, resetFakeCrypto } from '@/test/fake-crypto';
import { type RestoreEnv, discardKept, restore, saveAsCopies, sendKept, sendUnsent } from './restore';
import { type Unsent, createOutboxStore } from './restoreOutbox';
import { type VaultDeps, type VaultItem, VaultStore } from './vault';

const ACCOUNT = '99999999-9999-4999-8999-999999999999';
const OWNER = `user:${ACCOUNT}`;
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

/** A server that fails a write with `fail[id]`, and holds `served` after everything is read again. */
function setup(served: VaultItem[] = [], fail: Record<string, unknown> = {}) {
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
  const gone: Record<string, number> = {};
  const outbox = createOutboxStore(undefined, seal);
  const env: RestoreEnv = {
    account: ACCOUNT,
    deps: { api, crypto },
    store,
    outbox,
    accept: async () => gone,
    async readAgain(owners) {
      read.push(owners);
      store.reset();
      for (const one of served) store.items.set(one.id, one);
    },
  };
  return { env, store, puts, fail, gone, read, outbox };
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

  it('does not call a write refused while nothing is written to its space', async () => {
    const { env, store } = setup([], { held: new SpaceWritesHeldError() });
    const result = await sendUnsent(env.deps, store, [unsent('held', 2), unsent('next', 2)]);
    expect(result).toEqual({ sent: 1, left: [unsent('held', 2)], deletedAgain: [] });
  });

  it('puts by what the page held before anything is let go of, and keeps it through failures', async () => {
    const run = setup([], { a: new ApiError(503, undefined) });
    run.store.beforeFullSync.set('a', item('a', 3));
    await restore(run.env, [OWNER]);
    expect((await run.outbox.load(ACCOUNT))?.items).toEqual([unsent('a', 3)]);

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
    expect((await run.outbox.load(ACCOUNT))?.items).toEqual([unsent('a', 3)]);
    await sendKept(run.env);
    expect(run.read).toEqual([[OWNER]]);
    expect(run.puts).toHaveLength(1);
  });

  it('deletes again what the restored server brought back, and names it', async () => {
    const run = setup([item('back', 2, 'Old router'), item('remade', 9)]);
    Object.assign(run.gone, { back: 4, remade: 4, absent: 4 });
    const result = await restore(run.env, [OWNER]);
    expect(result).toEqual({ sent: 0, left: [], deletedAgain: ['Old router'] });
    expect(run.puts).toEqual([['back', 3, { ifMatch: 2 }, true]]);
    expect(run.store.items.has('back')).toBe(false);
    expect(run.store.items.has('remade')).toBe(true);
  });

  it('keeps the page version as a copy beside the server’s, or gives it up when told', async () => {
    const run = setup([item('a', 5, 'theirs')]);
    run.store.items.set('a', item('a', 5, 'mine'));
    const result = await restore(run.env, [OWNER]);
    expect(result.left).toEqual([{ ...unsent('a', 5, 'mine'), differs: true }]);
    await saveAsCopies(run.env);
    expect(run.puts).toHaveLength(1);
    const [id, revision] = run.puts[0] ?? [];
    expect(id).not.toBe('a');
    expect(revision).toBe(1);
    expect(run.store.items.get('a')?.data).toEqual({ name: 'theirs' });
    expect(await run.outbox.load(ACCOUNT)).toBeNull();

    await run.outbox.save(ACCOUNT, { owners: [OWNER], items: [unsent('b', 1)] });
    await discardKept(run.env);
    expect(await run.outbox.load(ACCOUNT)).toBeNull();
  });
});
