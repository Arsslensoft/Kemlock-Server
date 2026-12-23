// What is offered of the copies put by, against a real signed list and the real findings of the
// manifest keeper: another device accepted the restore first and left an item as the backup had it.
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { ManifestDto, PutManifestBody } from '@/api/manifests';
import { NetworkError } from '@/api/errors';
import type { ItemDto } from '@/api/types';
import { encodeB64, fromUtf8, utf8 } from '@/lib/b64url';
import { TOMBSTONE_HASH, type ManifestEntry, ciphertextHash, encodeManifest } from '@/manifest/format';
import { createManifestKeeper } from '@/manifest/keeper';
import { memoryRecordStore } from '@/manifest/records';
import { crypto, resetFakeCrypto } from '@/test/fake-crypto';
import { type RestoreEnv, dropConfirmed, putBy, restoreOffered, sendOffered } from './restore';
import { createOutboxStore } from './restoreOutbox';
import { confirmedBy } from './restoreWiring';
import { type VaultDeps, type VaultItem, VaultStore, syncVault } from './vault';

const ACCOUNT = '99999999-9999-4999-8999-999999999999';
const OWNER = `user:${ACCOUNT}`;
const DELETED = '11111111-1111-4111-8111-111111111111';
const SAME = '22222222-2222-4222-8222-222222222222';
const MOVED_ON = '33333333-3333-4333-8333-333333333333';
const NEWER = '44444444-4444-4444-8444-444444444444';

const sign = (manifest: Uint8Array) => utf8(`sig:${encodeB64(manifest)}`);
const manifestCrypto = {
  manifestSign: async (manifest: Uint8Array) => sign(manifest),
  manifestVerifyOwn: async (manifest: Uint8Array, signature: Uint8Array) =>
    fromUtf8(signature) === fromUtf8(sign(manifest)),
  manifestVerify: async () => false,
};
const seal = {
  sealLocal: async (label: string, text: string) => `${label}\n${text}`,
  openLocal: async (label: string, sealed: string) => sealed.slice(label.length + 1),
};

const item = (id: string, revision: number): VaultItem => ({
  id,
  owner: OWNER,
  kind: 'login',
  format: 'kem1',
  revision,
  keyVersion: 1,
  data: { name: id },
  opened: true,
  sizes: { ciphertext: 1, itemKey: 1 },
});

const dto = (id: string, revision: number): ItemDto => ({
  id,
  owner: OWNER,
  kind: 'login',
  format: 'kem1',
  revision,
  keyVersion: 1,
  ciphertext: encodeB64(utf8(`${id}-${revision}`)),
  itemKey: 'a2V5',
  deleted: false,
});

const tombstone = (id: string, revision: number): ItemDto => ({
  id,
  owner: OWNER,
  kind: 'login',
  format: 'kem1',
  revision,
  keyVersion: 1,
  deleted: true,
});

const entry = async (id: string, revision: number): Promise<ManifestEntry> => ({
  id,
  revision,
  hash: await ciphertextHash(utf8(`${id}-${revision}`)),
  deleted: false,
});

beforeEach(async () => {
  resetFakeCrypto();
  await crypto.unlock(ACCOUNT, utf8(`wrapped:${ACCOUNT}`), new Uint8Array(), new Uint8Array());
  restoreOffered.set([]);
});

async function setup() {
  let stored: ManifestDto | null = null;
  const lists = (counter: number, entries: ManifestEntry[]) => {
    const bytes = encodeManifest({ owner: OWNER, counter, entries });
    stored = {
      owner: OWNER,
      counter,
      manifest: encodeB64(bytes),
      signature: encodeB64(sign(bytes)),
      signer: ACCOUNT,
      storedAt: '',
    };
  };
  const records = memoryRecordStore();
  const keeper = createManifestKeeper({
    api: {
      get: async () => stored,
      put: async (_owner: string, body: PutManifestBody) => ({ ...(stored as ManifestDto), ...body }),
    },
    crypto: manifestCrypto,
    records,
    accountId: () => ACCOUNT,
    spaceSigner: async () => null,
    schedule: () => () => undefined,
  });
  const sync = async (served: ItemDto[]) => {
    keeper.reset();
    for (const one of served) keeper.served(one, !one.deleted, 'signed');
    keeper.markComplete();
    await keeper.verify(true);
  };

  // What this browser saw before the restore: one item deleted at revision 5.
  lists(1, [{ id: DELETED, revision: 5, hash: TOMBSTONE_HASH, deleted: true }]);
  await sync([tombstone(DELETED, 5)]);

  // Another device accepted the restore and kept what the backup brought back.
  lists(2, [await entry(DELETED, 4), await entry(SAME, 2), await entry(MOVED_ON, 3)]);
  await sync([dto(DELETED, 4), dto(SAME, 2), dto(MOVED_ON, 3)]);

  const outbox = createOutboxStore(undefined, seal);
  await putBy({ account: ACCOUNT, outbox }, [item(SAME, 2), item(MOVED_ON, 2), item(NEWER, 6)]);
  const store = new VaultStore();
  store.cursor = 'c';
  store.items.set(DELETED, item(DELETED, 4));
  store.items.set(SAME, item(SAME, 2));
  store.items.set(MOVED_ON, { ...item(MOVED_ON, 3), data: { name: 'changed since' } });

  const check = (ready = true) =>
    dropConfirmed({ account: ACCOUNT, outbox, store, ...confirmedBy(keeper, async () => ready) });
  const left = async () => (await outbox.load(ACCOUNT))?.items.map((one) => one.id);

  // What Send works with: a server that takes every write, and a browser that saw NEWER signed at a
  // revision above anything served.
  const puts: string[] = [];
  const saveFloor = vi.fn(async () => undefined);
  const accept = vi.fn((owner: string) => keeper.acceptServed(owner));
  const readAgain = vi.fn(async () => undefined);
  const env: RestoreEnv = {
    account: ACCOUNT,
    deps: {
      api: {
        putItem: async (one) => {
          puts.push(one.id);
          return { item: one, etag: null };
        },
        putBatch: async () => [],
        sync: async () => ({ notModified: true, cursor: null }),
      },
      crypto,
      floors: { load: async () => ({ [NEWER]: { revision: 9 } }), save: saveFloor },
    },
    store,
    outbox,
    accept,
    readAgain,
    ready: async () => true,
    forget: async () => undefined,
  };
  const record = () => records.get(`${ACCOUNT}|${OWNER}`);
  return { keeper, check, left, env, store, outbox, puts, saveFloor, accept, readAgain, record };
}

describe('copies put by, beside a finding that stays', () => {
  it('are offered where the list is good, and let go of only where all of it agrees', async () => {
    const run = await setup();
    expect(run.keeper.getWarning().items.map((one) => [one.id, one.verdict])).toEqual([[DELETED, 'resurrected']]);
    expect(run.keeper.listed(OWNER)).toBe(true);
    expect(run.keeper.clean(OWNER)).toBe(false);

    await run.check();
    expect(restoreOffered.get().map((one) => one.id)).toEqual([NEWER]);
    // What the server has goes; what it moved past waits for a list that agrees.
    expect(await run.left()).toEqual([MOVED_ON, NEWER]);
  });

  it('are not offered for a space that is not ready', async () => {
    const run = await setup();
    await run.check(false);
    expect(restoreOffered.get()).toEqual([]);
    expect(await run.left()).toEqual([MOVED_ON, NEWER]);
  });
});

describe('sending what was offered', () => {
  it('sends those copies alone, and lets go of nothing else the server is held to', async () => {
    const run = await setup();
    await run.check();
    const record = await run.record();

    const result = await sendOffered(run.env, restoreOffered.get());

    expect(result.sent).toBe(1);
    expect(run.puts).toEqual([NEWER]);
    // No restore: nothing read again or taken as the base, no record let go of, and only the floor
    // of what was written is moved, to that very revision.
    expect(run.accept).not.toHaveBeenCalled();
    expect(run.readAgain).not.toHaveBeenCalled();
    expect(run.saveFloor).toHaveBeenCalledExactlyOnceWith(OWNER, {
      [NEWER]: { revision: 1, hash: expect.any(String), deleted: false },
    });
    expect(await run.record()).toEqual(record);
    expect(run.keeper.getWarning().items.map((one) => one.verdict)).toEqual(['resurrected']);
    expect(restoreOffered.get()).toEqual([]);
    expect(await run.left()).toEqual([MOVED_ON]);
  });

  it('keeps offering what the server has otherwise, saying so', async () => {
    const run = await setup();
    // Changed here at the revision the server serves.
    await putBy({ account: ACCOUNT, outbox: run.outbox }, [{ ...item(SAME, 2), data: { name: 'mine' } }]);
    await run.check();

    await sendOffered(run.env, restoreOffered.get());

    expect(run.puts).toEqual([NEWER]);
    expect(restoreOffered.get()).toMatchObject([{ id: SAME, differs: true }]);
    await run.check();
    expect(restoreOffered.get()).toMatchObject([{ id: SAME, differs: true }]);
  });
});

/** As the page syncs: one page of what the server holds, every write of it signed. */
async function syncAgain(run: Awaited<ReturnType<typeof setup>>, served: ItemDto[]): Promise<void> {
  const deps: VaultDeps = {
    ...run.env.deps,
    api: {
      ...run.env.deps.api,
      sync: async () => ({ notModified: false, page: { items: served, cursor: 'd', more: false } }),
    },
    writes: { beginSync: () => undefined, verdict: async () => 'signed' },
  };
  await syncVault(deps, run.store);
}

describe('what Send writes below what this browser saw before', () => {
  it('is taken in by the next sync, and nothing older than it is', async () => {
    const run = await setup();
    await run.check();
    const put: ItemDto[] = [];
    const real = run.env.deps.api.putItem;
    run.env.deps.api.putItem = async (one, condition) => {
      put.push(one);
      return real(one, condition);
    };

    await sendOffered(run.env, restoreOffered.get());
    await syncAgain(run, put);

    expect(run.store.items.get(NEWER)).toMatchObject({ revision: 1, data: { name: NEWER } });
    expect(run.store.held.has(NEWER)).toBe(false);
    expect(run.store.floors.get(OWNER)?.get(NEWER)?.revision).toBe(1);
  });

  it('is not written where the signed list names a higher revision', async () => {
    const run = await setup();
    await run.check();
    const named = [await entry(NEWER, 7)];
    run.env.list = async () => named;

    await sendOffered(run.env, restoreOffered.get());

    expect(run.puts).toEqual([]);
    expect(run.saveFloor).not.toHaveBeenCalled();
    expect(restoreOffered.get()).toMatchObject([{ id: NEWER, differs: true, newerListed: true }]);
    expect(await run.left()).toContain(NEWER);
  });

  it('is not written while the signed list is refused', async () => {
    const run = await setup();
    await run.check();
    run.env.list = async () => null;

    await sendOffered(run.env, restoreOffered.get());

    expect(run.puts).toEqual([]);
    expect(await run.left()).toContain(NEWER);
  });

  it('stays put by until a stored list names it', async () => {
    const run = await setup();
    await run.check();
    let named: ManifestEntry[] = [];
    run.env.list = async () => named;
    const publish = vi.fn(async () => undefined);
    run.env.publish = publish;
    const settle = () =>
      dropConfirmed({
        account: ACCOUNT,
        outbox: run.outbox,
        store: run.store,
        list: run.env.list,
        ...confirmedBy(run.keeper, async () => true),
      });

    await sendOffered(run.env, restoreOffered.get());
    expect(publish).toHaveBeenCalledWith(OWNER);
    await settle();
    expect(await run.left()).toContain(NEWER);
    expect(restoreOffered.get()).toEqual([]);

    named = [await entry(NEWER, 1)];
    await settle();
    expect(await run.left()).not.toContain(NEWER);
  });

  it('reads the signed list once for the copies, and once after storing it', async () => {
    const run = await setup();
    const more = ['55555555-5555-4555-8555-555555555555', '66666666-6666-4666-8666-666666666666'];
    await putBy({ account: ACCOUNT, outbox: run.outbox }, more.map((id) => item(id, 6)));
    await run.check();
    let stored = false;
    const list = vi.fn(async (): Promise<ManifestEntry[]> =>
      stored ? Promise.all([NEWER, ...more].map((id) => entry(id, 1))) : [],
    );
    run.env.list = list;
    run.env.publish = async () => void (stored = true);

    await sendOffered(run.env, restoreOffered.get());

    expect(run.puts).toHaveLength(3);
    expect(list).toHaveBeenCalledTimes(2);
    // The second read is of what was stored: all three are named, and let go of.
    expect(await run.left()).toEqual([MOVED_ON]);
  });

  it('is not written again over what was written since', async () => {
    const run = await setup();
    await run.check();
    run.env.list = async () => [];
    await sendOffered(run.env, restoreOffered.get());
    run.store.items.set(NEWER, { ...item(NEWER, 2), data: { name: 'written since' } });

    const kept = (await run.outbox.load(ACCOUNT))?.items.filter((one) => one.id === NEWER) ?? [];
    await sendOffered(run.env, kept);

    expect(run.puts).toEqual([NEWER]);
    expect(restoreOffered.get()).toMatchObject([{ id: NEWER, differs: true }]);
  });

  it('is taken as written when the answer was lost', async () => {
    const run = await setup();
    await run.check();
    const landed: ItemDto[] = [];
    run.env.deps.api.putItem = async (one) => {
      landed.push(one);
      throw new NetworkError('offline');
    };
    await sendOffered(run.env, restoreOffered.get());
    await syncAgain(run, landed);
    // The floor of before holds it back.
    expect(run.store.held.get(NEWER)?.verdict).toBe('older');

    await sendOffered(run.env, restoreOffered.get());

    expect(landed).toHaveLength(1);
    expect(run.store.items.get(NEWER)).toMatchObject({ revision: 1, data: { name: NEWER } });
    expect(run.store.held.has(NEWER)).toBe(false);
    expect(await run.left()).not.toContain(NEWER);
  });
});
