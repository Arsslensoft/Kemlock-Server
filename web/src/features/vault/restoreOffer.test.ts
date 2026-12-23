// What is offered of the copies put by, against a real signed list and the real findings of the
// manifest keeper: another device accepted the restore first and left an item as the backup had it.
import { describe, expect, it } from 'vitest';
import type { ManifestDto, PutManifestBody } from '@/api/manifests';
import type { ItemDto } from '@/api/types';
import { decodeB64, encodeB64, fromUtf8, utf8 } from '@/lib/b64url';
import { TOMBSTONE_HASH, type ManifestEntry, ciphertextHash, encodeManifest } from '@/manifest/format';
import { createManifestKeeper } from '@/manifest/keeper';
import { memoryRecordStore } from '@/manifest/records';
import { dropConfirmed, putBy, restoreOffered } from './restore';
import { createOutboxStore } from './restoreOutbox';
import { confirmedBy } from './restoreWiring';
import { type VaultItem, VaultStore } from './vault';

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
  const keeper = createManifestKeeper({
    api: {
      get: async () => stored,
      put: async (_owner: string, body: PutManifestBody) => ({ ...(stored as ManifestDto), ...body }),
    },
    crypto: manifestCrypto,
    records: memoryRecordStore(),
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
  return { keeper, check, left };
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
