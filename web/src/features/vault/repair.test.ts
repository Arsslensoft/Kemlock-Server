// Keeping what carries no signature and is in no signed list: what is offered, and that keeping it
// writes it signed at the next revision with its content untouched.
import { beforeEach, describe, expect, it } from 'vitest';
import type { SyncResult } from '@/api/client';
import { signedApi, signedItem } from '@/api/signedWrites';
import type { ItemDto } from '@/api/types';
import { createWriteChecker } from '@/manifest/writes';
import { decodeB64, encodeB64, utf8 } from '@/lib/b64url';
import { crypto, resetFakeCrypto } from '@/test/fake-crypto';
import {
  confirmDeletion,
  findDeletions,
  findOldCopies,
  findUnlisted,
  keepDeleted,
  keepOldCopy,
  keepUnlisted,
} from './repair';
import { type VaultDeps, VaultStore, syncVault } from './vault';

const ACCOUNT = '99999999-9999-4999-8999-999999999999';
const OWN = `user:${ACCOUNT}`;
const A = '11111111-1111-4111-8111-111111111111';
const B = '22222222-2222-4222-8222-222222222222';
const C = '33333333-3333-4333-8333-333333333333';

async function sealed(id: string, revision: number): Promise<ItemDto> {
  const s = await crypto.sealItem({ id, owner: OWN, kind: 'login', revision, json: JSON.stringify({ id, name: id }) });
  return {
    id,
    owner: OWN,
    kind: 'login',
    format: 'kem1',
    revision,
    keyVersion: s.keyVersion,
    ciphertext: encodeB64(s.ciphertext),
    itemKey: encodeB64(s.itemKey),
    deleted: false,
  };
}

beforeEach(async () => {
  resetFakeCrypto();
  await crypto.unlock(ACCOUNT, utf8(`wrapped:${ACCOUNT}`), new Uint8Array(), new Uint8Array());
});

function setup(served: ItemDto[]) {
  const batches: ItemDto[][] = [];
  /** The single writes as the server gets them, so signed. */
  const puts: ItemDto[] = [];
  const store = new VaultStore();
  const deps: VaultDeps = {
    api: signedApi(
      {
        putItem: async (item) => {
          puts.push(item);
          return { item, etag: null };
        },
        putBatch: async (request) => {
          batches.push(request.writes.map((write) => write.item));
          return request.writes.map((write) => write.item);
        },
        sync: async (): Promise<SyncResult> => ({
          notModified: false,
          page: { items: served, cursor: 'c', more: false },
        }),
      },
      crypto,
    ),
    crypto,
    writes: createWriteChecker({ crypto, accountId: () => ACCOUNT, spaceSigner: async () => null }),
  };
  return { store, deps, batches, puts };
}

describe('items no signed list names', () => {
  it('offers what is held or shown unsigned, and only what the keeper allows', async () => {
    // A is taken in before the owner is seen signing; C comes after and is held.
    const served = [await sealed(A, 1), await sealed(C, 2)];
    const { store, deps } = setup(served);
    await syncVault(deps, store);
    served.splice(0, served.length, await signedItem(crypto, await sealed(B, 1)));
    served.push(await sealed('44444444-4444-4444-8444-444444444444', 1));
    await syncVault(deps, store);

    const found = await findUnlisted(
      { crypto, repairable: async (_owner, items) => new Set(items.map((item) => item.id).filter((id) => id !== C)) },
      store,
    );
    expect(found.map((item) => item.id).sort()).toEqual([A, '44444444-4444-4444-8444-444444444444']);

    // A refused list is no answer: nothing is offered.
    expect(await findUnlisted({ crypto, repairable: async () => null }, store)).toEqual([]);
  });

  it('writes what the person keeps at the next revision, signed, with the same content', async () => {
    const served = [await signedItem(crypto, await sealed(B, 1)), await sealed(A, 3)];
    const { store, deps, batches } = setup(served);
    await syncVault(deps, store);
    expect(store.items.has(A)).toBe(false);

    const found = await findUnlisted({ crypto, repairable: async (_o, items) => new Set(items.map((i) => i.id)) }, store);
    await keepUnlisted(deps, store, found);

    // Signed now, so an import's repair may rewrite it from here on.
    expect(store.unsignedItems.get(OWN).has(A)).toBe(false);

    const [written] = batches.flat();
    expect(written).toMatchObject({ id: A, revision: 4, writer: ACCOUNT });
    expect(written?.writeSignature).toBeTruthy();
    expect(
      await crypto.openItem({
        id: A,
        owner: OWN,
        kind: 'login',
        revision: 4,
        keyVersion: written?.keyVersion ?? 0,
        ciphertext: decodeB64(written?.ciphertext ?? ''),
        itemKey: decodeB64(written?.itemKey ?? ''),
      }),
    ).toBe(JSON.stringify({ id: A, name: A }));
    expect(store.items.get(A)?.revision).toBe(4);
    expect(store.held.size).toBe(0);
  });
});

describe('an older copy of an item deleted for good', () => {
  const NOW = new Date('2027-08-01T00:00:00Z');
  const seenAt = NOW.getTime() - 200 * 24 * 3600 * 1000;

  async function served(id: string, updatedAt: number): Promise<ItemDto> {
    const item = await sealed(id, 2);
    const s = await crypto.sealItem({ id, owner: OWN, kind: 'login', revision: 2, json: JSON.stringify({ id, updatedAt }) });
    return signedItem(crypto, { ...item, ciphertext: encodeB64(s.ciphertext), itemKey: encodeB64(s.itemKey) });
  }

  async function run(updatedAt: number) {
    const all = setup([await served(A, updatedAt)]);
    all.deps.deletionsSeen = async () => ({ [A]: { revision: 3, seenAt } });
    all.deps.now = () => NOW;
    await syncVault(all.deps, all.store);
    return all;
  }

  it('is held until the person decides, and one written since is taken', async () => {
    expect((await run(seenAt + 24 * 3600 * 1000)).store.items.has(A)).toBe(true);
    const old = await run(seenAt - 1000);
    expect(old.store.items.has(A)).toBe(false);
    expect(await findOldCopies(old.deps, old.store)).toMatchObject([{ dto: { id: A }, item: { id: A } }]);
  });

  it('is written again as of now when it is kept, so that others take it', async () => {
    const { store, deps, batches } = await run(seenAt - 1000);
    const [copy] = await findOldCopies(deps, store);
    await keepOldCopy(deps, store, copy!);
    expect(batches[0]).toMatchObject([{ id: A, revision: 3, deleted: false, writer: ACCOUNT }]);
    expect(store.items.get(A)?.data?.['updatedAt']).toBe(NOW.getTime());
    expect(await findOldCopies(deps, store)).toEqual([]);
  });
});

describe('a deletion that came without a signature', () => {
  async function held() {
    const served = [await signedItem(crypto, await sealed(B, 1))];
    const run = setup(served);
    await syncVault(run.deps, run.store);
    served.splice(0, served.length, { id: B, owner: OWN, kind: 'login', format: 'kem1', revision: 2, keyVersion: 1, deleted: true });
    await syncVault(run.deps, run.store);
    return run;
  }

  it('is offered, and keeping the item writes it signed above the deletion', async () => {
    const { store, deps, puts } = await held();
    const [deletion] = findDeletions(store);
    expect(deletion?.item?.id).toBe(B);
    await keepDeleted(deps, store, deletion!);
    expect(puts[0]).toMatchObject({ id: B, revision: 3, deleted: false, writer: ACCOUNT });
    expect(store.items.get(B)?.revision).toBe(3);
    expect(findDeletions(store)).toEqual([]);
  });

  it('can be confirmed, signed', async () => {
    const { store, deps, puts } = await held();
    await confirmDeletion(deps, store, findDeletions(store)[0]!);
    expect(puts[0]).toMatchObject({ id: B, revision: 3, deleted: true, writer: ACCOUNT });
    expect(store.items.has(B)).toBe(false);
    expect(findDeletions(store)).toEqual([]);
  });
});
