// What the vault takes in of what the server serves, by write signature (docs/crypto.md, "Signed
// item writes"): a signature that fails is never taken in; an unsigned revision of an item of an
// owner whose writes are signed is taken in only when the signed manifest lists exactly it, and is
// held until then; before that, unsigned items are taken as ever.
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { SyncResult } from '@/api/client';
import { ApiError } from '@/api/errors';
import type { ItemDto } from '@/api/types';
import { signedItem } from '@/api/signedWrites';
import { NO_WARNING, type SpaceSigner, createManifestKeeper } from '@/manifest/keeper';
import { memoryRecordStore } from '@/manifest/records';
import { createWriteChecker } from '@/manifest/writes';
import { decodeB64, encodeB64, utf8 } from '@/lib/b64url';
import { TOMBSTONE_HASH, ciphertextHash } from '@/manifest/format';
import { crypto, fakeBundleOf, resetFakeCrypto } from '@/test/fake-crypto';
import { type SignedFloor, memoryFloorStore, parseFloor } from '@/spaces/anchors';
import { type VaultDeps, VaultStore, forgetFloor, pinFloor, syncVault } from './vault';

const ACCOUNT = '99999999-9999-4999-8999-999999999999';
const OWN = `user:${ACCOUNT}`;
const A = '11111111-1111-4111-8111-111111111111';
const B = '22222222-2222-4222-8222-222222222222';

/** An item as a device seals it, then as the server serves it. */
async function sealed(id: string, revision: number, name = `${id}-${revision}`): Promise<ItemDto> {
  const s = await crypto.sealItem({
    id,
    owner: OWN,
    kind: 'login',
    revision,
    json: JSON.stringify({ id, name }),
  });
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

const tombstone = (id: string, revision: number): ItemDto => ({
  id,
  owner: OWN,
  kind: 'login',
  format: 'kem1',
  revision,
  keyVersion: 1,
  deleted: true,
});

function setup(floors?: ReturnType<typeof memoryFloorStore>) {
  const store = new VaultStore();
  const pages: ItemDto[][] = [];
  const rejected = vi.fn();
  const served = vi.fn();
  const deps: VaultDeps = {
    api: {
      putItem: vi.fn(),
      putBatch: vi.fn(),
      async sync(): Promise<SyncResult> {
        const items = pages.shift() ?? [];
        return { notModified: false, page: { items, cursor: `c${pages.length}`, more: false } };
      },
    },
    crypto,
    writes: createWriteChecker({
      crypto,
      accountId: () => ACCOUNT,
      spaceSigner: async () => null,
    }),
    rejected,
    served,
    ...(floors
      ? {
          floors: {
            load: (owner: string) => floors.load(ACCOUNT, owner),
            save: (owner: string, floor: SignedFloor) => floors.save(ACCOUNT, owner, floor),
          },
        }
      : {}),
  };
  const sync = async (...next: ItemDto[]) => {
    pages.push(next);
    await syncVault(deps, store);
  };
  return { store, sync, rejected, served, deps };
}

beforeEach(async () => {
  resetFakeCrypto();
  await crypto.unlock(ACCOUNT, utf8(`wrapped:${ACCOUNT}`), new Uint8Array(), new Uint8Array());
});

describe('syncing with write signatures', () => {
  it('takes in unsigned items until the owner has been seen signing', async () => {
    const { store, sync, rejected } = setup();
    await sync(await sealed(A, 1), await sealed(B, 1));
    expect([...store.items.keys()].sort()).toEqual([A, B]);
    expect(store.signedOwners.has(OWN)).toBe(false);
    // A newer unsigned revision is still taken in: nothing says this owner's writes are signed.
    await sync(await sealed(A, 2));
    expect(store.items.get(A)?.revision).toBe(2);
    expect(rejected).not.toHaveBeenCalled();
  });

  it('keeps nothing of a sync the vault was locked during', async () => {
    const { store, sync, served } = setup();
    vi.spyOn(crypto, 'openItem').mockImplementationOnce(async () => {
      // The lock: the store is emptied and the keys go while the envelope is opened.
      store.reset();
      throw new Error('locked');
    });
    await sync(await sealed(A, 1), await sealed(B, 1));
    expect(store.snapshot()).toEqual([]);
    expect(store.cursor).toBeUndefined();
    expect(served).not.toHaveBeenCalled();
  });

  it('takes in a signed revision and then refuses an unsigned newer one of the same item', async () => {
    const { store, sync, rejected, served } = setup();
    await sync(await signedItem(crypto, await sealed(A, 1)));
    expect(store.signedOwners.has(OWN)).toBe(true);
    await sync(await sealed(A, 2));
    expect(store.items.get(A)?.revision).toBe(1);
    expect(rejected).toHaveBeenCalledWith(expect.objectContaining({ id: A, revision: 2 }), 'unsigned');
    // The keeper is still told what the server served, so a rollback is still seen.
    expect(served).toHaveBeenLastCalledWith(expect.objectContaining({ id: A, revision: 2 }), false, 'unsigned');
    // A signed one goes through.
    await sync(await signedItem(crypto, await sealed(A, 3)));
    expect(store.items.get(A)?.revision).toBe(3);
  });

  it('refuses an unsigned item for an owner in signedOwners even when the item was never held', async () => {
    const { store, sync, rejected } = setup();
    await sync(await signedItem(crypto, await sealed(A, 1)), await sealed(B, 1));
    expect(store.items.get(A)?.revision).toBe(1);
    expect(store.items.has(B)).toBe(false);
    expect(rejected).toHaveBeenCalledWith(expect.objectContaining({ id: B, revision: 1 }), 'unsigned');
  });

  it('refuses an unsigned item listed before a signed item on the same page, or on an earlier page', async () => {
    // Same page, unsigned first:
    const samePage = setup();
    await samePage.sync(await sealed(B, 1), await signedItem(crypto, await sealed(A, 1)));
    expect(samePage.store.items.get(A)?.revision).toBe(1);
    expect(samePage.store.items.has(B)).toBe(false);
    expect(samePage.rejected).toHaveBeenCalledWith(expect.objectContaining({ id: B, revision: 1 }), 'unsigned');

    // Separate pages: what was taken in before the owner was seen signing is never taken away.
    const crossPage = setup();
    await crossPage.sync(await sealed(B, 1));
    expect(crossPage.store.items.has(B)).toBe(true);
    await crossPage.sync(await signedItem(crypto, await sealed(A, 1)));
    expect(crossPage.store.items.get(A)?.revision).toBe(1);
    expect(crossPage.store.items.has(B)).toBe(true);
    expect(crossPage.rejected).not.toHaveBeenCalled();
  });

  it('never takes in a signature that fails', async () => {
    const { store, sync, rejected } = setup();
    const signed = await signedItem(crypto, await sealed(A, 1));
    // The same signature over another revision, as a server re-sending an old write would.
    await sync({ ...(await sealed(A, 2)), writer: signed.writer, writerKeyVersion: 1, writeSignature: signed.writeSignature });
    expect(store.items.has(A)).toBe(false);
    expect(rejected).toHaveBeenCalledWith(expect.objectContaining({ id: A, revision: 2 }), 'invalid');
  });

  it('removes an item for a signed deletion and keeps it for an unsigned one', async () => {
    const { store, sync, rejected, served } = setup();
    await sync(await signedItem(crypto, await sealed(A, 1)), await signedItem(crypto, await sealed(B, 1)));
    await sync(tombstone(A, 2));
    expect(store.items.has(A)).toBe(true);
    expect(rejected).toHaveBeenCalledWith(expect.objectContaining({ id: A, revision: 2 }), 'unsigned');

    await sync(await signedItem(crypto, tombstone(B, 2)));
    expect(store.items.has(B)).toBe(false);
    expect(served).toHaveBeenCalledWith(expect.objectContaining({ id: B, deleted: true }), false, 'signed');
    // The same sync judges A's held deletion again, so the keeper hears of it after B's: still as
    // one with no signature, and A stays.
    expect(served).not.toHaveBeenCalledWith(expect.objectContaining({ id: A, deleted: true }), false, 'signed');
    expect(served).toHaveBeenLastCalledWith(expect.objectContaining({ id: A, revision: 2 }), false, 'unsigned');
    expect(store.items.has(A)).toBe(true);
  });

  it('remembers across a reload which items it saw signed, and refuses an unsigned newer revision of one', async () => {
    const floors = memoryFloorStore();
    const first = setup(floors);
    const rev3 = await signedItem(crypto, await sealed(A, 3));
    const hash3 = await ciphertextHash(decodeB64(rev3.ciphertext ?? ''));
    await first.sync(rev3, await sealed(B, 1));
    expect(await floors.load(ACCOUNT, OWN)).toEqual({ [A]: { revision: 3, hash: hash3, deleted: false } });

    // A reload: nothing is held, the server serves everything again, and an unsigned revision 4
    // of the item this browser saw signed is not taken in. Nor is an unsigned item under a new UUID
    // for an owner whose kept floor proves its writes are signed.
    const second = setup(floors);
    await second.sync(await sealed(A, 4), await sealed(B, 1));
    expect(second.store.items.has(A)).toBe(false);
    expect(second.rejected).toHaveBeenCalledWith(expect.objectContaining({ id: A, revision: 4 }), 'unsigned');
    expect(second.store.items.has(B)).toBe(false);
    expect(second.rejected).toHaveBeenCalledWith(expect.objectContaining({ id: B, revision: 1 }), 'unsigned');
    // The signed revision it saw is the floor: an unsigned one at or below it is no change of it.
    await second.sync(await signedItem(crypto, await sealed(A, 3)));
    expect(second.store.items.get(A)?.revision).toBe(3);
    await second.sync(await sealed(A, 5));
    expect(second.store.items.get(A)?.revision).toBe(3);
  });

  it('saves nothing over a floor it could not read, and keeps both once it can', async () => {
    const floors = memoryFloorStore();
    await setup(floors).sync(await signedItem(crypto, await sealed(A, 3)));

    const second = setup(floors);
    const load = vi.spyOn(floors, 'load').mockRejectedValue(new Error('storage'));
    const save = vi.spyOn(floors, 'save');
    await second.sync(await signedItem(crypto, await sealed(B, 1)));
    expect(second.store.items.has(B)).toBe(true);
    expect(save).not.toHaveBeenCalled();

    load.mockRestore();
    await second.sync(await signedItem(crypto, await sealed(A, 3)));
    expect(Object.keys(await floors.load(ACCOUNT, OWN)).sort()).toEqual([A, B].sort());
  });

  it('takes a signed sibling at the same revision and moves the floor’s pin to it', async () => {
    const floors = memoryFloorStore();
    const run = setup(floors);
    await run.sync(await signedItem(crypto, await sealed(A, 3, 'one')));
    const sibling = await signedItem(crypto, await sealed(A, 3, 'two'));
    await run.sync(sibling);
    expect(run.store.items.get(A)?.data?.name).toBe('two');
    expect(await floors.load(ACCOUNT, OWN)).toEqual({
      [A]: { revision: 3, hash: await ciphertextHash(decodeB64(sibling.ciphertext ?? '')), deleted: false },
    });
    // An unsigned copy at that revision changes nothing.
    await run.sync(await sealed(A, 3, 'three'));
    expect(run.store.items.get(A)?.data?.name).toBe('two');
    expect(run.rejected).not.toHaveBeenCalled();
  });

  it('raises the kept floor as newer signed revisions are served, and never lowers it', async () => {
    const floors = memoryFloorStore();
    const run = setup(floors);
    await run.sync(await signedItem(crypto, await sealed(A, 2)));
    const rev6 = await signedItem(crypto, await sealed(A, 6));
    const hash6 = await ciphertextHash(decodeB64(rev6.ciphertext ?? ''));
    await run.sync(rev6);
    expect(await floors.load(ACCOUNT, OWN)).toEqual({ [A]: { revision: 6, hash: hash6, deleted: false } });
    await run.sync(await signedItem(crypto, await sealed(A, 4)));
    expect(await floors.load(ACCOUNT, OWN)).toEqual({ [A]: { revision: 6, hash: hash6, deleted: false } });
  });

  it('refuses a signed revision behind the floor, and a deleted item come back, after a reload', async () => {
    const floors = memoryFloorStore();
    const first = setup(floors);
    const rev3 = await signedItem(crypto, await sealed(A, 3));
    await first.sync(rev3, await signedItem(crypto, tombstone(B, 3)));

    const second = setup(floors);
    await second.sync(await signedItem(crypto, await sealed(A, 2)), await signedItem(crypto, await sealed(B, 2)));
    expect(second.store.items.size).toBe(0);
    expect(second.rejected).toHaveBeenCalledWith(expect.objectContaining({ id: A, revision: 2 }), 'older');
    expect(second.rejected).toHaveBeenCalledWith(expect.objectContaining({ id: B, revision: 2 }), 'older');

    // Unless the accepted list names exactly that revision: an id made again long after.
    const third = setup(floors);
    const again = await signedItem(crypto, await sealed(B, 1));
    const hash = await ciphertextHash(decodeB64(again.ciphertext ?? ''));
    third.deps.acceptedManifest = async (owner) => ({
      owner,
      counter: 1,
      entries: [{ id: B, revision: 1, hash, deleted: false }],
    });
    await third.sync(again);
    expect(third.store.items.get(B)?.revision).toBe(1);
    expect((await floors.load(ACCOUNT, OWN))[B]).toEqual({ revision: 1, hash, deleted: false });
  });

  it('goes on refusing a live copy at the revision of a deletion it saw', async () => {
    const floors = memoryFloorStore();
    const run = setup(floors);
    await run.sync(await signedItem(crypto, tombstone(B, 2)));
    const back = await signedItem(crypto, await sealed(B, 2));
    for (let read = 0; read < 2; read += 1) {
      await run.sync(back);
      expect(run.store.items.has(B)).toBe(false);
      expect((await floors.load(ACCOUNT, OWN))[B]?.deleted).toBe(true);
    }
  });

  it('takes what a restored server serves as the base, however far behind the floor', async () => {
    const floors = memoryFloorStore();
    await setup(floors).sync(await signedItem(crypto, await sealed(A, 5)));
    const restored = setup(floors);
    restored.store.restoring.add(OWN);
    await restored.sync(await signedItem(crypto, await sealed(A, 2)));
    expect(restored.store.items.get(A)?.revision).toBe(2);
    expect((await floors.load(ACCOUNT, OWN))[A]?.revision).toBe(2);
  });

  it('never lets an item of another owner take the place of one held, or delete it', async () => {
    const { store, sync } = setup();
    await sync(await sealed(A, 1));
    const other = 'space:44444444-4444-4444-8444-444444444444';
    await sync({ ...tombstone(A, 9), owner: other });
    await sync({ ...(await sealed(A, 9)), owner: other });
    expect(store.items.get(A)).toMatchObject({ owner: OWN, revision: 1 });
  });

  it('keeps the floors of each page, though a later page never arrives', async () => {
    const floors = memoryFloorStore();
    const { store, deps } = setup(floors);
    const items = [await signedItem(crypto, await sealed(A, 2))];
    vi.spyOn(deps.api, 'sync')
      .mockResolvedValueOnce({ notModified: false, page: { items, cursor: 'c1', more: true } })
      .mockRejectedValueOnce(new Error('offline'));
    await expect(syncVault(deps, store)).rejects.toThrow('offline');
    expect(Object.keys(await floors.load(ACCOUNT, OWN))).toEqual([A]);
    expect(store.cursor).toBeUndefined();
  });

  it('carries on when the kept floor cannot be read or written', async () => {
    const store = new VaultStore();
    const deps: VaultDeps = {
      api: {
        putItem: vi.fn(),
        putBatch: vi.fn(),
        sync: async () => ({
          notModified: false,
          page: { items: [await signedItem(crypto, await sealed(A, 1))], cursor: 'c', more: false },
        }),
      },
      crypto,
      writes: createWriteChecker({ crypto, accountId: () => ACCOUNT, spaceSigner: async () => null }),
      floors: {
        load: async () => {
          throw new Error('damaged');
        },
        save: async () => {
          throw new Error('full');
        },
      },
    };
    await syncVault(deps, store);
    expect(store.items.get(A)?.revision).toBe(1);
  });

  it('does not check anything when it has no checker', async () => {
    const store = new VaultStore();
    const served = vi.fn();
    const deps: VaultDeps = {
      api: {
        putItem: vi.fn(),
        putBatch: vi.fn(),
        sync: async () => ({ notModified: false, page: { items: [await sealed(A, 1)], cursor: 'c', more: false } }),
      },
      crypto,
      served,
    };
    await syncVault(deps, store);
    expect(store.items.get(A)?.revision).toBe(1);
    expect(served).toHaveBeenCalledWith(expect.anything(), true, undefined);
  });
});

describe('items of a space this browser has not checked yet', () => {
  const SPACE_ID = '33333333-3333-4333-8333-333333333333';
  const SPACE_OWNER = `space:${SPACE_ID}`;

  async function written(id: string): Promise<ItemDto> {
    const collectionId = '44444444-4444-4444-8444-444444444444';
    const s = await crypto.sealSpaceItem!({
      spaceId: SPACE_ID,
      collectionId,
      id,
      kind: 'login',
      revision: 1,
      json: JSON.stringify({ id, name: id }),
    });
    return signedItem(crypto, {
      id,
      owner: SPACE_OWNER,
      collectionId,
      kind: 'login',
      format: 'kem1',
      revision: 1,
      keyVersion: s.keyVersion,
      ciphertext: encodeB64(s.ciphertext),
      itemKey: encodeB64(s.itemKey),
      deleted: false,
    });
  }

  /** The vault wired to the keeper and the write checker as the page wires them. */
  function fresh(signer: SpaceSigner) {
    const run = setup(memoryFloorStore());
    const api = { get: vi.fn(async () => null), put: vi.fn() };
    const keeper = createManifestKeeper({
      api,
      crypto,
      records: memoryRecordStore(),
      accountId: () => ACCOUNT,
      spaceSigner: signer,
      schedule: () => () => undefined,
    });
    run.deps.writes = createWriteChecker({ crypto, accountId: () => ACCOUNT, spaceSigner: signer });
    run.deps.served = (dto, opened, verdict) => keeper.served(dto, opened, verdict);
    run.deps.rejected = (dto, verdict) => keeper.rejected(dto, verdict);
    run.deps.taken = (dto) => keeper.taken(dto);
    const check = async (...next: ItemDto[]) => {
      await run.sync(...next);
      keeper.markComplete();
      await keeper.verify(true);
      return keeper.getWarning();
    };
    return { ...run, api, check };
  }

  it('keeps them closed with a calm word and no alarm, and takes them in once checked', async () => {
    let checked = false;
    const run = fresh(
      Object.assign(async () => (checked ? fakeBundleOf(ACCOUNT, 1) : null), { unchecked: () => !checked }),
    );
    const warning = await run.check(await written(A), await written(B));
    expect(warning.items).toEqual([]);
    expect(warning.unchecked?.map((item) => item.id).sort()).toEqual([A, B]);
    expect(run.store.items.size).toBe(0);
    expect([...run.store.held.keys()].sort()).toEqual([A, B]);
    expect(run.api.put).not.toHaveBeenCalled();

    checked = true;
    expect(await run.check()).toBe(NO_WARNING);
    expect([...run.store.items.keys()].sort()).toEqual([A, B]);
    expect(run.store.held.size).toBe(0);
  });

  it('warns as before where the space is checked and the writer is unknown', async () => {
    const run = fresh(Object.assign(async () => null, { unchecked: () => false }));
    const warning = await run.check(await written(A));
    expect(warning.unchecked).toBeUndefined();
    expect(warning.items).toMatchObject([{ id: A, verdict: 'unsigned' }]);
    expect(run.store.items.size).toBe(0);
  });

  it('warns of an unsigned revision, and of a broken signature, in an unchecked space too', async () => {
    const run = fresh(Object.assign(async () => null, { unchecked: () => true }));
    const { writer: _w, writerKeyVersion: _v, writeSignature: _s, ...unsigned } = await written(A);
    const half = { ...(await written(B)), writeSignature: undefined };
    const warning = await run.check(unsigned, half);
    expect(warning.unchecked).toBeUndefined();
    expect(warning.items.map((item) => [item.id, item.verdict]).sort()).toEqual([
      [A, 'unsigned'],
      [B, 'forged'],
    ]);
  });
});

describe('a floor changed while the kept one could not be read', () => {
  async function unread() {
    const kept = memoryFloorStore();
    await kept.save(ACCOUNT, OWN, { [A]: { revision: 7 }, [B]: { revision: 3 } });
    let broken = true;
    const run = setup({
      load: async (account, owner) => {
        if (broken) throw new Error('indexeddb');
        return kept.load(account, owner);
      },
      save: kept.save,
    });
    return { ...run, kept, mend: () => void (broken = false) };
  }

  it('is not put back by the next good read where it was pinned', async () => {
    const run = await unread();
    const written = await signedItem(crypto, await sealed(A, 1));
    await pinFloor(run.deps, run.store, written);
    run.mend();
    await run.sync(written);
    expect(run.store.items.get(A)?.revision).toBe(1);
    expect(run.store.held.has(A)).toBe(false);
    const saved = await run.kept.load(ACCOUNT, OWN);
    expect(saved[A]?.revision).toBe(1);
    // What nothing here touched is as it was.
    expect(saved[B]?.revision).toBe(3);
  });

  it('nor where it was dropped', async () => {
    const run = await unread();
    await forgetFloor(run.deps, run.store, OWN, A);
    run.mend();
    await run.sync(await signedItem(crypto, await sealed(A, 1)));
    expect(run.store.items.get(A)?.revision).toBe(1);
  });

  it('nor over what a restored server served', async () => {
    const run = await unread();
    run.store.restoring.add(OWN);
    await run.sync(await signedItem(crypto, await sealed(A, 2)));
    run.store.restoring.clear();
    run.mend();
    await run.sync(await signedItem(crypto, await sealed(B, 3)));
    expect((await run.kept.load(ACCOUNT, OWN))[A]?.revision).toBe(2);
  });
});

describe('an unsigned revision the signed manifest is asked about', () => {
  async function entryOf(dto: ItemDto) {
    return {
      id: dto.id,
      revision: dto.revision,
      hash: dto.deleted ? TOMBSTONE_HASH : await ciphertextHash(decodeB64(dto.ciphertext ?? '')),
      deleted: dto.deleted ?? false,
    };
  }

  /** A vault that has seen its account sign, with a manifest the test sets. */
  async function signing(options: { signedOnly?: boolean; floors?: ReturnType<typeof memoryFloorStore> } = {}) {
    const run = setup(options.floors);
    const listed: ItemDto[] = [];
    const taken = vi.fn();
    run.deps.acceptedManifest = async (owner) => ({
      owner,
      counter: 1,
      entries: await Promise.all(listed.map(entryOf)),
    });
    run.deps.taken = taken;
    if (options.signedOnly) run.deps.signedOnly = async () => true;
    await run.sync(await signedItem(crypto, await sealed(B, 1)));
    return { ...run, listed, taken };
  }

  it('is taken in when the manifest lists exactly it: an app write, an edit and a deletion', async () => {
    const { store, sync, listed, rejected } = await signing();
    const added = await sealed(A, 1);
    listed.push(added);
    await sync(added);
    expect(store.items.get(A)?.revision).toBe(1);

    const edited = await sealed(A, 2);
    listed.splice(0, 1, edited);
    await sync(edited);
    expect(store.items.get(A)?.revision).toBe(2);

    listed.splice(0, 1, tombstone(A, 3));
    await sync(tombstone(A, 3));
    expect(store.items.has(A)).toBe(false);
    expect(rejected).not.toHaveBeenCalled();
  });

  it('is held until a newer manifest lists it, the revision held staying meanwhile', async () => {
    const { store, sync, listed, rejected, taken } = await signing();
    const first = await sealed(A, 1);
    listed.push(first);
    await sync(first);

    const edited = await sealed(A, 2);
    await sync(edited);
    expect(store.items.get(A)?.revision).toBe(1);
    expect(store.held.get(A)?.dto.revision).toBe(2);
    expect(rejected).toHaveBeenCalledWith(expect.objectContaining({ id: A, revision: 2 }), 'unsigned');

    // The app signs its manifest after the items: the next sync serves nothing new and takes it in.
    listed.splice(0, 1, edited);
    await sync();
    expect(store.items.get(A)?.revision).toBe(2);
    expect(store.held.size).toBe(0);
    expect(taken).toHaveBeenLastCalledWith(expect.objectContaining({ id: A, revision: 2 }));
  });

  it('is held when the manifest lists another ciphertext at its revision', async () => {
    const { store, sync, listed } = await signing();
    listed.push(await sealed(A, 1, 'listed'));
    await sync(await sealed(A, 1, 'swapped'));
    expect(store.items.has(A)).toBe(false);
    expect(store.held.has(A)).toBe(true);
  });

  it('is held for a deletion the manifest does not list, and the item stays', async () => {
    const { store, sync, listed } = await signing();
    const first = await sealed(A, 1);
    listed.push(first);
    await sync(first);
    await sync(tombstone(A, 2));
    expect(store.items.get(A)?.revision).toBe(1);
    expect(store.held.get(A)?.dto.deleted).toBe(true);
  });

  it('is refused below the floor, though the manifest lists it', async () => {
    const floors = memoryFloorStore();
    const first = setup(floors);
    await first.sync(await signedItem(crypto, await sealed(A, 3)));

    const { store, sync, listed } = await signing({ floors });
    const old = await sealed(A, 2);
    listed.push(old);
    await sync(old);
    expect(store.items.has(A)).toBe(false);
    expect(store.held.has(A)).toBe(false);
  });

  it('is refused, listed or not, when the owner takes signed writes only', async () => {
    const { store, sync, listed, rejected } = await signing({ signedOnly: true });
    const written = await sealed(A, 1);
    listed.push(written);
    await sync(written);
    expect(store.items.has(A)).toBe(false);
    expect(store.held.has(A)).toBe(false);
    expect(rejected).toHaveBeenCalledWith(expect.objectContaining({ id: A }), 'unsigned');
  });

  it('says nothing of a deletion of an item that was never held or listed as live', async () => {
    const { store, sync, rejected } = await signing();
    await sync(tombstone(A, 4));
    expect(rejected).not.toHaveBeenCalled();
    expect(store.held.size).toBe(0);
  });
});

describe('an unsigned revision of an item this browser saw signed', () => {
  it('is not taken in below the signed revision either, on a fresh sync', async () => {
    const floors = memoryFloorStore();
    const first = setup(floors);
    const rev5 = await signedItem(crypto, await sealed(A, 5));
    const hash5 = await ciphertextHash(decodeB64(rev5.ciphertext ?? ''));
    await first.sync(rev5);
    expect(await floors.load(ACCOUNT, OWN)).toEqual({ [A]: { revision: 5, hash: hash5, deleted: false } });

    // A reload, and the server serves an older, unsigned copy as the item's.
    const second = setup(floors);
    await second.sync(await sealed(A, 2));
    expect(second.store.items.has(A)).toBe(false);
    expect(second.rejected).toHaveBeenCalledWith(expect.objectContaining({ id: A, revision: 2 }), 'unsigned');
  });
});

describe('a revision signed by a member the space has taken out', () => {
  /** A vault whose write checker says every revision is a former member's. */
  function formerSetup(
    options: {
      floor?: SignedFloor;
      floors?: ReturnType<typeof memoryFloorStore>;
      manifestRevisions?: Record<string, number>;
      /** The hash each manifest entry holds; zeros when left out. */
      manifestHashes?: Record<string, string>;
    } = {},
  ) {
    const store = new VaultStore();
    const pages: ItemDto[][] = [];
    const rejected = vi.fn();
    const served = vi.fn();
    const floors = options.floors ?? memoryFloorStore();
    const deps: VaultDeps = {
      api: {
        putItem: vi.fn(),
        putBatch: vi.fn(),
        async sync(): Promise<SyncResult> {
          return { notModified: false, page: { items: pages.shift() ?? [], cursor: 'c', more: false } };
        },
      },
      crypto,
      writes: { beginSync: () => undefined, verdict: async () => 'former' as const },
      rejected,
      served,
      floors: {
        load: async (owner: string) => ({ ...(options.floor ?? {}), ...(await floors.load(ACCOUNT, owner)) }),
        save: (owner: string, floor: SignedFloor) => floors.save(ACCOUNT, owner, floor),
      },
      acceptedManifest: async (owner) => ({
        owner,
        counter: 1,
        entries: Object.entries(options.manifestRevisions ?? {}).map(([id, revision]) => ({
          id,
          revision,
          hash: options.manifestHashes?.[id] ?? '0'.repeat(64),
          deleted: false,
        })),
      }),
    };
    const sync = async (...next: ItemDto[]) => {
      pages.push(next);
      await syncVault(deps, store);
    };
    return { store, sync, rejected, served, floors };
  }

  it('is not taken in above the floor, raises nothing, and is shown', async () => {
    const { store, sync, rejected, floors } = formerSetup({ floor: { [A]: { revision: 3 } } });
    await sync(await sealed(A, 4));
    expect(store.items.has(A)).toBe(false);
    expect(rejected).toHaveBeenCalledWith(expect.objectContaining({ id: A, revision: 4 }), 'former');
    expect(await floors.load(ACCOUNT, OWN)).toEqual({});
  });

  it('is taken in at the floor’s revision when its hash matches, and raises nothing', async () => {
    const copy = await sealed(A, 3);
    const hash = await ciphertextHash(decodeB64(copy.ciphertext ?? ''));
    const { store, sync, rejected, floors } = formerSetup({
      floor: { [A]: { revision: 3, hash, deleted: false } },
    });
    await sync(copy);
    expect(store.items.get(A)?.revision).toBe(3);
    expect(rejected).not.toHaveBeenCalled();
    expect(await floors.load(ACCOUNT, OWN)).toEqual({});
  });

  it('refuses a different ciphertext at the floor revision after a reload', async () => {
    const floors = memoryFloorStore();
    const original = await signedItem(crypto, await sealed(A, 3, 'original'));
    const first = setup(floors);
    await first.sync(original);

    // After a reload the in-memory store is empty; the server serves a different ciphertext at
    // revision 3 signed by a removed member.
    const tampered = await sealed(A, 3, 'tampered');
    const second = formerSetup({ floors });
    await second.sync(tampered);
    expect(second.store.items.has(A)).toBe(false);
    expect(second.rejected).toHaveBeenCalledWith(expect.objectContaining({ id: A, revision: 3 }), 'former');
  });

  it('refuses a tombstone at the floor revision for a live item after a reload', async () => {
    const floors = memoryFloorStore();
    const original = await signedItem(crypto, await sealed(A, 3, 'original'));
    const first = setup(floors);
    await first.sync(original);

    const second = formerSetup({ floors });
    await second.sync(tombstone(A, 3));
    expect(second.store.items.has(A)).toBe(false);
    expect(second.rejected).toHaveBeenCalledWith(
      expect.objectContaining({ id: A, revision: 3, deleted: true }),
      'former',
    );
  });

  it('is taken in as the sibling the manifest lists, though the floor pins the other copy', async () => {
    const pinned = await sealed(A, 3, 'one');
    const listed = await sealed(A, 3, 'two');
    const { store, sync, rejected } = formerSetup({
      floor: { [A]: { revision: 3, hash: await ciphertextHash(decodeB64(pinned.ciphertext ?? '')), deleted: false } },
      manifestRevisions: { [A]: 3 },
      manifestHashes: { [A]: await ciphertextHash(decodeB64(listed.ciphertext ?? '')) },
    });
    await sync(listed);
    expect(store.items.get(A)?.data?.name).toBe('two');
    expect(rejected).not.toHaveBeenCalled();
  });

  it('accepts an old number-only floor once and pins its hash for subsequent reloads', async () => {
    const floors = memoryFloorStore();
    await floors.save(ACCOUNT, OWN, parseFloor(JSON.stringify({ [A]: 3 })));
    const original = await sealed(A, 3, 'original');
    const hash = await ciphertextHash(decodeB64(original.ciphertext ?? ''));

    const first = formerSetup({ floors });
    await first.sync(original);
    expect(first.store.items.get(A)?.revision).toBe(3);
    expect(first.rejected).not.toHaveBeenCalled();
    expect(await floors.load(ACCOUNT, OWN)).toEqual({ [A]: { revision: 3, hash, deleted: false } });

    // After another reload the floor is hash-pinned, so a different ciphertext at revision 3 fails.
    const second = formerSetup({ floors });
    await second.sync(await sealed(A, 3, 'swapped'));
    expect(second.store.items.has(A)).toBe(false);
    expect(second.rejected).toHaveBeenCalledWith(expect.objectContaining({ id: A, revision: 3 }), 'former');
  });

  it('is not taken in below the floor: only the very revision this browser accepted is', async () => {
    const { store, sync, rejected } = formerSetup({ floor: { [A]: { revision: 3 } } });
    await sync(await sealed(A, 2));
    expect(store.items.has(A)).toBe(false);
    expect(rejected).toHaveBeenCalledWith(expect.objectContaining({ id: A, revision: 2 }), 'former');
  });

  it('is taken in only when the accepted manifest’s entry has this revision and this ciphertext', async () => {
    const accepted = await sealed(A, 2);
    const hash = await ciphertextHash(decodeB64(accepted.ciphertext ?? ''));
    const { store, sync, rejected } = formerSetup({ manifestRevisions: { [A]: 2 }, manifestHashes: { [A]: hash } });
    await sync(accepted);
    expect(store.items.get(A)?.revision).toBe(2);
    await sync(await sealed(A, 3));
    expect(store.items.get(A)?.revision).toBe(2);
    expect(rejected).toHaveBeenCalledWith(expect.objectContaining({ id: A, revision: 3 }), 'former');
  });

  it('is not taken in when the revision matches the manifest but the ciphertext is another', async () => {
    const { store, sync, rejected } = formerSetup({ manifestRevisions: { [A]: 2 } });
    await sync(await sealed(A, 2));
    expect(store.items.has(A)).toBe(false);
    expect(rejected).toHaveBeenCalledWith(expect.objectContaining({ id: A, revision: 2 }), 'former');
  });

  it('is not taken in for an item neither the floor nor the manifest knows', async () => {
    const { store, sync, rejected } = formerSetup();
    await sync(await sealed(B, 1));
    expect(store.items.has(B)).toBe(false);
    expect(rejected).toHaveBeenCalledWith(expect.objectContaining({ id: B }), 'former');
  });
});

describe('a space item moved between collections', () => {
  const SPACE_OWNER = 'space:33333333-3333-4333-8333-333333333333';
  const OLD = '44444444-4444-4444-8444-444444444444';
  const NEW = '55555555-5555-4555-8555-555555555555';

  const inCollection = async (collectionId: string, revision: number): Promise<ItemDto> => ({
    ...(await sealed(A, revision)),
    owner: SPACE_OWNER,
    collectionId,
  });

  it('is judged with the collection of the copy accepted before, after a reload too', async () => {
    const floors = memoryFloorStore();
    const verdict = vi.fn(async (_dto: ItemDto, _from?: string) => 'signed' as const);
    const run = () => {
      const pages: ItemDto[][] = [];
      const store = new VaultStore();
      const deps: VaultDeps = {
        api: {
          putItem: vi.fn(),
          putBatch: vi.fn(),
          async sync(): Promise<SyncResult> {
            return { notModified: false, page: { items: pages.shift() ?? [], cursor: 'c', more: false } };
          },
        },
        crypto,
        writes: { beginSync: () => undefined, verdict },
        floors: {
          load: (owner: string) => floors.load(ACCOUNT, owner),
          save: (owner: string, floor: SignedFloor) => floors.save(ACCOUNT, owner, floor),
        },
      };
      return async (dto: ItemDto) => {
        pages.push([dto]);
        await syncVault(deps, store);
      };
    };

    await run()(await inCollection(OLD, 1));
    expect(verdict.mock.lastCall?.[1]).toBeUndefined();
    expect((await floors.load(ACCOUNT, SPACE_OWNER))[A]?.collection).toBe(OLD);
    // A new session holds nothing but the floor.
    await run()(await inCollection(NEW, 2));
    expect(verdict.mock.lastCall?.[1]).toBe(OLD);
  });
});

describe('an item under a marked collection key', () => {
  const SPACE_ID = '33333333-3333-4333-8333-333333333333';
  const SPACE_OWNER = `space:${SPACE_ID}`;
  const COLLECTION = '44444444-4444-4444-8444-444444444444';

  async function sealedSpace(id: string, revision: number, name: string): Promise<ItemDto> {
    const s = await crypto.sealSpaceItem({
      spaceId: SPACE_ID,
      collectionId: COLLECTION,
      id,
      kind: 'login',
      revision,
      json: JSON.stringify({ id, name }),
    });
    return {
      id,
      owner: SPACE_OWNER,
      collectionId: COLLECTION,
      kind: 'login',
      format: 'kem1',
      revision,
      keyVersion: s.keyVersion,
      ciphertext: encodeB64(s.ciphertext),
      itemKey: encodeB64(s.itemKey),
      deleted: false,
    };
  }

  function markedSync(floors: ReturnType<typeof memoryFloorStore>) {
    const store = new VaultStore();
    const pages: ItemDto[][] = [];
    const markedCrypto: VaultDeps['crypto'] = {
      ...crypto,
      openSpaceItem: async (input) => {
        if (input.accepted === false) throw new Error('marked key');
        return crypto.openSpaceItem(input);
      },
    };
    const deps: VaultDeps = {
      api: {
        putItem: vi.fn(),
        putBatch: vi.fn(),
        async sync(): Promise<SyncResult> {
          return { notModified: false, page: { items: pages.shift() ?? [], cursor: 'c', more: false } };
        },
      },
      crypto: markedCrypto,
      writes: { beginSync: () => undefined, verdict: async () => 'signed' as const },
      floors: {
        load: (owner: string) => floors.load(ACCOUNT, owner),
        save: (owner: string, floor: SignedFloor) => floors.save(ACCOUNT, owner, floor),
      },
    };
    const sync = async (...next: ItemDto[]) => {
      pages.push(next);
      await syncVault(deps, store);
    };
    return { store, sync };
  }

  it('opens at the floor revision only when the ciphertext hash matches', async () => {
    const floors = memoryFloorStore();
    const original = await sealedSpace(A, 3, 'original');
    const hash = await ciphertextHash(decodeB64(original.ciphertext ?? ''));
    await floors.save(ACCOUNT, SPACE_OWNER, { [A]: { revision: 3, hash, deleted: false } });

    const matched = markedSync(floors);
    await matched.sync(original);
    expect(matched.store.items.get(A)?.opened).toBe(true);
    expect(matched.store.items.get(A)?.data?.name).toBe('original');

    const swapped = markedSync(floors);
    await swapped.sync(await sealedSpace(A, 3, 'tampered'));
    expect(swapped.store.items.get(A)?.opened).toBe(false);
    expect(swapped.store.items.get(A)?.data).toBeNull();
  });

  it('opens once against an old number-only floor and pins its hash', async () => {
    const floors = memoryFloorStore();
    await floors.save(ACCOUNT, SPACE_OWNER, parseFloor(JSON.stringify({ [A]: 3 })));
    const original = await sealedSpace(A, 3, 'original');
    const hash = await ciphertextHash(decodeB64(original.ciphertext ?? ''));

    const first = markedSync(floors);
    await first.sync(original);
    expect(first.store.items.get(A)?.opened).toBe(true);
    expect(await floors.load(ACCOUNT, SPACE_OWNER)).toEqual({ [A]: { revision: 3, hash, deleted: false, collection: COLLECTION } });

    const second = markedSync(floors);
    await second.sync(await sealedSpace(A, 3, 'tampered'));
    expect(second.store.items.get(A)?.opened).toBe(false);
    expect(second.store.items.get(A)?.data).toBeNull();
  });
});

describe('what a space serves a browser that never saw it', () => {
  const SPACE_ID = '33333333-3333-4333-8333-333333333333';
  const SPACE_OWNER = `space:${SPACE_ID}`;
  const COLLECTION = '44444444-4444-4444-8444-444444444444';

  async function inSpace(id: string, revision: number, name = `${id}-${revision}`): Promise<ItemDto> {
    const s = await crypto.sealSpaceItem!({
      spaceId: SPACE_ID,
      collectionId: COLLECTION,
      id,
      kind: 'login',
      revision,
      json: JSON.stringify({ id, name }),
    });
    return {
      id,
      owner: SPACE_OWNER,
      collectionId: COLLECTION,
      kind: 'login',
      format: 'kem1',
      revision,
      keyVersion: s.keyVersion,
      ciphertext: encodeB64(s.ciphertext),
      itemKey: encodeB64(s.itemKey),
      deleted: false,
    };
  }
  const hashOf = (dto: ItemDto) => ciphertextHash(decodeB64(dto.ciphertext ?? ''));

  function space(verdict: 'signed' | 'unsigned') {
    const floors = memoryFloorStore();
    const run = setup(floors);
    run.deps.writes = { beginSync: () => undefined, verdict: async () => verdict };
    const listed: Array<{ id: string; revision: number; hash: string; deleted: boolean }> = [];
    run.deps.acceptedManifest = async (owner) => ({ owner, counter: 1, entries: listed });
    return { ...run, floors, listed };
  }

  it('takes an unsigned item only as the list names it exactly, a blank entry included', async () => {
    const run = space('unsigned');
    const one = await inSpace(A, 2);
    await run.sync(one);
    expect(run.store.items.has(A)).toBe(false);
    expect(run.store.held.get(A)?.verdict).toBe('unsigned');
    run.listed.push({ id: A, revision: 2, hash: TOMBSTONE_HASH, deleted: false });
    await run.sync(one);
    expect(run.store.items.has(A)).toBe(false);
    run.listed[0] = { id: A, revision: 2, hash: await hashOf(one), deleted: false };
    await run.sync(one);
    expect(run.store.items.has(A)).toBe(true);
    // Where it sits is remembered, and says nothing of who signed it.
    expect((await run.floors.load(ACCOUNT, SPACE_OWNER))[A]).toEqual({
      revision: 2,
      collection: COLLECTION,
      placeOnly: true,
    });
  });

  it('holds a second signed copy at the listed revision', async () => {
    const run = space('signed');
    const listed = await inSpace(A, 2, 'listed');
    run.listed.push({ id: A, revision: 2, hash: await hashOf(listed), deleted: false });
    await run.sync(await inSpace(A, 2, 'other'));
    expect(run.store.items.has(A)).toBe(false);
    expect(run.rejected).toHaveBeenCalledWith(expect.objectContaining({ id: A }), 'sibling');
    await run.sync(listed);
    expect(run.store.items.get(A)?.data?.name).toBe('listed');
  });

  /** A signed space, and `serve` for one answer: its head, and the versions held beside it. */
  async function twoServers() {
    const run = space('signed');
    const listedCopy = await inSpace(A, 2, 'listed');
    const other = await inSpace(A, 2, 'other');
    run.listed.push({ id: A, revision: 2, hash: await hashOf(listedCopy), deleted: false });
    /** By ciphertext, what the write checker says of a version that isn't simply signed. */
    const verdicts = new Map<string, 'invalid' | 'former' | 'unsigned' | 'unknown'>();
    run.deps.writes = {
      beginSync: () => undefined,
      verdict: async (dto) => verdicts.get(dto.ciphertext ?? '') ?? 'signed',
    };
    const serve = async (head: ItemDto | undefined, ...beside: ItemDto[]) => {
      run.deps.api.sync = async () => ({
        notModified: false,
        page: {
          items: head ? [head] : [],
          cursor: 'c',
          more: false,
          siblings: beside.length > 0 ? [{ itemId: A, versions: beside }] : [],
        },
      });
      await syncVault(run.deps, run.store);
    };
    const shown = () => run.store.items.get(A)?.data?.name;
    return { ...run, listedCopy, other, verdicts, serve, shown };
  }

  it('takes the copy two servers put first when the listed one is served beside it', async () => {
    const run = await twoServers();
    await run.serve(run.other, run.listedCopy);
    expect(run.shown()).toBe('other');
    expect(run.store.held.has(A)).toBe(false);
    expect(run.rejected).not.toHaveBeenCalled();
    // Accepted once, it stays, whatever a later read leaves out.
    run.store.items.delete(A);
    await run.serve(run.other);
    expect(run.shown()).toBe('other');
  });

  it.each([
    ['the listed copy is not among the siblings', async () => [await inSpace(A, 2, 'third')]],
    ['there is no sibling', async () => []],
  ])('holds the other copy when %s', async (_why, beside) => {
    const run = await twoServers();
    await run.serve(run.other, ...(await beside()));
    expect(run.shown()).toBeUndefined();
    expect(run.store.held.get(A)?.verdict).toBe('sibling');
  });

  it.each(['invalid', 'former', 'unsigned', 'unknown'] as const)(
    'holds the other copy when the listed one beside it is %s',
    async (verdict) => {
      const run = await twoServers();
      run.verdicts.set(run.listedCopy.ciphertext ?? '', verdict);
      await run.serve(run.other, run.listedCopy);
      expect(run.shown()).toBeUndefined();
      expect(run.store.held.get(A)?.verdict).toBe('sibling');
    },
  );

  it.each(['invalid', 'former'] as const)('does not take a head that is %s for the listed copy beside it', async (verdict) => {
    const run = await twoServers();
    run.verdicts.set(run.other.ciphertext ?? '', verdict);
    await run.serve(run.other, run.listedCopy);
    expect(run.shown()).toBeUndefined();
  });

  it('holds the other copy when what is beside it is not the listed live copy', async () => {
    const elsewhere = '55555555-5555-4555-8555-555555555555';
    for (const change of [
      { deleted: true },
      { held: true },
      { revision: 1 },
      { collectionId: elsewhere },
      { owner: OWN },
      { id: B },
    ]) {
      const run = await twoServers();
      await run.serve(run.other, { ...run.listedCopy, ...change });
      expect(run.shown(), JSON.stringify(change)).toBeUndefined();
    }
  });

  it('goes by the siblings of the answer at hand, not those of an earlier one', async () => {
    const run = await twoServers();
    await run.serve(undefined, run.listedCopy);
    await run.serve(run.other);
    expect(run.shown()).toBeUndefined();
    // Nor does a held copy wait for a later answer that shows only it and nothing beside it.
    await run.serve(undefined);
    expect(run.shown()).toBeUndefined();
    // The listed copy shown beside it lets it in.
    await run.serve(undefined, run.listedCopy);
    expect(run.shown()).toBe('other');
  });

  it('holds a copy until an answer serves the listed one, which an unchanged one does not', async () => {
    // Siblings come on the last page of an answer that isn't 304, and a sibling that arrives
    // without a new head moves no cursor: the next change of anything the account syncs ends it.
    const run = await twoServers();
    await run.serve(run.other);
    run.deps.api.sync = async () => ({ notModified: true, cursor: 'c' });
    await syncVault(run.deps, run.store);
    expect(run.shown()).toBeUndefined();
    const another = await inSpace(B, 1, 'another');
    run.deps.api.sync = async () => ({
      notModified: false,
      page: { items: [another], cursor: 'd', more: false, siblings: [{ itemId: A, versions: [run.listedCopy] }] },
    });
    await syncVault(run.deps, run.store);
    expect(run.shown()).toBe('other');
  });

  it('keeps what it shows when the server swaps head and sibling between two reads', async () => {
    const run = await twoServers();
    await run.serve(run.listedCopy, run.other);
    expect(run.shown()).toBe('listed');
    await run.serve(run.other, await inSpace(A, 2, 'third'));
    expect(run.shown()).toBe('listed');
    await run.serve(run.other, run.listedCopy);
    expect(run.shown()).toBe('other');
    await run.serve(run.listedCopy, run.other);
    expect(run.shown()).toBe('listed');
  });

  it('does not let a copy that does not open take the place of the listed one', async () => {
    const run = await twoServers();
    await run.serve(run.listedCopy);
    vi.spyOn(crypto, 'openSpaceItem').mockImplementationOnce(async () => {
      throw new Error('the item does not open');
    });
    await run.serve(run.other, run.listedCopy);
    expect(run.shown()).toBe('listed');
    expect(run.rejected).toHaveBeenCalledWith(expect.objectContaining({ id: A }), 'sibling');
    // Nor is it remembered as accepted.
    run.rejected.mockClear();
    await run.serve(run.other);
    expect(run.shown()).toBe('listed');
    expect(run.rejected).toHaveBeenCalledWith(expect.objectContaining({ id: A }), 'sibling');
  });

  it('takes nothing while a removed member is back, and all of it afterwards', async () => {
    const run = space('signed');
    let back = true;
    run.deps.spaceHeld = async () => back;
    await run.sync(await inSpace(A, 1), await sealed(B, 1));
    expect([...run.store.items.keys()]).toEqual([B]);
    expect(run.store.waiting.size).toBe(1);
    expect((await run.floors.load(ACCOUNT, SPACE_OWNER))[A]).toBeUndefined();
    back = false;
    await run.sync();
    expect(run.store.items.has(A)).toBe(true);
    expect(run.store.waiting.size).toBe(0);
  });
});

describe('a server that asks for everything again', () => {
  it('has what the page held put by before the page lets go of it', async () => {
    const { store, sync, deps } = setup();
    await sync(await sealed(A, 2));
    const seen: Array<[string[], number]> = [];
    deps.putBy = async (items) => void seen.push([items.map((item) => item.id), store.items.size]);
    const original = deps.api.sync;
    let asked = false;
    deps.api.sync = async (since, limit) => {
      if (!asked) {
        asked = true;
        throw new ApiError(410, { type: 'urn:kemlock:problem:full-sync-required', title: 'gone', status: 410 });
      }
      return original(since, limit);
    };
    await syncVault(deps, store);
    expect(seen).toEqual([[[A], 1]]);
  });
});
