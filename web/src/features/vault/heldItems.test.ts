// What a space holds back (docs/crypto.md, I4 and "Items"): a removed member's late write is never the
// item, whether the server says it holds it or not, and the person keeps or deletes it.
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { PutResult } from '@/api/client';
import type { ItemDto } from '@/api/types';
import { ItemHeldError } from '@/lib/errors';
import type { WriteVerdict } from '@/manifest/writes';
import { encodeB64 } from '@/lib/b64url';
import { crypto, resetFakeCrypto } from '@/test/fake-crypto';
import { confirmDeletion, findHeld, findUnlisted, keepHeld } from './repair';
import { type VaultDeps, VaultStore, saveItem, syncVault } from './vault';
import { canWriteItem } from './writeAccess';

const SPACE = '00000000-0000-4000-8000-0000000000bb';
const COLLECTION = '00000000-0000-4000-8000-0000000000cc';
const OWNER = `space:${SPACE}`;
const ITEM = '11111111-1111-4111-8111-111111111111';
/** The version the fake worker opens: the collection's current one. */
const CURRENT = 2;

async function sealed(revision: number, name: string): Promise<ItemDto> {
  const s = await crypto.sealSpaceItem!({
    spaceId: SPACE,
    collectionId: COLLECTION,
    id: ITEM,
    kind: 'login',
    revision,
    json: JSON.stringify({ id: ITEM, name }),
  });
  return {
    id: ITEM,
    owner: OWNER,
    kind: 'login',
    format: 'kem1',
    revision,
    keyVersion: s.keyVersion,
    ciphertext: encodeB64(s.ciphertext),
    itemKey: encodeB64(s.itemKey),
    deleted: false,
    collectionId: COLLECTION,
  };
}

function setup() {
  const store = new VaultStore();
  const pages: ItemDto[][] = [];
  const puts: ItemDto[] = [];
  const chain = { keyVersion: CURRENT, marked: false };
  const verdicts = new Map<number, WriteVerdict>();
  const api: VaultDeps['api'] = {
    async putItem(dto): Promise<PutResult> {
      puts.push(dto);
      return { item: dto, etag: null };
    },
    async putBatch(request) {
      puts.push(...request.writes.map((write) => write.item));
      return request.writes.map((write) => write.item);
    },
    async sync() {
      return { notModified: false, page: { items: pages.shift() ?? [], cursor: 'c', more: false } };
    },
  };
  const rejected = vi.fn();
  const deps: VaultDeps = {
    api,
    crypto,
    rejected,
    writes: { beginSync: () => undefined, verdict: async (dto) => verdicts.get(dto.revision) ?? 'signed' },
    chainCollection: async () => ({ ...chain }),
  };
  const sync = async (...items: ItemDto[]) => {
    pages.push(items);
    await syncVault(deps, store);
  };
  return { store, deps, sync, puts, chain, verdicts, rejected };
}

/** A removed member's write: the next revision, under the key replaced when they were taken out. */
async function lateWrite(flagged: boolean): Promise<ItemDto> {
  return { ...(await sealed(2, 'theirs')), keyVersion: 1, ...(flagged ? { held: true } : {}) };
}

beforeEach(async () => {
  resetFakeCrypto();
  await crypto.unlock('u', new TextEncoder().encode('wrapped:u'), new Uint8Array(), new Uint8Array());
});

describe.each([
  ['the server says it holds', true],
  ['a hostile server serves as live', false],
])("a removed member's late write that %s", (_, flagged) => {
  // 'signed' is what the chain says of a member confirmed again since: the key still refuses it.
  it.each(['former', 'signed'] as const)('is held and never the item (%s)', async (verdict) => {
    const { store, deps, sync, verdicts, rejected, puts } = setup();
    await sync(await sealed(1, 'ours'));
    verdicts.set(2, verdict);
    await sync(await lateWrite(flagged));

    const item = store.items.get(ITEM)!;
    expect(item).toMatchObject({ revision: 1, held: true, data: { name: 'ours' } });
    expect(store.held.get(ITEM)).toMatchObject({ verdict: 'held', dto: { revision: 2 } });
    // It raises no floor, and is no forged or unsigned finding.
    expect(store.floors.get(OWNER)?.get(ITEM)?.revision).toBe(1);
    expect(rejected).not.toHaveBeenCalled();
    // Read, not written, not offered for signing as this account's own.
    expect(canWriteItem(item, undefined)).toBe(false);
    await expect(
      saveItem(deps, store, { existing: item, kind: 'login', owner: OWNER, fields: { name: 'edit' } }),
    ).rejects.toThrow(ItemHeldError);
    expect(await findUnlisted({ ...deps, repairable: async () => new Set([ITEM]) }, store)).toEqual([]);
    expect(puts).toEqual([]);
    // A sync that serves nothing of it leaves it held.
    await sync();
    expect(store.held.get(ITEM)?.verdict).toBe('held');
  });

  it('shows nothing of itself to a browser that never accepted a copy', async () => {
    const { store, deps, sync, puts, verdicts } = setup();
    verdicts.set(2, 'former');
    await sync(await lateWrite(flagged));

    expect(store.items.has(ITEM)).toBe(false);
    const [held] = findHeld(store);
    expect(held).toMatchObject({ item: null, seen: false, flagged, dto: { revision: 2 } });
    // Deleting it is offered only where the server says it holds it (UnlistedNotice).
    if (!flagged) return;
    await confirmDeletion(deps, store, held!);
    expect(puts[0]).toMatchObject({ id: ITEM, deleted: true, revision: 3 });
    expect(findHeld(store)).toEqual([]);
  });
});

describe('a held item', () => {
  it('is kept by writing the accepted copy above it under the current key', async () => {
    const { store, deps, sync, puts } = setup();
    await sync(await sealed(1, 'ours'));
    await sync(await lateWrite(true));

    const [held] = findHeld(store);
    await keepHeld(deps, store, held!);
    expect(puts[0]).toMatchObject({ revision: 3, keyVersion: CURRENT, collectionId: COLLECTION });
    expect(store.items.get(ITEM)).toMatchObject({ revision: 3, data: { name: 'ours' } });
    expect(store.items.get(ITEM)?.held).toBeUndefined();
    expect(findHeld(store)).toEqual([]);
  });

  it('is marked at the revision accepted here when the replacement did not take it', async () => {
    const { store, sync } = setup();
    const copy = await sealed(1, 'ours');
    await sync(copy);
    await sync({ ...copy, held: true } as ItemDto);
    expect(store.items.get(ITEM)).toMatchObject({ revision: 1, held: true, data: { name: 'ours' } });
    expect(findHeld(store)).toHaveLength(1);
    await sync();
    expect(findHeld(store)).toHaveLength(1);
  });

  it('still says after a reload that this browser accepted it', async () => {
    const { store, deps, sync } = setup();
    await sync(await sealed(1, 'ours'));
    // As after a reload: nothing in memory, the floor read again from the sealed store.
    const floors = Object.fromEntries(store.floors.get(OWNER)!);
    const reloaded = new VaultStore();
    const kept = { ...deps, floors: { load: async () => floors, save: async () => undefined } };
    const late = await lateWrite(false);
    const api = { ...deps.api, sync: async () => ({ notModified: false as const, page: { items: [late], cursor: 'c', more: false } }) };
    await syncVault({ ...kept, api }, reloaded);
    expect(findHeld(reloaded)).toMatchObject([{ item: null, seen: true, flagged: false, ahead: false }]);
  });

  it('is what a revision under a key version ahead of the chain is, until the chain has it', async () => {
    const { store, sync, chain } = setup();
    await sync(await sealed(1, 'ours'));
    // The chain read here is behind the revision served.
    chain.keyVersion = CURRENT - 1;
    await sync(await sealed(2, 'newer'));
    expect(store.items.get(ITEM)).toMatchObject({ revision: 1, held: true, data: { name: 'ours' } });
    expect(store.floors.get(OWNER)?.get(ITEM)?.revision).toBe(1);
    expect(findHeld(store)[0]).toMatchObject({ ahead: true, flagged: false, seen: true });

    chain.keyVersion = CURRENT;
    await sync();
    expect(store.items.get(ITEM)).toMatchObject({ revision: 2, data: { name: 'newer' } });
    expect(store.items.get(ITEM)?.held).toBeFalsy();
    expect(findHeld(store)).toEqual([]);
  });

  it.each(['signed', 'former', 'unknown'] as const)(
    'loses its mark with the held revision when that is served without the flag (%s)',
    async (verdict) => {
      const { store, sync, verdicts } = setup();
      const copy = await sealed(1, 'ours');
      await sync(copy);
      await sync({ ...copy, held: true } as ItemDto);
      verdicts.set(1, verdict);
      await sync(verdict === 'signed' ? { ...copy, keyVersion: 1 } : copy);
      expect(store.items.get(ITEM)).toMatchObject({ revision: 1, data: { name: 'ours' } });
      expect(store.items.get(ITEM)?.held).toBeFalsy();
      expect(findHeld(store)).toEqual([]);
    },
  );

  it('keeps the open copy when the same revision is served under a replaced key, unflagged', async () => {
    const { store, sync } = setup();
    const copy = await sealed(1, 'ours');
    await sync(copy);
    await sync({ ...copy, keyVersion: 1 });
    expect(store.items.get(ITEM)).toMatchObject({ revision: 1, data: { name: 'ours' } });
    expect(store.items.get(ITEM)?.held).toBeUndefined();
    expect(findHeld(store)).toEqual([]);
  });

  it('is what a new revision under a marked key is, until a write under the new key', async () => {
    const { store, sync, chain } = setup();
    await sync(await sealed(1, 'ours'));
    chain.marked = true;
    await sync(await sealed(2, 'after the mark'));
    expect(store.items.get(ITEM)).toMatchObject({ revision: 1, held: true, data: { name: 'ours' } });

    chain.marked = false;
    await sync(await sealed(3, 'written again'));
    expect(store.items.get(ITEM)).toMatchObject({ revision: 3, data: { name: 'written again' } });
    expect(store.items.get(ITEM)?.held).toBeUndefined();
    expect(findHeld(store)).toEqual([]);
  });
});
