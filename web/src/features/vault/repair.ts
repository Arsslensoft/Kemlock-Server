// The items no signed list names and that carry no write signature: what an import or a merge made
// before this browser signed them, or a device that stopped between writing and signing its list.
// The apps don't show them, and a vault that has seen its owner sign holds them aside. With the
// person's consent they are written once more, signed, which also lists them.
//
// Only what opens here under its own id, revision, kind and owner is offered, and never what a
// signed list says is older or deleted (the keeper answers that). No React in here.
import type { ServedItemDto } from '@/api/spaces';
import type { ItemDto } from '@/api/types';
import { inBatches, writeBytes } from '@/import/batches';
import { encodeB64 } from '@/lib/b64url';
import {
  type VaultDeps,
  type VaultItem,
  type VaultStore,
  forgetFloor,
  openDto,
  sealFor,
  spaceOf,
  tombstone,
} from './vault';

/** Which of these unsigned revisions may be offered; null while the owner's signed list is refused. */
export type Repairable = (
  owner: string,
  items: Array<{ id: string; revision: number }>,
) => Promise<ReadonlySet<string> | null>;

export type FindDeps = Pick<VaultDeps, 'crypto' | 'ensureSpaceKeys'> & { repairable: Repairable };

/** The opened items the person may be asked to keep. */
export async function findUnlisted(deps: FindDeps, store: VaultStore): Promise<VaultItem[]> {
  const epoch = store.epoch;
  const found = new Map<string, VaultItem>();
  for (const item of store.items.values()) {
    if (item.unsigned && !item.held && item.data !== null) found.set(item.id, item);
  }
  for (const { dto, verdict } of [...store.held.values()]) {
    // What a writer who may write no more left is offered only where nothing was accepted of it.
    const former = verdict === 'former' && !store.items.has(dto.id);
    if ((verdict !== 'unsigned' && !former) || dto.deleted) continue;
    const item = await openDto(deps.crypto, dto, deps.ensureSpaceKeys);
    if (item?.data) found.set(item.id, item);
  }
  const owners = new Map<string, VaultItem[]>();
  for (const item of found.values()) owners.set(item.owner, [...(owners.get(item.owner) ?? []), item]);
  const out: VaultItem[] = [];
  for (const [owner, items] of owners) {
    // A list that can't be read is no answer: nothing of that owner is offered.
    const ids = await deps.repairable(owner, items).catch(() => null);
    if (ids) out.push(...items.filter((item) => ids.has(item.id)));
  }
  return store.epoch === epoch ? out : [];
}

/**
 * Writes each item once more as it is, at the next revision: the signed API signs it and the
 * manifest lists it. The body is left alone, so no device takes it for an edit of its content.
 * The items go in batches the server reads (500 writes, and by size), all or none within a batch.
 */
export async function keepUnlisted(
  deps: Pick<VaultDeps, 'api' | 'crypto'>,
  store: VaultStore,
  items: VaultItem[],
): Promise<void> {
  const epoch = store.epoch;
  const writes: Array<{ expectedRevision: number; item: ItemDto; saved: VaultItem }> = [];
  for (const item of items) {
    const revision = item.revision + 1;
    const sealed = await sealFor(deps.crypto, {
      id: item.id,
      owner: item.owner,
      kind: item.kind,
      revision,
      json: JSON.stringify(item.data),
      collectionId: item.collectionId,
    });
    const inCollection =
      spaceOf(item.owner) !== null && item.collectionId ? { collectionId: item.collectionId } : {};
    writes.push({
      expectedRevision: item.revision,
      item: {
        id: item.id,
        owner: item.owner,
        kind: item.kind,
        format: 'kem1',
        revision,
        keyVersion: sealed.keyVersion,
        ciphertext: encodeB64(sealed.ciphertext),
        itemKey: encodeB64(sealed.itemKey),
        deleted: false,
        ...inCollection,
      },
      saved: {
        id: item.id,
        owner: item.owner,
        kind: item.kind,
        format: 'kem1',
        revision,
        keyVersion: sealed.keyVersion,
        ...inCollection,
        data: item.data,
        sizes: { ciphertext: sealed.ciphertext.length, itemKey: sealed.itemKey.length },
      },
    });
  }
  for (const batch of inBatches(writes.map((write) => [write]), (write) => writeBytes(write.saved.data))) {
    await deps.api.putBatch({
      writes: batch.map(({ expectedRevision, item }) => ({ expectedRevision, item })),
    });
    if (store.epoch !== epoch) return;
    for (const { saved } of batch) {
      store.items.set(saved.id, saved);
      store.held.delete(saved.id);
    }
  }
}

/**
 * A deletion that came without a signature, held aside. The item stays here as it was, and every
 * edit of it would be refused, so the person settles it.
 */
export interface UnsignedDeletion {
  dto: ItemDto;
  /** The item as this browser has it; null where it has none. */
  item: VaultItem | null;
}

export function findDeletions(store: VaultStore): UnsignedDeletion[] {
  const out: UnsignedDeletion[] = [];
  for (const { dto, verdict } of store.held.values()) {
    if (verdict !== 'unsigned' || !dto.deleted) continue;
    const item = store.items.get(dto.id);
    out.push({ dto, item: item?.owner === dto.owner && item.data !== null ? item : null });
  }
  return out;
}

/** Writes the item once more above the deletion, so it stays. */
export async function keepDeleted(
  deps: Pick<VaultDeps, 'api' | 'crypto'>,
  store: VaultStore,
  { dto, item }: UnsignedDeletion,
): Promise<void> {
  if (!item) return;
  const epoch = store.epoch;
  const revision = dto.revision + 1;
  const sealed = await sealFor(deps.crypto, {
    id: item.id,
    owner: item.owner,
    kind: item.kind,
    revision,
    json: JSON.stringify(item.data),
    collectionId: item.collectionId,
  });
  const inCollection = spaceOf(item.owner) !== null && item.collectionId ? { collectionId: item.collectionId } : {};
  await deps.api.putItem(
    {
      id: item.id,
      owner: item.owner,
      kind: item.kind,
      format: 'kem1',
      revision,
      keyVersion: sealed.keyVersion,
      ciphertext: encodeB64(sealed.ciphertext),
      itemKey: encodeB64(sealed.itemKey),
      deleted: false,
      ...inCollection,
    },
    { ifMatch: dto.revision },
  );
  if (store.epoch !== epoch) return;
  store.items.set(item.id, { ...item, revision, keyVersion: sealed.keyVersion, unsigned: false });
  store.held.delete(item.id);
}

/** Deletes it for good, signed, which every app takes. */
export async function confirmDeletion(
  deps: Pick<VaultDeps, 'api'>,
  store: VaultStore,
  { dto, item }: UnsignedDeletion,
): Promise<void> {
  const epoch = store.epoch;
  const collectionId = item?.collectionId ?? dto.collectionId;
  await deps.api.putItem(
    tombstone({
      id: dto.id,
      owner: dto.owner,
      kind: item?.kind ?? dto.kind,
      revision: dto.revision,
      keyVersion: item?.keyVersion ?? dto.keyVersion ?? 1,
      ...(collectionId ? { collectionId } : {}),
      data: null,
      sizes: { ciphertext: 0, itemKey: 0 },
    }),
    { ifMatch: dto.revision },
  );
  if (store.epoch !== epoch) return;
  store.items.delete(dto.id);
  store.held.delete(dto.id);
}

export interface HeldFound extends UnsignedDeletion {
  /** This browser accepted a signed copy of the item before, whether or not it still has it. */
  seen: boolean;
  /** The server itself says it holds it back. */
  flagged: boolean;
  /** Under a key version the chain read here hasn't reached: it is judged again at the next sync. */
  ahead: boolean;
}

/**
 * The items a space's server holds back, or its keys refuse (vault.ts), each with the copy accepted
 * before, null where this browser has none open (after a reload, say). Settled by the person:
 * `keepHeld` or `confirmDeletion`.
 */
export function findHeld(store: VaultStore): HeldFound[] {
  const out: HeldFound[] = [];
  for (const { dto, verdict, ahead } of store.held.values()) {
    if (verdict !== 'held') continue;
    const item = store.items.get(dto.id);
    const floored = store.floors.get(dto.owner)?.get(dto.id);
    out.push({
      dto,
      item: item?.owner === dto.owner && item.data !== null ? item : null,
      seen: floored !== undefined && !floored.placeOnly && !floored.deleted,
      flagged: (dto as ServedItemDto).held === true,
      ahead: ahead === true,
    });
  }
  return out;
}

/** Writes the accepted copy once more above the held revision, under the current key: that releases it. */
export async function keepHeld(
  deps: Pick<VaultDeps, 'api' | 'crypto'>,
  store: VaultStore,
  { dto, item }: UnsignedDeletion,
): Promise<void> {
  if (!item) return;
  await keepUnlisted(deps, store, [{ ...item, revision: dto.revision }]);
}

/** The older copies of items deleted for good that are held aside (vault.ts), to settle. */
export async function findOldCopies(
  deps: Pick<VaultDeps, 'crypto' | 'ensureSpaceKeys'>,
  store: VaultStore,
): Promise<UnsignedDeletion[]> {
  const epoch = store.epoch;
  const out: UnsignedDeletion[] = [];
  for (const { dto, oldCopy } of [...store.held.values()]) {
    if (!oldCopy) continue;
    const item = await openDto(deps.crypto, dto, deps.ensureSpaceKeys).catch(() => null);
    out.push({ dto, item: item?.data ? item : null });
  }
  return store.epoch === epoch ? out : [];
}

/** Keeps an older copy: written again now, so that every device takes it for the write it is. */
export async function keepOldCopy(deps: VaultDeps, store: VaultStore, { item }: UnsignedDeletion): Promise<void> {
  if (!item) return;
  const updatedAt = (deps.now?.() ?? new Date()).getTime();
  await keepUnlisted(deps, store, [{ ...item, data: { ...item.data, updatedAt } }]);
  // The deletion the floor remembers is above this revision, and no longer what stands.
  await forgetFloor(deps, store, item.owner, item.id);
}
