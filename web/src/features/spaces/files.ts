// The files a space counts against its quota that its items don't name. The server can't tell,
// as the names are inside the sealed items: only a browser that opens the item can. Removing one
// can't be undone, so whenever this browser may be behind, nothing is offered.
import type { SpaceFileDto } from '@/api/files';
import { type VaultItem, type VaultStore, spaceOf } from '@/features/vault/vault';
import type { ManifestWarning } from '@/manifest/keeper';

/**
 * How old a file has to be. Its upload may be slow, and the save that names it may come from a
 * device that was offline or that this browser has not read yet: a day covers those, where an hour
 * would not.
 */
const SETTLED_AFTER_MS = 24 * 60 * 60 * 1000;

/** What this browser holds, as the judgement needs it. */
export interface SpaceCopy {
  /** A sync of the vault has finished, and the last one did not fail. */
  synced: boolean;
  store: Pick<VaultStore, 'items' | 'held' | 'unopened' | 'beforeFullSync'>;
  warning: Pick<ManifestWarning, 'manifests' | 'items' | 'leftOut'>;
  /** What a restore of the server has still to send back from this browser (vault/restore.ts). */
  unsent: ReadonlyArray<{ owner: string }>;
  /** A restore of the space brought a removed member back, and that is not settled. */
  writesHeld: boolean;
}

/**
 * Whether this browser's copy of a space is whole and current: nothing held aside, nothing that
 * doesn't open, nothing the server has lost since a restore, and no finding of its signed list.
 */
export function isWholeCopy(spaceId: string, copy: SpaceCopy): boolean {
  const { store, warning } = copy;
  const owner = `space:${spaceId}`;
  if (!copy.synced || copy.writesHeld) return false;
  if (copy.unsent.some((item) => item.owner === owner)) return false;
  if ([...store.held.values()].some(({ dto }) => dto.owner === owner)) return false;
  if ([...store.unopened.values()].some((dto) => dto.owner === owner)) return false;
  for (const item of store.items.values()) if (item.owner === owner && !item.data) return false;
  for (const had of store.beforeFullSync.values()) {
    if (had.owner === owner && (store.items.get(had.id)?.revision ?? 0) < had.revision) return false;
  }
  return ![...warning.manifests, ...warning.items, ...(warning.leftOut ?? [])].some((found) => found.owner === owner);
}

/**
 * The files that no item names: those of an item of the space which doesn't list them, a day or
 * more old. A file of an item this browser can't see is left out, as it can't be judged, and so is
 * every file while the copy of the space is not whole.
 */
export function unnamedFiles(
  spaceId: string,
  files: readonly SpaceFileDto[],
  copy: SpaceCopy,
  now: number,
): Array<{ file: SpaceFileDto; item: VaultItem }> {
  if (!isWholeCopy(spaceId, copy)) return [];
  const candidates: Array<{ file: SpaceFileDto; item: VaultItem }> = [];
  for (const file of files) {
    const holder = copy.store.items.get(file.itemId);
    if (!holder?.data || spaceOf(holder.owner) !== spaceId) continue;
    const started = file.createdAt ? Date.parse(file.createdAt) : Number.NaN;
    if (now - started >= SETTLED_AFTER_MS) candidates.push({ file, item: holder });
  }
  // The vault is turned into text only where there is a file to judge.
  if (candidates.length === 0) return [];
  // Anywhere in any item, not only where this app looks for a file: another app may name one in a
  // member of its own, and a file too many is better than one lost.
  const named = [...copy.store.items.values(), ...copy.store.beforeFullSync.values()]
    .map((item) => JSON.stringify(item.data))
    .join('\n')
    .toLowerCase();
  return candidates.filter(({ file }) => !named.includes(file.fileId.toLowerCase()));
}

export interface RemoveDeps {
  /** Reads the vault and the space's signed list again; false, or it throws, when that failed. */
  readAgain(): Promise<boolean>;
  listFiles(): Promise<readonly SpaceFileDto[]>;
  copy(): SpaceCopy;
  remove(itemId: string, fileId: string): Promise<unknown>;
  now(): number;
}

/**
 * Removes a file only if, read again just now, no item names it still. `unread`: the space could
 * not be read; `kept`: the file is no longer known to be unused.
 */
export async function removeUnnamed(
  deps: RemoveDeps,
  spaceId: string,
  fileId: string,
): Promise<'removed' | 'unread' | 'kept'> {
  if (!(await deps.readAgain())) return 'unread';
  const files = await deps.listFiles();
  const found = unnamedFiles(spaceId, files, deps.copy(), deps.now()).find(({ file }) => file.fileId === fileId);
  if (!found) return 'kept';
  await deps.remove(found.file.itemId, found.file.fileId);
  return 'removed';
}
