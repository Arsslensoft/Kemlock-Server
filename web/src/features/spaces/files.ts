// The files a space counts against its quota that its items don't name. The server can't tell,
// as the names are inside the sealed items: only a browser that opens the item can.
import type { SpaceFileDto } from '@/api/files';
import { serverFileIds } from '@/features/vault/fileCopy';
import type { VaultItem } from '@/features/vault/vault';

/** A younger file may belong to a save that is still under way. */
const SETTLED_AFTER_MS = 60 * 60 * 1000;

/**
 * The files that no item names: those of an item this browser has opened which doesn't list them,
 * an hour or more old. A file of an item it can't see or open is left out, as it can't be judged.
 */
export function unnamedFiles(
  files: readonly SpaceFileDto[],
  item: (id: string) => VaultItem | undefined,
  now: number,
): Array<{ file: SpaceFileDto; item: VaultItem }> {
  const out: Array<{ file: SpaceFileDto; item: VaultItem }> = [];
  for (const file of files) {
    const holder = item(file.itemId);
    if (!holder?.data) continue;
    const started = file.createdAt ? Date.parse(file.createdAt) : Number.NaN;
    if (!(now - started >= SETTLED_AFTER_MS)) continue;
    if (!serverFileIds(holder.data).includes(file.fileId)) out.push({ file, item: holder });
  }
  return out;
}
