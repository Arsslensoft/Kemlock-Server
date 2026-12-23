import type { VaultItem } from './vault';

/**
 * Items keep `pinned`, and a File item `favorite` (members.ts writes them). Either is read, since
 * earlier web vaults and imports wrote `favorite` on other kinds too.
 */
export function isFavorite(item: VaultItem): boolean {
  return item.data?.favorite === true || item.data?.pinned === true;
}
