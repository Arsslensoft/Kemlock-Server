// The item members that clients have spelled two ways (docs/crypto.md, "Item bodies"). Every
// writer uses one name; a reader takes the other when the first is missing, so what an older web
// vault or an import wrote still shows, and saving the item moves it over.
import type { ItemData } from './vault';

function text(data: ItemData | null | undefined, key: string): string {
  const value = data?.[key];
  return typeof value === 'string' ? value : '';
}

/** The member an item's note is kept in, and the other spelling: `note`, but `notes` on a File item. */
function noteKeys(kind: string): [own: string, other: string] {
  return kind === 'file' ? ['notes', 'note'] : ['note', 'notes'];
}

/** The note of an item, from either spelling; empty when it has none. */
export function itemNote(kind: string, data: ItemData | null | undefined): string {
  const [own, other] = noteKeys(kind);
  return text(data, own) || text(data, other);
}

/** The fields that write an item's note: its own member, with the other spelling removed. */
export function noteMembers(kind: string, note: string | undefined): ItemData {
  const [own, other] = noteKeys(kind);
  return { [own]: note === '' ? undefined : note, [other]: undefined };
}

/**
 * The fields that write an item's favourite mark: `pinned`, but `favorite` on a File item, with the
 * other removed, so unticking the box takes the mark off whoever set it. `isFavorite` reads both.
 */
export function pinMembers(kind: string, on: boolean): ItemData {
  const [own, other] = kind === 'file' ? ['favorite', 'pinned'] : ['pinned', 'favorite'];
  return { [own]: on ? true : undefined, [other]: undefined };
}
