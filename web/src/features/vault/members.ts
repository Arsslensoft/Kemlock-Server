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

/**
 * The note of an item; empty when it has none. An item can hold both spellings with different texts
 * (an app's `note` beside the `notes` an earlier web vault or an import wrote): they are joined as
 * core's `readNote` does, so neither is hidden, and saving does not drop one.
 */
export function itemNote(kind: string, data: ItemData | null | undefined): string {
  const [own, other] = noteKeys(kind);
  const note = text(data, own);
  const more = text(data, other);
  if (more === '') return note;
  if (note === '') return more;
  return note.includes(more) ? note : `${note}\n\n${more}`;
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

/** A password a login had before, and when it was replaced (epoch ms): core's `PreviousPassword`. */
export interface PreviousPassword {
  password: string;
  until: number;
  [key: string]: unknown;
}

/** The most a login keeps, newest first. */
export const PREVIOUS_PASSWORDS_KEPT = 5;

function records(value: unknown): Array<Record<string, unknown> & { password: string }> {
  if (!Array.isArray(value)) return [];
  return value.filter(
    (entry): entry is Record<string, unknown> & { password: string } =>
      typeof entry === 'object' && entry !== null && typeof (entry as { password?: unknown }).password === 'string',
  );
}

/**
 * A login's earlier passwords, newest first: `previousPasswords`, with those an import or a merge of
 * an earlier web vault left in `passwordHistory` (dated as ISO text) converted.
 */
export function previousPasswordsOf(data: ItemData | null | undefined): PreviousPassword[] {
  const held = records(data?.['previousPasswords']).map((entry) => ({
    ...entry,
    until: typeof entry['until'] === 'number' ? entry['until'] : 0,
  }));
  // Dated as core reads them: `until`, else `replacedAt`, else `lastUsedDate`; ISO text or ms.
  const older = records(data?.['passwordHistory']).map((entry) => {
    const time = entry['until'] ?? entry['replacedAt'] ?? entry['lastUsedDate'];
    const at = typeof time === 'string' ? Date.parse(time) : typeof time === 'number' ? time : Number.NaN;
    return { password: entry.password, until: Number.isNaN(at) ? 0 : at };
  });
  const seen = new Set<string>();
  return [...held, ...older]
    .sort((a, b) => b.until - a.until)
    .filter((entry) => {
      if (entry.password === '' || seen.has(entry.password)) return false;
      seen.add(entry.password);
      return true;
    });
}

/**
 * The fields that keep a login's earlier passwords when its password goes from `old` to `next` at
 * `at`, as core's `Login.withPassword` does: the one replaced joins them, the new one leaves them.
 * `passwordHistory` is converted on the way. Nothing when there is nothing to change.
 */
export function previousPasswordFields(
  data: ItemData | null | undefined,
  old: string,
  next: string,
  at: number,
): ItemData {
  const legacy = data?.['passwordHistory'] !== undefined;
  if (old === next && !legacy) return {};
  let list = previousPasswordsOf(data);
  if (old !== next) {
    list = list.filter((entry) => entry.password !== next);
    if (old !== '' && !list.some((entry) => entry.password === old)) list.unshift({ password: old, until: at });
  }
  if (list.length === 0 && !legacy && data?.['previousPasswords'] === undefined) return {};
  return {
    previousPasswords: list.length > 0 ? list.slice(0, PREVIOUS_PASSWORDS_KEPT) : undefined,
    ...(legacy ? { passwordHistory: undefined } : {}),
  };
}

/** An item's tags, as the apps keep them. The web vault shows them and writes none. */
export function tagsOf(data: ItemData | null | undefined): string[] {
  const tags = data?.['tags'];
  if (!Array.isArray(tags)) return [];
  return [...new Set(tags.filter((tag): tag is string => typeof tag === 'string' && tag.trim() !== ''))];
}
