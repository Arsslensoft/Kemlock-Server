// Restoring a Klavidor export: its `kemlock` member holds every item as the vault stores it, so the
// items are taken as they are rather than through the Bitwarden part of the file, which has no
// place for much of what they hold. Each gets a new id, and what names another item of the export
// is renamed with it. An export holds no file bytes, so attachments and File items' files can't
// come back; they are named.
import { isHiddenKind } from '@/features/vault/kinds';
import type { ItemData } from '@/features/vault/vault';
import type { KemlockEntry } from './contract';
import type { LeftOut, NewItem } from './toItems';

/** Markers the apps keep about spaces: they belong to the account that wrote them. */
const INTERNAL_KINDS = ['space-anchors', 'space-bridge', 'space-bridge-closed'];

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function text(value: unknown): string {
  return typeof value === 'string' ? value : '';
}

/** `value` with every string that is an old id replaced by its new one. */
export function renamed(value: unknown, ids: ReadonlyMap<string, string>): unknown {
  if (typeof value === 'string') return ids.get(value.toLowerCase()) ?? value;
  if (Array.isArray(value)) return value.map((entry) => renamed(entry, ids));
  if (!isObject(value)) return value;
  return Object.fromEntries(Object.entries(value).map(([key, entry]) => [key, renamed(entry, ids)]));
}

export function restoreItems(entries: KemlockEntry[], newId: () => string): { items: NewItem[]; left: LeftOut[] } {
  const left: LeftOut[] = [];
  const kept: Array<{ id: string; kind: string; data: Record<string, unknown>; origin: string }> = [];
  const ids = new Map<string, string>();
  for (const entry of entries) {
    if (isHiddenKind(entry.kind) || INTERNAL_KINDS.includes(entry.kind)) continue;
    if (!isObject(entry.data)) {
      left.push({ name: entry.id, reason: 'malformed' });
      continue;
    }
    const id = newId();
    // Its item's id, and an older one an entry may name itself by, which others link to. A short
    // one could be any text of another item, so only a long one is followed.
    for (const old of [entry.id, text(entry.data['id'])]) if (old.length >= 16) ids.set(old.toLowerCase(), id);
    kept.push({ id, kind: entry.kind, data: entry.data, origin: entry.id });
  }

  const items = kept.map(({ id, kind, data: source, origin }): NewItem => {
    const data = renamed(source, ids) as ItemData;
    data['id'] = id;
    delete data['spaceId'];
    delete data['collectionId'];
    const name = text(data['name']) || text(data['title']) || text(data['issuer']) || kind;
    const attachments = data['attachments'];
    if (Array.isArray(attachments)) {
      for (const file of attachments) {
        left.push({ name: `${name}: ${text(isObject(file) ? file['name'] : undefined)}`, reason: 'file' });
      }
      delete data['attachments'];
    }
    if (kind !== 'file') return { id, kind, data, origin };
    // A File item without its file is a note that says which file it was.
    const file = isObject(data['file']) ? text(data['file']['name']) : '';
    left.push({ name: file || name, reason: 'file' });
    const { file: _file, notes, favorite, ...rest } = data;
    return {
      id,
      kind: 'note',
      origin,
      data: {
        ...rest,
        title: name,
        name,
        text: [text(notes), file].filter((part) => part !== '').join('\n\n'),
        ...(favorite === true ? { pinned: true } : {}),
      },
    };
  });
  return { items, left };
}
