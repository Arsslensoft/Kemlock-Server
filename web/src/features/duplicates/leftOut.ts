// What a merge leaves only on the copies that go to the Trash when the item that stays is in a
// space and they are not: the merge does not put it there, where the space's members would read it,
// and the preview says so before the person merges (kemlock-core `MergeLeftOut`). Pure.
import { itemNote, previousPasswordsOf } from '@/features/vault/members';
import type { ItemData, VaultItem } from '@/features/vault/vault';
import { readWebsites } from '@/features/vault/websites';
import { CONFLICT_FIELDS, lacks, stable } from './mergeFill';
import { normaliseDocumentNumber } from './normalise';

export type LeftOutKind =
  | 'details'
  | 'tags'
  | 'websites'
  | 'attachments'
  | 'documents'
  | 'passwords'
  | 'backupCodes'
  | 'passkeys'
  | 'customFields';

/** How many of each kind; only the kinds with at least one. */
export type LeftOut = Partial<Record<LeftOutKind, number>>;

/** Members counted as a kind of their own, or that only say what and where an item is. */
const NOT_DETAILS = new Set([
  'id',
  'name',
  'note',
  'notes',
  'text',
  'folder',
  'trashedAt',
  'updatedAt',
  'addedAt',
  'tags',
  'links',
  'fields',
  'favorite',
  'pinned',
  'password',
  'passwordHistory',
  'previousPasswords',
  'passwordChangedAt',
  'healthIgnore',
  'passkeys',
  'uris',
  'websites',
  'urls',
  'attachments',
  'codes',
  'documents',
]);

const list = (data: ItemData | null | undefined, member: string): unknown[] => {
  const value = data?.[member];
  return Array.isArray(value) ? value : [];
};

const member = (entry: unknown, key: string): string => {
  const value = entry && typeof entry === 'object' ? (entry as Record<string, unknown>)[key] : undefined;
  return typeof value === 'string' ? value : '';
};

/** What `elsewhere` hold that the kept item, with `fields` written to it, does not. */
export function leftOutOf(kept: VaultItem, fields: ItemData, elsewhere: readonly VaultItem[]): LeftOut {
  if (elsewhere.length === 0) return {};
  const result: ItemData = { ...(kept.data ?? {}), ...fields };
  const shown = new Set(CONFLICT_FIELDS[kept.kind] ?? []);
  const out: LeftOut = {};
  /** The distinct entries `of` finds in the copies that the result lacks. */
  const count = (kind: LeftOutKind, of: (data: ItemData | null) => string[]) => {
    const there = new Set(of(result));
    const lost = new Set(elsewhere.flatMap((item) => of(item.data)).filter((entry) => entry !== '' && !there.has(entry)));
    if (lost.size > 0) out[kind] = lost.size;
  };

  const details = new Set<string>();
  for (const item of elsewhere) {
    for (const [key, value] of Object.entries(item.data ?? {})) {
      if (NOT_DETAILS.has(key) || (kept.kind === 'note' && key === 'title') || lacks(value)) continue;
      // Earlier versions are always the copy's own; a field shown as a choice was the person's pick.
      const left = key === 'history' ? stable(result[key]) !== stable(value) : lacks(result[key]) && !shown.has(key);
      if (left) details.add(key);
    }
    const note = itemNote(item.kind, item.data);
    if (note !== '' && note !== itemNote(kept.kind, result)) details.add('note');
  }
  if (details.size > 0) out.details = details.size;

  count('tags', (data) => list(data, 'tags').map((tag) => stable(tag)));
  count('websites', (data) => readWebsites(data).map((rule) => rule.uri.trim().toLowerCase()));
  count('attachments', (data) => list(data, 'attachments').map(stable));
  count('documents', (data) =>
    list(data, 'documents').map((doc) => normaliseDocumentNumber(member(doc, 'number')) || stable(doc)),
  );
  count('passwords', (data) => {
    const current = typeof data?.['password'] === 'string' ? data['password'] : '';
    return [current, ...previousPasswordsOf(data).map((entry) => entry.password)];
  });
  count('backupCodes', (data) =>
    list(data, 'codes').map((entry) => (typeof entry === 'string' ? entry : member(entry, 'code')).trim()),
  );
  count('passkeys', (data) => list(data, 'passkeys').map((entry) => member(entry, 'credentialId') || stable(entry)));
  count('customFields', (data) => list(data, 'fields').map((field) => member(field, 'adminField') || stable(field)));
  return out;
}
