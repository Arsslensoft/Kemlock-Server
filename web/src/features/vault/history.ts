// The earlier versions of an item, kept in its own encrypted body under `history`: the format is shared
// with the apps (kemlock-core docs/item-history.md, and lib/models/item_history.dart, which this follows).
// This web vault records a version of what the person changes and shows none. Without that record, an app
// that syncs the edit takes it for one made on two devices at once and says so.
import type { ItemData } from './vault';

/** The most earlier versions an item keeps, and the most bytes (UTF-8 JSON) they take in all. */
export const HISTORY_KEPT = 5;
export const HISTORY_MAX_BYTES = 64 * 1024;

const KINDS = new Set(['login', 'note', 'card', 'identity', 'contact', 'file']);

/** Keys about the item and not its content. A note's `attachments` are in no version either. */
const OUTSIDE = new Set([
  'id',
  'spaceId',
  'addedAt',
  'updatedAt',
  'history',
  'previousPasswords',
  // An old import's names for its previous passwords and passkeys, which import/repairImported.ts moves:
  // a version would keep their secrets behind.
  'passwordHistory',
  'passkeys',
  'trashedAt',
  'pinned',
  'favorite',
  'tags',
  'links',
  'passwordChangedAt',
  'healthIgnore',
  'codeWarning',
  'source',
  'attachments',
]);

/** What a version keeps of a File item's `file`: never its id or key. */
const FILE_FACTS = ['name', 'size', 'type'];

type Json = Record<string, unknown>;

const isObject = (value: unknown): value is Json =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

/** The content of a body: what a version holds, and what decides whether a save made a new one. */
export function contentOf(body: ItemData): Json {
  const out: Json = {};
  for (const [key, value] of Object.entries(body)) {
    if (OUTSIDE.has(key) || value === undefined) continue;
    out[key] =
      key === 'file' && isObject(value)
        ? Object.fromEntries(FILE_FACTS.filter((fact) => fact in value).map((fact) => [fact, value[fact]]))
        : value;
  }
  return out;
}

/** A value as JSON text that doesn't depend on the order of its keys. */
function canonical(value: unknown): string {
  return (
    JSON.stringify(value, (_key, inner: unknown) =>
      isObject(inner) ? Object.fromEntries(Object.entries(inner).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))) : inner,
    ) ?? ''
  );
}

const same = (a: unknown, b: unknown) => canonical(a) === canonical(b);

/** When a version was saved, in epoch ms: `at` is an ISO time, or epoch ms from another writer. */
function timeOf(version: Json): number {
  const at = version['at'];
  const time = typeof at === 'string' ? Date.parse(at) : typeof at === 'number' ? at : 0;
  return Number.isFinite(time) ? time : 0;
}

/** An item's own change time, or `fallback` for one that has none a date can hold. */
function changedAt(body: ItemData, fallback: number): number {
  for (const key of ['updatedAt', 'addedAt']) {
    const time = body[key];
    if (typeof time === 'number' && time > 0 && time <= 8.64e15) return time;
  }
  return fallback;
}

/**
 * `next`, the body a save writes, with the content `old` had among its versions when the save changed the
 * content. Unchanged for a kind that keeps no history, for a save that sets `history` itself, for a change
 * to what is outside the content (a pin, a tag, the Trash), and for content the newest version already holds.
 */
export function keepingChange(kind: string, next: ItemData, old: ItemData, now: number): ItemData {
  if (!KINDS.has(kind) || !same(next['history'], old['history'])) return next;
  const was = contentOf(old);
  if (same(was, contentOf(next))) return next;
  const versions = Array.isArray(old['history']) ? old['history'].filter(isObject) : [];
  const newest = versions[0];
  if (newest && newest['conflict'] !== true && same(newest['data'], was)) return next;
  const kept = [{ at: new Date(changedAt(old, now)).toISOString(), data: was }, ...versions]
    .sort((a, b) => timeOf(b) - timeOf(a))
    .slice(0, HISTORY_KEPT);
  while (kept.length > 0 && new TextEncoder().encode(JSON.stringify(kept)).length > HISTORY_MAX_BYTES) kept.pop();
  const { history: _before, ...body } = next;
  return kept.length > 0 ? { ...body, history: kept } : body;
}
