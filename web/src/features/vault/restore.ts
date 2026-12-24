// What becomes of what this page holds that a restored server may lack (docs/crypto.md, "Sync
// cursor"). One rule: it is put by, sealed in the browser (restoreOutbox.ts), before the page lets
// go of anything, for every owner; an owner's entries are sent only once the person has said its
// server was restored, and each goes only when the server has it. No React in here.
import { ApiError, NetworkError, SessionRenewedError, isApiError } from '@/api/errors';
import type { ItemDto } from '@/api/types';
import { type ReportSettings, SETTINGS_KIND, mergeSettings, readSettings, settingsBody } from '@/features/reports/settings';
import { DELETED_RETENTION_MS, type DeletedRecord } from '@/manifest/compare';
import type { ManifestEntry } from '@/manifest/format';
import { encodeB64 } from '@/lib/b64url';
import { NotStored, SpaceWritesHeldError } from '@/lib/errors';
import { isHiddenKind } from './kinds';
import type { OutboxStore, RestoreState, Unsent } from './restoreOutbox';
import {
  type ItemData,
  type VaultDeps,
  type VaultItem,
  type VaultStore,
  deleteForGood,
  itemName,
  newestOf,
  openDto,
  pinFloor,
  saveItem,
  sealFor,
  spaceOf,
} from './vault';

/** More deletions than this made again at once are asked about first. */
export const MANY_DELETIONS = 20;

export interface RestoreResult {
  sent: number;
  /** What is still to be sent, or to be decided by the person. */
  left: Unsent[];
  /** The names of items the restored server brought back and that were deleted again. */
  deletedAgain: string[];
  /** Spaces left alone: their history is not checked, or a removed member is back. */
  waiting?: string[];
}

let notStored = false;
const watchers = new Set<() => void>();

/** Whether what was last put by is held by this page only, for the screens to say so. */
export const restoreStorage = {
  failed: (): boolean => notStored,
  set(value: boolean): void {
    if (value === notStored) return;
    notStored = value;
    for (const watcher of watchers) watcher();
  },
  subscribe(watcher: () => void): () => void {
    watchers.add(watcher);
    return () => watchers.delete(watcher);
  },
};

let offered: Unsent[] = [];
const offeredWatchers = new Set<() => void>();

/**
 * What is put by and the server, its list good, lacks or has older, of owners not said to be
 * restored: after a restore accepted on another device, or a server that only asked for everything
 * again. It is shown by name and asked about.
 */
export const restoreOffered = {
  get: (): Unsent[] => offered,
  set(entries: Unsent[]): void {
    if (entries.length === 0 && offered.length === 0) return;
    offered = entries;
    for (const watcher of offeredWatchers) watcher();
  },
  subscribe(watcher: () => void): () => void {
    offeredWatchers.add(watcher);
    return () => offeredWatchers.delete(watcher);
  },
};

export interface RestoreEnv {
  account: string;
  deps: VaultDeps;
  store: VaultStore;
  outbox: OutboxStore;
  /**
   * Takes what the server serves of `owner` as the base; returns the ids seen deleted, each with
   * its tombstone's revision and when it was seen (`ManifestKeeper.acceptServed`).
   */
  accept(owner: string): Promise<DeletedRecord>;
  /**
   * Forgets what the page holds and reads everything again, with `owners` marked as restoring
   * (`VaultStore.restoring`).
   */
  readAgain(owners: string[]): Promise<void>;
  /** False for a space whose history isn't checked, or that a removed member is back in. */
  ready(owner: string): Promise<boolean>;
  /** Stops holding these items to their deletions: they are made again from what is put by. */
  forget(owner: string, ids: string[]): Promise<void>;
  /**
   * The entries of `owner`'s signed list as the server holds it now; null where it is refused, so
   * that nothing says what it names. Throws when the server can't be reached. Left out where there
   * are no lists.
   */
  list?(owner: string): Promise<readonly ManifestEntry[] | null>;
  /** Signs and stores the list of `owner` now, with what was just written. */
  publish?(owner: string): Promise<unknown>;
}

type Kept = Pick<RestoreEnv, 'account' | 'outbox'>;

const keyOf = (entry: Pick<Unsent, 'owner' | 'id'>) => `${entry.owner}|${entry.id}`;
/** Tells one entry from another, across loads of what is put by. */
const signatureOf = (entry: Unsent) =>
  JSON.stringify([entry.owner, entry.id, entry.revision, Boolean(entry.deleted), entry.collectionId ?? null, entry.data]);

/** Whether two bodies say the same, whatever the order of their members. */
function same(a: unknown, b: unknown): boolean {
  if (a === b) return true;
  if (typeof a !== 'object' || typeof b !== 'object' || a === null || b === null) return false;
  if (Array.isArray(a) !== Array.isArray(b)) return false;
  const left = a as Record<string, unknown>;
  const right = b as Record<string, unknown>;
  const keys = new Set([...Object.keys(left), ...Object.keys(right)]);
  return [...keys].every((key) => same(left[key], right[key]));
}

function toUnsent(item: VaultItem): Unsent | null {
  if (item.data === null) return null;
  return {
    id: item.id,
    owner: item.owner,
    kind: item.kind,
    revision: item.revision,
    ...(item.collectionId ? { collectionId: item.collectionId } : {}),
    data: item.data,
    putAt: Date.now(),
  };
}

/**
 * `items` and `added`, one entry for each content of an item, at its highest revision. A copy no
 * newer than a deletion still to be made again is what the restore brought back: put by, it would
 * be written again right after that deletion.
 */
function withEntries(items: Unsent[], added: Unsent[]): Unsent[] {
  const out = [...items];
  const deletedAt = new Map(items.filter((entry) => entry.deleted).map((entry) => [keyOf(entry), entry.revision]));
  const places = new Map<string, number[]>();
  const note = (entry: Unsent, at: number) => places.set(keyOf(entry), [...(places.get(keyOf(entry)) ?? []), at]);
  out.forEach(note);
  for (const entry of added) {
    if (entry.revision <= (deletedAt.get(keyOf(entry)) ?? 0)) continue;
    const at = (places.get(keyOf(entry)) ?? []).find((index) => {
      const have = out[index] as Unsent;
      return !have.deleted && have.collectionId === entry.collectionId && same(have.data, entry.data);
    });
    if (at === undefined) {
      note(entry, out.length);
      out.push(entry);
      continue;
    }
    const have = out[at] as Unsent;
    if (have.revision < entry.revision) out[at] = { ...have, revision: entry.revision };
  }
  return out;
}

/** `items` with the deletions to make again, each in place of the writes it came after. */
function withDeletions(items: Unsent[], deletions: Unsent[]): Unsent[] {
  const written = new Map<string, number>();
  for (const entry of items) {
    if (!entry.deleted) written.set(keyOf(entry), Math.max(written.get(keyOf(entry)) ?? 0, entry.revision));
  }
  // Written above the deletion, the item was made again since: that is no deletion to repeat.
  const gone = deletions.filter((deletion) => (written.get(keyOf(deletion)) ?? 0) <= deletion.revision);
  const replaced = new Set(gone.map(keyOf));
  return [...items.filter((entry) => !replaced.has(keyOf(entry))), ...gone];
}

/**
 * `entries` without the copies older than one already put by of the same item: what a restored
 * server serves is not what the person had.
 */
function notOlder(entries: Unsent[], kept: Unsent[]): Unsent[] {
  const newest = new Map<string, number>();
  for (const entry of kept) {
    if (!entry.deleted) newest.set(keyOf(entry), Math.max(newest.get(keyOf(entry)) ?? 0, entry.revision));
  }
  return entries.filter((entry) => entry.revision >= (newest.get(keyOf(entry)) ?? 0));
}

/**
 * `kept` with what the page holds of the owners `of` names. What it held before it read everything
 * again is the person's whatever its revision: after a second restore the newer copy can be the
 * lower one. Of what it shows now, only what is not older than a copy kept.
 */
function withHeld(kept: Unsent[], store: VaultStore, of: (owner: string) => boolean = () => true): Unsent[] {
  const entries = (items: Iterable<VaultItem>): Unsent[] =>
    newestOf([...items].filter((item) => of(item.owner)))
      .map(toUnsent)
      .filter((entry): entry is Unsent => entry !== null);
  const had = withEntries(kept, entries(store.beforeFullSync.values()));
  return withEntries(had, notOlder(entries(store.items.values()), had));
}

/**
 * Puts `items` by, before the page lets go of them. False when only this page holds them then; it
 * never throws, as what calls it can't be stopped.
 */
export async function putBy(env: Kept, items: VaultItem[]): Promise<boolean> {
  const entries = items.map(toUnsent).filter((entry): entry is Unsent => entry !== null);
  // Nothing to add: what is put by is where the last write left it.
  if (entries.length === 0) return !notStored;
  const durable = await env.outbox
    .update(env.account, (state) => ({ ...state, items: withEntries(state.items, entries) }))
    .catch(() => false);
  restoreStorage.set(!durable);
  return durable;
}

/**
 * The person said the server of `owners` was restored. What the page holds of every owner is put by
 * first, then the server's copy of these is read as the base and what is newer here is sent back.
 * Nothing irreversible is done for a space that isn't ready, and nothing at all when what is put by
 * can't be stored, unless `unstored` says to go on with this page holding it.
 */
export async function restore(env: RestoreEnv, owners: string[], options: { unstored?: boolean } = {}): Promise<RestoreResult> {
  const ready: string[] = [];
  const waiting: string[] = [];
  for (const owner of owners) ((await env.ready(owner).catch(() => false)) ? ready : waiting).push(owner);
  // Throws when it can't be sealed: then nothing is let go of.
  const durable = await env.outbox.update(env.account, (state) => ({
    ...state,
    items: withHeld(state.items, env.store),
  }));
  restoreStorage.set(!durable);
  if (!durable && !options.unstored) throw new NotStored();
  if (ready.length === 0) return { sent: 0, left: [], deletedAgain: [], waiting };
  const deletions: Unsent[] = [];
  for (const owner of ready) {
    for (const [id, { revision, seenAt }] of Object.entries(await env.accept(owner))) {
      deletions.push({ id, owner, kind: '', revision, seenAt, data: {}, deleted: true });
    }
  }
  await env.outbox.update(env.account, (state) => ({
    items: withDeletions(state.items, deletions),
    accepted: { ...state.accepted, ...Object.fromEntries(ready.map((owner) => [owner, {}])) },
  }));
  return { ...(await sendKept(env)), waiting };
}

const acceptedOf = (state: RestoreState): Unsent[] => state.items.filter((entry) => entry.owner in state.accepted);

/** What is to be sent or decided: the entries of the owners the person said were restored. */
export function unsentOf(state: RestoreState | null): Unsent[] {
  return state ? acceptedOf(state) : [];
}

/** A copy of an item the server has a newer put-by copy of: kept for the person, never sent. */
const beside = (entry: Unsent): Unsent => ({ ...entry, differs: true, otherSent: true, ask: false });

const writtenAt = (data: VaultItem['data']): number => {
  const at = data?.['updatedAt'];
  return typeof at === 'number' ? at : typeof at === 'string' ? Date.parse(at) || 0 : 0;
};

/**
 * Each item's entries together, the newest first: the others are then had otherwise. Newest by edit
 * time where every live copy says one (revisions start again from the backup's after a restore, so
 * the copy edited last can have the lower one), by revision otherwise. A deletion keeps its place.
 */
function newestFirst(entries: Unsent[]): Unsent[] {
  const byItem = new Map<string, Unsent[]>();
  for (const entry of entries) byItem.set(keyOf(entry), [...(byItem.get(keyOf(entry)) ?? []), entry]);
  return [...byItem.values()].flatMap((group) => {
    const byRevision = group.sort((a, b) => b.revision - a.revision);
    const live = byRevision.filter((entry) => !entry.deleted);
    if (!live.every((entry) => writtenAt(entry.data) > 0)) return byRevision;
    live.sort((a, b) => writtenAt(b.data) - writtenAt(a.data) || b.revision - a.revision);
    let next = 0;
    return byRevision.map((entry) => (entry.deleted ? entry : (live[next++] ?? entry)));
  });
}

/** Whether `a` was edited before `b`, or nothing but its revision, no higher, says so. */
function notNewer(a: Unsent, b: Unsent): boolean {
  const [at, other] = [writtenAt(a.data), writtenAt(b.data)];
  return at > 0 && other > 0 && at !== other ? at < other : a.revision <= b.revision;
}

/** `served`'s settings with what a put-by copy of the settings item adds; undefined when nothing. */
function mergedSettings(served: ItemData, entry: Unsent): ItemData | undefined {
  const there = readSettings(served, entry.id);
  const both = mergeSettings(there, readSettings(entry.data, entry.id));
  const said = (settings: ReportSettings) => [
    settings.leakCheck,
    settings.listRefresh,
    settings.oldPasswordDays,
    settings.chainedSpaces,
  ];
  return same(said(both), said(there)) ? undefined : settingsBody(both);
}

/**
 * Whether `served` holds all that a put-by copy says: the same body, or for the settings item,
 * whose fields merge one by one, each of its settings or a later one.
 */
function covers(served: VaultItem['data'], entry: Unsent): boolean {
  if (same(served, entry.data)) return true;
  return entry.kind === SETTINGS_KIND && !entry.deleted && served !== null && mergedSettings(served, entry) === undefined;
}

/** Reads everything again and sends what is still put by: the first time, and each "try again". */
export async function sendKept(env: RestoreEnv): Promise<RestoreResult> {
  const state = await env.outbox.load(env.account);
  const owners = Object.keys(state?.accepted ?? {});
  if (!state || owners.length === 0) return { sent: 0, left: [], deletedAgain: [] };
  // Reading again forgets what the page holds, of every owner. Of one whose restored server was
  // read, the page holds that server's copies: what was newer is put by already, at the 410 too.
  const durable = await env.outbox
    .update(env.account, (now) => ({
      ...now,
      items: withHeld(now.items, env.store, (owner) => !state.accepted[owner]?.read),
    }))
    .catch(() => false);
  restoreStorage.set(!durable);
  // Only until the restored server has been read once: after that it is held to what it serves.
  const unread = owners.filter((owner) => !state.accepted[owner]?.read);
  await env.readAgain(unread);
  if (unread.length > 0) {
    await env.outbox.update(env.account, (now) => ({
      ...now,
      accepted: { ...now.accepted, ...Object.fromEntries(unread.map((owner) => [owner, { read: true }])) },
    }));
  }
  const epoch = env.store.epoch;
  const now = await env.outbox.load(env.account);
  const entries = newestFirst(now ? acceptedOf(now) : []);
  // As kemlock-core: what the server holds again is no longer held to its deletion here, which is
  // now this list's to make. Not where only this page would remember it.
  if (durable) {
    for (const owner of owners) {
      const ids = entries
        .filter((entry) => entry.owner === owner && entry.deleted && (env.store.items.has(entry.id) || env.store.held.has(entry.id)))
        .map((entry) => entry.id);
      if (ids.length > 0) await env.forget(owner, ids);
    }
  }
  const written: Unsent[] = [];
  const result = await sendUnsent(env.deps, env.store, entries, { list: env.list, written: (entry) => written.push(entry) });
  const left = [...result.left, ...(await awaitingList(env, written, result.left))];
  // A lock meanwhile leaves what was put by as it was.
  if (env.store.epoch === epoch) {
    const taken = new Set(entries.map(signatureOf));
    await env.outbox.update(env.account, (latest) =>
      pruned({
        ...latest,
        items: [...latest.items.filter((entry) => !taken.has(signatureOf(entry))), ...left],
      }),
    );
  }
  return { ...result, left };
}

/**
 * `list`, read once for each owner: a run asks for every copy, and each read fetches the whole list.
 * A read that fails is not kept.
 */
function readOnce(list: RestoreEnv['list']): RestoreEnv['list'] {
  if (!list) return undefined;
  const reads = new Map<string, Promise<readonly ManifestEntry[] | null>>();
  return (owner) => {
    let read = reads.get(owner);
    if (!read) {
      reads.set(owner, (read = list(owner)));
      read.catch(() => reads.delete(owner));
    }
    return read;
  };
}

/** Whether the signed list names `entry`'s item at the revision this browser has of it, or above. */
async function inList(store: VaultStore, list: RestoreEnv['list'], entry: Unsent): Promise<boolean> {
  if (!list) return true;
  const entries = await list(entry.owner).catch(() => null);
  const named = entries?.find((candidate) => candidate.id === entry.id);
  return named !== undefined && !named.deleted && named.revision >= (store.items.get(entry.id)?.revision ?? 1);
}

/**
 * Stores the signed lists of what was just written, and gives back what they don't name yet: the
 * copy put by of it stays until one does.
 */
async function awaitingList(env: RestoreEnv, written: Unsent[], left: Unsent[]): Promise<Unsent[]> {
  if (!env.list || written.length === 0) return [];
  // An owner whose deletions wait for an answer is not signed now: its list would vouch for them.
  const asked = new Set(left.filter((entry) => entry.deleted && entry.ask).map((entry) => entry.owner));
  for (const owner of new Set(written.map((entry) => entry.owner))) {
    if (!asked.has(owner)) await env.publish?.(owner)?.catch(() => undefined);
  }
  // Read anew: publishing changed them.
  const list = readOnce(env.list);
  const out: Unsent[] = [];
  for (const entry of written) if (!(await inList(env.store, list, entry))) out.push({ ...entry, unlisted: true });
  return out;
}

/** Whether the write was turned down, may work on another try, or nothing more can be sent now. */
function refusedBy(error: unknown): 'refused' | 'later' | 'stop' {
  if (error instanceof NetworkError || error instanceof SessionRenewedError) return 'stop';
  // Held only until a brought-back member is removed again or kept.
  if (error instanceof SpaceWritesHeldError) return 'later';
  // What can't be sealed here (a key that is read-only or gone) holds up nothing else.
  if (!(error instanceof ApiError)) return 'refused';
  // 423: the space waits for new keys.
  if (error.status === 409 || error.status === 412 || error.status === 423) return 'later';
  return error.status === 401 || error.status === 429 || error.status >= 500 ? 'stop' : 'refused';
}

/** How far after a deletion was seen something must be written to count as written since. */
const CLOCK_SLACK_MS = 5 * 60_000;

/**
 * Whether what is served was written since the deletion was seen: revisions start again from the
 * backup's after a restore, so only the time says (kemlock-core merges timed tombstones). Undefined
 * where it isn't known.
 */
function writtenSince(data: VaultItem['data'], seenAt: number | undefined): boolean | undefined {
  const added = data?.['addedAt'];
  const at = Math.max(writtenAt(data), typeof added === 'number' ? added : 0);
  return at === 0 || seenAt === undefined ? undefined : at > seenAt + CLOCK_SLACK_MS;
}

/**
 * Writes each of `entries` that the server now serves older or not at all, content untouched, and
 * deletes again what it brought back, asking first where that is many. One at a time: a server that
 * can't be reached ends the run with everything else kept. An item the server has otherwise at the
 * same or a higher revision, or written later, is kept for the person to decide (`saveAsCopies`, or
 * dropping it): no copy that says something else is dropped unsaid. The settings item is merged with
 * what is served, and written when that adds something. Nothing is written below what the signed list (`list`) names: it would be an old copy
 * to every device and stay out of the next list. `written` is told each copy the server now has.
 */
export async function sendUnsent(
  deps: VaultDeps,
  store: VaultStore,
  entries: Unsent[],
  { list, written }: { list?: RestoreEnv['list'] | undefined; written?: (entry: Unsent) => void } = {},
): Promise<RestoreResult> {
  const epoch = store.epoch;
  let sent = 0;
  const left: Unsent[] = [];
  const deletedAgain: string[] = [];
  // What the server holds again at or below the deletion, one held aside here included (an older
  // copy of an item deleted long ago is never taken in by itself).
  const broughtBack = (entry: Unsent): VaultItem | undefined => {
    const served = store.items.get(entry.id);
    if (served) return served.owner === entry.owner && served.revision <= entry.revision ? served : undefined;
    const held = store.held.get(entry.id)?.dto;
    if (!held || held.deleted || held.owner !== entry.owner || held.revision > entry.revision) return undefined;
    return {
      id: held.id,
      owner: held.owner,
      kind: held.kind,
      revision: held.revision,
      keyVersion: held.keyVersion,
      ...(held.collectionId ? { collectionId: held.collectionId } : {}),
      data: typeof entry.data['name'] === 'string' ? { name: entry.data['name'] } : null,
      sizes: { ciphertext: 0, itemKey: 0 },
    };
  };
  const many = entries.filter((entry) => entry.deleted && !entry.approved && broughtBack(entry)).length > MANY_DELETIONS;
  // The items the server has a copy put by of now. `entries` has each item's newest first.
  const had = new Set<string>();
  const older = (entry: Unsent) =>
    !entry.deleted && entry.kind !== SETTINGS_KIND && (entry.otherSent || had.has(keyOf(entry)));
  // What a run cut short leaves, each older copy marked before the newer one is forgotten.
  const rest = (index: number) => entries.slice(index).map((entry) => (older(entry) ? beside(entry) : entry));
  const listedNow = readOnce(list);
  // What the signed list says against writing an item at `revision`.
  const against = async (entry: Unsent, revision: number): Promise<'newer' | 'deleted' | 'unreadable' | undefined> => {
    if (!listedNow) return undefined;
    const entries = await listedNow(entry.owner);
    if (!entries) return 'unreadable';
    const named = entries.find((candidate) => candidate.id === entry.id);
    if (!named) return undefined;
    if (named.deleted) return named.revision >= revision ? 'deleted' : undefined;
    return named.revision > revision ? 'newer' : undefined;
  };
  for (const [index, entry] of entries.entries()) {
    if (store.epoch !== epoch) {
      left.push(...rest(index));
      break;
    }
    const served = store.items.get(entry.id);
    if (served && served.owner !== entry.owner) {
      // The id is another owner's now, and this may be the only copy.
      if (!entry.deleted) left.push({ ...entry, differs: true });
      continue;
    }
    // What the server holds back is the person's to keep or delete, not a copy put by's.
    const aside = store.held.get(entry.id);
    if (aside?.verdict === 'held' && aside.dto.owner === entry.owner) {
      left.push(entry);
      continue;
    }
    // Sent, this one would be written over a newer copy, which may be nowhere else.
    if (older(entry)) {
      if (!(served && same(served.data, entry.data))) left.push(beside(entry));
      continue;
    }
    try {
      if (entry.deleted) {
        // Above the tombstone it was written since; not served at all it is still deleted.
        const back = broughtBack(entry);
        if (!back) continue;
        // Edited since it was deleted: it stays, whatever was said of the deletion.
        const since = writtenSince(back.data, entry.seenAt);
        if (since) continue;
        const name = itemName(back);
        if (!entry.approved && (entry.ask || many || since === undefined)) {
          left.push({ ...entry, ask: true, data: { name } });
          continue;
        }
        await deleteForGood(deps, store, back);
        store.held.delete(back.id);
        deletedAgain.push(name);
        continue;
      }
      // Sent already, and only the signed list still to name it: it is not written a second time, so
      // what was written since stands. The settings merge below instead.
      if (entry.unlisted && served && (entry.kind !== SETTINGS_KIND || covers(served.data, entry))) {
        if (covers(served.data, entry)) {
          had.add(keyOf(entry));
          written?.(entry);
        } else {
          left.push({ ...entry, unlisted: false, differs: true });
        }
        continue;
      }
      // A write whose answer was lost: the server holds this very body, kept aside here as older
      // than what was seen before it. It is taken as what was written.
      const mine = aside?.verdict === 'older' && !aside.oldCopy && aside.dto.owner === entry.owner ? aside.dto : undefined;
      if (mine && mine.revision > (served?.revision ?? 0)) {
        const landed = await openDto(deps.crypto, mine, deps.ensureSpaceKeys);
        if (landed && same(landed.data, entry.data) && !(await against(entry, mine.revision))) {
          await pinFloor(deps, store, mine);
          if (store.epoch !== epoch) continue;
          store.held.delete(entry.id);
          store.items.set(entry.id, landed);
          deps.served?.(mine, true, 'signed');
          deps.taken?.(mine);
          had.add(keyOf(entry));
          written?.(entry);
          continue;
        }
      }
      // The settings merge field by field: what is served stands for all but what the copy adds.
      let body = entry.data;
      if (entry.kind === SETTINGS_KIND && served?.data) {
        const merged = mergedSettings(served.data, entry);
        if (!merged) {
          had.add(keyOf(entry));
          continue;
        }
        body = merged;
      } else if (served && (served.revision >= entry.revision || writtenAt(served.data) > writtenAt(entry.data))) {
        if (same(served.data, entry.data)) had.add(keyOf(entry));
        else left.push({ ...entry, differs: true });
        continue;
      }
      // Deleted on the server since: the same id would be refused now, and would bring the item back
      // once the tombstone is purged. The person says, and may keep it as a copy.
      if (!served && (entry.gone || store.deletedServed.has(keyOf(entry)))) {
        left.push({ ...entry, differs: true, gone: true });
        continue;
      }
      // Put by longer ago than a tombstone lasts, it may have been deleted since with nothing left
      // to say so: never sent unasked.
      const old = entry.putAt !== undefined && Date.now() - entry.putAt > DELETED_RETENTION_MS;
      if (!entry.approved && (entry.ask || old)) {
        left.push({ ...entry, ask: true });
        continue;
      }
      const revision = (served?.revision ?? 0) + 1;
      const no = await against(entry, revision);
      if (no === 'unreadable') {
        left.push(entry);
        continue;
      }
      if (no) {
        left.push({ ...entry, differs: true, ...(no === 'deleted' ? { gone: true } : { newerListed: true }) });
        continue;
      }
      const sealed = await sealFor(deps.crypto, {
        id: entry.id,
        owner: entry.owner,
        kind: entry.kind,
        revision,
        json: JSON.stringify(body),
        collectionId: entry.collectionId,
      });
      const inCollection =
        spaceOf(entry.owner) !== null && entry.collectionId ? { collectionId: entry.collectionId } : {};
      const dto: ItemDto = {
        id: entry.id,
        owner: entry.owner,
        kind: entry.kind,
        format: 'kem1',
        revision,
        keyVersion: sealed.keyVersion,
        ciphertext: encodeB64(sealed.ciphertext),
        itemKey: encodeB64(sealed.itemKey),
        deleted: false,
        ...inCollection,
      };
      await deps.api.putItem(dto, served ? { ifMatch: served.revision } : { ifNoneMatch: true });
      sent += 1;
      had.add(keyOf(entry));
      if (store.epoch !== epoch) continue;
      written?.(entry);
      // Below what this browser saw before, it would be held as older at the next sync.
      await pinFloor(deps, store, dto);
      if (store.epoch !== epoch) continue;
      store.items.set(entry.id, {
        id: entry.id,
        owner: entry.owner,
        kind: entry.kind,
        format: 'kem1',
        revision,
        keyVersion: sealed.keyVersion,
        ...inCollection,
        data: body,
        opened: true,
        sizes: { ciphertext: sealed.ciphertext.length, itemKey: sealed.itemKey.length },
      });
    } catch (error) {
      // A new item refused as stale: the server holds something under this id that the page does not
      // show, a deletion or a revision not taken in. No other try writes there, so the person says.
      if (!entry.deleted && !served && isApiError(error, 'stale-revision') && typeof error.currentRevision === 'number') {
        left.push({ ...entry, differs: true });
        continue;
      }
      const what = refusedBy(error);
      if (what === 'stop') {
        left.push(...rest(index));
        break;
      }
      // A deletion carries no body: the name is the served item's, so it can be told.
      const named = entry.deleted && served ? { ...entry, data: { name: itemName(served) } } : entry;
      left.push(what === 'refused' ? { ...named, refused: true } : named);
    }
  }
  return { sent, left, deletedAgain };
}

/**
 * Whether the served copy of a higher revision has gone past a put-by one that says something else:
 * not where the put-by copy was edited after it, and where no time says, not for a copy set beside
 * another, which is offered all the same. The settings merge, so none of them is ever gone past.
 */
function supersedes(served: VaultItem, entry: Unsent): boolean {
  if (entry.kind === SETTINGS_KIND || served.revision <= entry.revision) return false;
  const [there, here] = [writtenAt(served.data), writtenAt(entry.data)];
  return there > 0 && here > 0 ? here <= there : !entry.otherSent;
}

/**
 * Drops what was put by of owners not said to be restored once the server is seen to have it: the
 * same content at any revision always, a newer or deleted one only where the owner's signed list
 * and items agree (`clean`). What the server lacks or has older is offered (`restoreOffered`) as
 * soon as the list itself is good (`listed`): a finding about one item, which may stay for months,
 * holds back no other, and each offer is named and asked about.
 */
export async function dropConfirmed(
  env: Kept & {
    store: VaultStore;
    listed(owner: string): Promise<boolean>;
    clean(owner: string): Promise<boolean>;
    deletions(owner: string): Promise<DeletedRecord>;
    list?: RestoreEnv['list'];
  },
): Promise<void> {
  const { store } = env;
  const state = await env.outbox.load(env.account);
  const undecided = state?.items.filter((entry) => !(entry.owner in state.accepted)) ?? [];
  if (undecided.length === 0) restoreOffered.set([]);
  // Only against a whole read of the server.
  if (undecided.length === 0 || store.cursor === undefined) return;
  const epoch = store.epoch;
  const owners = new Map<string, { listed: boolean; seen: DeletedRecord | null }>();
  for (const owner of new Set(undecided.map((entry) => entry.owner))) {
    const listed = await env.listed(owner);
    const seen = listed && (await env.clean(owner)) ? await env.deletions(owner) : null;
    owners.set(owner, { listed, seen });
  }
  if (store.epoch !== epoch || store.cursor === undefined) return;
  const done = new Set<string>();
  const offer: Unsent[] = [];
  const list = readOnce(env.list);
  // The newest copy put by, per item, that the server has.
  const had = new Map<string, Unsent>();
  for (const entry of undecided) {
    const served = store.items.get(entry.id);
    if (served?.owner !== entry.owner || served.collectionId !== entry.collectionId) continue;
    const newest = had.get(keyOf(entry));
    if (same(served.data, entry.data) && !(newest && notNewer(entry, newest))) had.set(keyOf(entry), entry);
  }
  const older = new Set<string>();
  for (let entry of undecided) {
    const served = store.items.get(entry.id);
    const here = served?.owner === entry.owner ? served : undefined;
    if (here && here.collectionId === entry.collectionId && covers(here.data, entry)) {
      // One sent from here is let go of once the signed list names it.
      if (!entry.unlisted || (await inList(store, list, entry))) done.add(signatureOf(entry));
      continue;
    }
    const newest = had.get(keyOf(entry));
    if (!entry.otherSent && entry.kind !== SETTINGS_KIND && newest && notNewer(entry, newest)) {
      older.add(signatureOf(entry));
      entry = beside(entry);
    }
    const { listed, seen } = owners.get(entry.owner) ?? { listed: false, seen: null };
    // Whether the server has gone past this copy: a higher revision, or deleted above it.
    const past = here
      ? supersedes(here, entry)
      : Math.max(store.deletedServed.get(keyOf(entry)) ?? 0, seen?.[entry.id]?.revision ?? 0) > entry.revision;
    if (past) {
      if (seen) done.add(signatureOf(entry));
    } else if (listed) {
      offer.push(entry);
    }
  }
  if (store.epoch !== epoch) return;
  restoreOffered.set(offer);
  if (done.size === 0 && older.size === 0) return;
  await env.outbox.update(env.account, (latest) => ({
    ...latest,
    items: latest.items
      .filter((entry) => entry.owner in latest.accepted || !done.has(signatureOf(entry)))
      .map((entry) => (!(entry.owner in latest.accepted) && older.has(signatureOf(entry)) ? beside(entry) : entry)),
  }));
}

/** An owner with nothing left to send is no longer marked as restored. */
function pruned(state: RestoreState): RestoreState {
  const open = new Set(state.items.map((entry) => entry.owner));
  return {
    items: state.items,
    accepted: Object.fromEntries(Object.entries(state.accepted).filter(([owner]) => open.has(owner))),
  };
}

/** The person has seen by name what is asked about, of deletions or of old copies, and says to. */
async function approve(env: RestoreEnv, deletions: boolean): Promise<RestoreResult> {
  await env.outbox.update(env.account, (state) => ({
    ...state,
    items: state.items.map((entry) =>
      entry.ask && Boolean(entry.deleted) === deletions ? { ...entry, ask: false, approved: true } : entry,
    ),
  }));
  return sendKept(env);
}

export const deleteAgain = (env: RestoreEnv): Promise<RestoreResult> => approve(env, true);
export const sendOld = (env: RestoreEnv): Promise<RestoreResult> => approve(env, false);

async function refuse(env: Kept, deletions: boolean): Promise<void> {
  await env.outbox.update(env.account, (state) =>
    pruned({ ...state, items: state.items.filter((entry) => !(entry.ask && Boolean(entry.deleted) === deletions)) }),
  );
}

/** The person says to leave as they are the items that would have been deleted again. */
export const keepBroughtBack = (env: Kept): Promise<void> => refuse(env, true);
/** The person gives up the old copies that were asked about. */
export const dropOld = (env: Kept): Promise<void> => refuse(env, false);

/**
 * Keeps the page's version of each item the server has otherwise, as a new item beside it: nothing
 * is written over. Each is dropped from what is put by once its copy is stored.
 */
export async function saveAsCopies(env: RestoreEnv, offered?: Unsent[]): Promise<void> {
  const state = offered ? null : await env.outbox.load(env.account);
  const entries = offered ?? (state ? acceptedOf(state) : []);
  // One the server refuses holds up no other; the first such refusal is thrown at the end.
  const failures: unknown[] = [];
  // Klavidor's own items are never copied: a second one would be read as the first is.
  for (const entry of entries.filter((candidate) => candidate.differs && !isHiddenKind(candidate.kind))) {
    try {
      await saveItem(env.deps, env.store, {
        kind: entry.kind,
        owner: entry.owner,
        collectionId: entry.collectionId,
        // A new id: an entry of the apps carries its own, which is the copy's.
        fields: { ...entry.data, id: undefined },
        entry: typeof entry.data['id'] === 'string',
      });
    } catch (error) {
      if (refusedBy(error) === 'stop') throw error;
      failures.push(error);
      continue;
    }
    const copied = signatureOf(entry);
    await env.outbox.update(env.account, (latest) =>
      pruned({ ...latest, items: latest.items.filter((other) => signatureOf(other) !== copied) }),
    );
    restoreOffered.set(restoreOffered.get().filter((other) => signatureOf(other) !== copied));
  }
  if (failures.length > 0) throw failures[0];
}

/**
 * The person said to send what was offered: those copies, and nothing else. It is no restore, so
 * what the server serves is not taken as the base: the manifest record, its counter and the floors
 * of everything else stay, and a server that hid or rolled items back is still held to them. What
 * can't be sent stays offered, saying why.
 */
export async function sendOffered(env: RestoreEnv, offered: Unsent[]): Promise<RestoreResult> {
  const waiting: string[] = [];
  for (const owner of new Set(offered.map((entry) => entry.owner))) {
    if (!(await env.ready(owner).catch(() => false))) waiting.push(owner);
  }
  const taken = offered.filter((entry) => !waiting.includes(entry.owner));
  const epoch = env.store.epoch;
  // One asked about as old was shown with that question: sending again is the answer to it.
  const asked = taken.map((entry) => (entry.ask ? { ...entry, ask: false, approved: true } : entry));
  const written: Unsent[] = [];
  const result = await sendUnsent(env.deps, env.store, newestFirst(asked), {
    list: env.list,
    written: (entry) => written.push(entry),
  });
  const unlisted = await awaitingList(env, written, result.left);
  // A lock meanwhile leaves what was put by as it was.
  if (env.store.epoch === epoch) {
    const signatures = new Set(taken.map(signatureOf));
    await env.outbox.update(env.account, (latest) => {
      const open = (entry: Unsent) => !(entry.owner in latest.accepted);
      return {
        ...latest,
        items: [
          ...latest.items.filter((entry) => !(open(entry) && signatures.has(signatureOf(entry)))),
          ...[...result.left, ...unlisted].filter(open),
        ],
      };
    });
    restoreOffered.set([...restoreOffered.get().filter((entry) => !signatures.has(signatureOf(entry))), ...result.left]);
  }
  return { ...result, left: [...result.left, ...unlisted], waiting };
}

/** The person gives up what was offered; nothing else that is put by goes. */
export async function discardOffered(env: Kept, entries: Unsent[]): Promise<void> {
  const gone = new Set(entries.map(signatureOf));
  await env.outbox.update(env.account, (state) =>
    pruned({ ...state, items: state.items.filter((entry) => !gone.has(signatureOf(entry))) }),
  );
  restoreOffered.set(restoreOffered.get().filter((entry) => !gone.has(signatureOf(entry))));
}

/** The person gives up what is still to be sent. What no restore was accepted for stays put by. */
export async function discardKept(env: Kept): Promise<void> {
  await env.outbox.update(env.account, (state) => ({
    items: state.items.filter((entry) => !(entry.owner in state.accepted)),
    accepted: {},
  }));
}
