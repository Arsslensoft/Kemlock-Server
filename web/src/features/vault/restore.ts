// After the person said the server was restored from a backup (docs/crypto.md, "Sync cursor"),
// what this page holds that is newer than what the server serves is written to it again. It is kept
// sealed in the browser (restoreOutbox.ts) until the server has it, so a failed sync or a dropped
// line loses nothing, also when the tab is closed. No React in here.
import { ApiError, NetworkError, SessionRenewedError } from '@/api/errors';
import type { ItemDto } from '@/api/types';
import { encodeB64 } from '@/lib/b64url';
import { SpaceWritesHeldError } from '@/lib/errors';
import { isHiddenKind } from './kinds';
import type { OutboxStore, RestoreState, Unsent } from './restoreOutbox';
import {
  type VaultDeps,
  type VaultItem,
  type VaultStore,
  deleteForGood,
  forgetFloor,
  itemName,
  newestOf,
  saveItem,
  sealFor,
  spaceOf,
} from './vault';

export interface RestoreResult {
  sent: number;
  /** What is still to be sent, or to be decided by the person. */
  left: Unsent[];
  /** The names of items the restored server brought back and that were deleted again. */
  deletedAgain: string[];
}

export interface RestoreEnv {
  account: string;
  deps: VaultDeps;
  store: VaultStore;
  outbox: OutboxStore;
  /**
   * Takes what the server serves of `owner` as the base; returns the ids seen deleted lately, each
   * with its tombstone's revision (`ManifestKeeper.acceptServed`).
   */
  accept(owner: string): Promise<Record<string, number>>;
  /**
   * Forgets what the page holds and reads everything again, with `owners` marked as restoring
   * (`VaultStore.restoring`).
   */
  readAgain(owners: string[]): Promise<void>;
}

/** The key of an entry: one write or one deletion per item. */
const keyOf = (entry: Pick<Unsent, 'owner' | 'id'>) => `${entry.owner}|${entry.id}`;

function toUnsent(item: VaultItem): Unsent | null {
  if (item.data === null) return null;
  return {
    id: item.id,
    owner: item.owner,
    kind: item.kind,
    revision: item.revision,
    ...(item.collectionId ? { collectionId: item.collectionId } : {}),
    data: item.data,
  };
}

/**
 * The person said the server was restored. What the page holds of `owners` is put by first, then
 * the server's copy is read as the base and what is newer here is sent back.
 */
export async function restore(env: RestoreEnv, owners: string[]): Promise<RestoreResult> {
  const before = await env.outbox.load(env.account);
  const items = new Map((before?.items ?? []).map((entry) => [keyOf(entry), entry]));
  // A restored server answers 410 first: what was held before that counts too.
  const held = newestOf([...env.store.beforeFullSync.values(), ...env.store.items.values()]);
  for (const item of held) {
    const entry = owners.includes(item.owner) ? toUnsent(item) : null;
    if (!entry) continue;
    const kept = items.get(keyOf(entry));
    if (!kept || kept.deleted || kept.revision < entry.revision) items.set(keyOf(entry), entry);
  }
  const all = [...new Set([...(before?.owners ?? []), ...owners])];
  const state = (): RestoreState => ({ owners: all, items: [...items.values()] });
  // Put by before anything is let go of.
  await env.outbox.save(env.account, state());
  for (const owner of owners) {
    for (const [id, revision] of Object.entries(await env.accept(owner))) {
      const key = keyOf({ owner, id });
      // Held live here: it was made again since, and is no deletion.
      if (!items.has(key)) items.set(key, { id, owner, kind: '', revision, data: {}, deleted: true });
    }
  }
  await env.outbox.save(env.account, state());
  return sendKept(env);
}

/** Reads everything again and sends what is still put by: the first time, and each "try again". */
export async function sendKept(env: RestoreEnv): Promise<RestoreResult> {
  const state = await env.outbox.load(env.account);
  if (!state) return { sent: 0, left: [], deletedAgain: [] };
  // Only until the restored server has been read once: after that it is held to what it serves.
  await env.readAgain(state.read ? [] : state.owners);
  if (!state.read) await env.outbox.save(env.account, { ...state, read: true });
  const epoch = env.store.epoch;
  const result = await sendUnsent(env.deps, env.store, state.items);
  // A lock meanwhile leaves what was put by as it was.
  if (env.store.epoch === epoch) {
    await env.outbox.save(env.account, result.left.length > 0 ? { ...state, read: true, items: result.left } : null);
  }
  return result;
}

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

/** Whether the write was turned down, may work on another try, or nothing more can be sent now. */
function refusedBy(error: unknown): 'refused' | 'later' | 'stop' {
  if (error instanceof NetworkError || error instanceof SessionRenewedError) return 'stop';
  // Held only until a brought-back member is removed again or kept.
  if (error instanceof SpaceWritesHeldError) return 'later';
  // What can't be sealed here (a key that is read-only or gone) holds up nothing else.
  if (!(error instanceof ApiError)) return 'refused';
  if (error.status === 409 || error.status === 412) return 'later';
  return error.status === 401 || error.status === 429 || error.status >= 500 ? 'stop' : 'refused';
}

/**
 * Writes each of `entries` that the server now serves older or not at all, content untouched, and
 * deletes again what it brought back. One at a time: a server that can't be reached ends the run
 * with everything else kept. An item the server has otherwise at the same or a higher revision is
 * kept for the person to decide (`saveAsCopies`, or dropping it).
 */
export async function sendUnsent(deps: VaultDeps, store: VaultStore, entries: Unsent[]): Promise<RestoreResult> {
  const epoch = store.epoch;
  let sent = 0;
  const left: Unsent[] = [];
  const deletedAgain: string[] = [];
  for (const [index, entry] of entries.entries()) {
    if (store.epoch !== epoch) {
      left.push(...entries.slice(index));
      break;
    }
    const served = store.items.get(entry.id);
    if (served && served.owner !== entry.owner) continue;
    try {
      if (entry.deleted) {
        // Above the tombstone it was written since; not served at all it is still deleted.
        if (served && served.revision <= entry.revision) {
          const name = itemName(served);
          await deleteForGood(deps, store, served);
          deletedAgain.push(name);
        }
        continue;
      }
      if (served && served.revision >= entry.revision) {
        // Of the account's own hidden data the server's copy stands: there is nothing to decide.
        if (!isHiddenKind(entry.kind) && !same(served.data, entry.data)) left.push({ ...entry, differs: true });
        continue;
      }
      const revision = (served?.revision ?? 0) + 1;
      const sealed = await sealFor(deps.crypto, {
        id: entry.id,
        owner: entry.owner,
        kind: entry.kind,
        revision,
        json: JSON.stringify(entry.data),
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
      if (store.epoch !== epoch) continue;
      // What was accepted before the restore says nothing of this revision.
      await forgetFloor(deps, store, entry.owner, entry.id);
      store.items.set(entry.id, {
        id: entry.id,
        owner: entry.owner,
        kind: entry.kind,
        format: 'kem1',
        revision,
        keyVersion: sealed.keyVersion,
        ...inCollection,
        data: entry.data,
        opened: true,
        sizes: { ciphertext: sealed.ciphertext.length, itemKey: sealed.itemKey.length },
      });
    } catch (error) {
      const what = refusedBy(error);
      if (what === 'stop') {
        left.push(...entries.slice(index));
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
 * Keeps the page's version of each item the server has otherwise, as a new item beside it: nothing
 * is written over. Each is dropped from what is put by once its copy is stored.
 */
export async function saveAsCopies(env: RestoreEnv): Promise<void> {
  const state = await env.outbox.load(env.account);
  if (!state) return;
  let items = state.items;
  for (const entry of state.items.filter((candidate) => candidate.differs)) {
    await saveItem(env.deps, env.store, {
      kind: entry.kind,
      owner: entry.owner,
      collectionId: entry.collectionId,
      // A new id: an entry of the apps carries its own, which is the copy's.
      fields: { ...entry.data, id: undefined },
      entry: typeof entry.data['id'] === 'string',
    });
    items = items.filter((candidate) => candidate !== entry);
    await env.outbox.save(env.account, items.length > 0 ? { ...state, items } : null);
  }
}

/** The person gives up what is still put by. */
export function discardKept(env: Pick<RestoreEnv, 'account' | 'outbox'>): Promise<void> {
  return env.outbox.save(env.account, null);
}
