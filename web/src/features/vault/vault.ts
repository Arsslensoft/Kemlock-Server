// The vault as the web app holds it: items opened through the crypto worker, kept in memory,
// kept current by delta sync. No React in here, so it is tested with fakes.
//
// Item plaintext (test-vectors/kem1.json): a login is `{name, username, password, urls}`, a note
// `{name, text}`. The web app adds `favorite`, `notes`, `updatedAt` and `trashedAt`, and keeps
// any other field another app wrote when it saves an item again.
import type { Api, SyncResult } from '@/api/client';
import { isApiError } from '@/api/errors';
import type { ServedItemDto } from '@/api/spaces';
import type { ItemDto } from '@/api/types';
import type { CryptoPort, SealedItem } from '@/crypto-port';
import type { FloorEntry, SignedFloor } from '@/spaces/anchors';
import { DELETED_RETENTION_MS, type DeletedRecord, tombstoneExpired } from '@/manifest/compare';
import { type Manifest, TOMBSTONE_HASH, ciphertextHash, isBlank } from '@/manifest/format';
import type { WriteChecker, WriteVerdict } from '@/manifest/writes';
import { decodeB64, encodeB64 } from '@/lib/b64url';
import { ItemHeldError, SpaceWritesHeldError } from '@/lib/errors';
import { spaceWritesHeld } from '@/spaces/holds';
import { keepingChange } from './history';
import { isHiddenKind } from './kinds';

export type ItemData = {
  name?: string;
  notes?: string;
  favorite?: boolean;
  /** Epoch ms, as the Klavidor app writes it; older web saves hold an ISO string. */
  updatedAt?: string | number;
  /** Set while the item is in the Trash; the item is removed for good 30 days later. */
  trashedAt?: string;
  [field: string]: unknown;
};

export interface VaultItem {
  id: string;
  owner: string;
  kind: string;
  /** The format the item has: what it was served in, or `kem1` for what this browser wrote. */
  format?: ItemDto['format'];
  revision: number;
  keyVersion: number;
  /** The collection an item of a space is in; absent for an item of the account's own vault. */
  collectionId?: string;
  /** null when the worker couldn't open it (a different key, or a kind this app can't read). */
  data: ItemData | null;
  /**
   * Whether the envelope opened: the worker decrypted it under the item's own id, revision, kind
   * and owner, which no one without the key can make. `data` is null for an envelope that opened
   * to something that is not an object, too. Absent on an item this browser just wrote.
   */
  opened?: boolean;
  /**
   * True when this item was opened using a space or collection key from an unsigned box (not
   * verified against a member's signature or chain): the UI warns the person not to trust it.
   */
  unsignedKey?: boolean;
  /**
   * Set when the item opened under a key whose box a member signed, but that this browser holds
   * read-only: `untrusted` until a person compares the member who sealed it, `former` when that
   * member has left the space. Different from `unsignedKey`: the key is signed, only not trusted
   * for writing.
   */
  readOnlyKey?: 'untrusted' | 'former';
  /**
   * Set on the copy accepted before when a newer revision is held: the server keeps it apart after a
   * key replacement, or the space's keys refuse it. It is read, and not written, until the person
   * settles the held one.
   */
  held?: boolean;
  /** Served with no write signature: what `repair.ts` offers to sign when no list names it. */
  unsigned?: boolean;
  /** Served with a write signature this browser had no key to check: not offered to be signed. */
  unverified?: boolean;
  /** Sizes of what the server holds, for the "What the server holds" card. */
  sizes: { ciphertext: number; itemKey: number };
}

export const TRASH_DAYS = 30;

/**
 * The plaintext of a saved item: the entry's own `id` is the item's id (kemlock-core reads an item
 * only when `kmItemId(json.id)` is the item's id, and a UUID maps to itself), then what the item
 * held, then the form's fields, stamped with `updatedAt` in epoch ms. What a change replaced is kept among
 * the item's versions (history.ts).
 */
export function sealedData(
  existing: VaultItem | undefined,
  id: string,
  fields: ItemData,
  now: Date,
  completesFirst = false,
): ItemData {
  const data: ItemData = {
    ...(existing?.data ?? {}),
    ...fields,
    updatedAt: now.getTime(),
  };
  // The app reads an entry only when its own id matches the item id.
  if (typeof data['id'] !== 'string' || data['id'] === '') data['id'] = id;
  // A cleared optional field is removed, not kept as an empty string.
  for (const key of Object.keys(data)) if (data[key] === undefined) delete data[key];
  return existing?.data && !completesFirst ? keepingChange(existing.kind, data, existing.data, now.getTime()) : data;
}

/**
 * A revision served and not taken in, because it carries no signature that vouches for it and the
 * signed manifest doesn't list it (yet). Judged again at each sync.
 */
export interface HeldRevision {
  dto: ItemDto;
  /**
   * `older`: signed, and behind what this browser accepted before. `sibling`: a space's signed copy
   * that says something else than the list at the revision the list names, served without the
   * listed copy beside it. `held`: a space's item
   * the server holds back after a key replacement, or one the space's keys refuse (written under a
   * replaced key, or new under a marked one). The person keeps or deletes it.
   */
  verdict: Exclude<WriteVerdict, 'signed' | 'invalid'> | 'older' | 'sibling' | 'held';
  /** An older copy of an item deleted for good, held until the person keeps or deletes it. */
  oldCopy?: boolean;
  /** Held for a key version ahead of the chain read here: taken in once the chain has it. */
  ahead?: boolean;
}

export class VaultStore {
  readonly items = new Map<string, VaultItem>();
  /**
   * The owners this session has seen a valid write signature for. Once an owner is here, an
   * unsigned or unverifiable revision is taken in only when the signed manifest lists exactly it
   * (docs/crypto.md, "Signed item writes", "What each party checks"): a server can't turn signing
   * off by leaving it out.
   */
  readonly signedOwners = new Set<string>();
  /**
   * Per owner, the highest revision of each item seen with a valid write signature (pinned to its
   * ciphertext hash and deleted state), kept across reloads in the sealed local store
   * (`VaultDeps.floors`). A newer revision of such an item that comes unsigned is not taken in,
   * whether or not this session holds the item.
   */
  readonly floors = new Map<string, Map<string, FloorEntry>>();
  /** Owners whose floor changed since it was last kept. */
  readonly dirtyFloors = new Set<string>();
  /** Owners whose kept floor couldn't be read: asked again, and not saved over meanwhile. */
  readonly unreadFloors = new Set<string>();
  /**
   * Per such owner, by item id, what was pinned, dropped or read back from a restored server
   * meanwhile: a kept entry above the revision noted here is older news than that.
   */
  readonly outranked = new Map<string, Map<string, number>>();
  /** By item id, the newest revision served that is held aside. */
  readonly held = new Map<string, HeldRevision>();
  /**
   * By item id, the space items taken in that did not open, to be tried again: the server sends a
   * revision once, and the key may come later.
   */
  readonly unopened = new Map<string, ItemDto>();
  /**
   * The items of an owner taken in without a checked signature. A repair that runs unasked leaves
   * them alone (import/repairImported.ts): its write would sign what nobody vouched for. A write of
   * this browser's replaces the item, and the mark goes with it.
   */
  readonly unsignedItems = {
    get: (owner: string) => ({
      has: (id: string): boolean => {
        const item = this.items.get(id);
        return item?.owner === owner && (item.unsigned === true || item.unverified === true);
      },
    }),
  };
  /** By `owner|id`, the revision of each deletion this session took in. */
  readonly deletedServed = new Map<string, number>();
  /**
   * By item id, what was served of a space that a removed member is back in: nothing of it is taken
   * in until that is settled (kemlock-core stops the run).
   */
  readonly waiting = new Map<string, ItemDto>();
  /**
   * By item id, the versions the running sync's answer holds beside an item of a space. Empty
   * outside a sync, and for an answer of nothing new: an older answer's versions show nothing.
   */
  readonly siblings = new Map<string, ItemDto[]>();
  /**
   * What this page held when the server asked for everything to be read again (410). After a
   * restore from a backup it is what the page can write back (restore.ts), once the person says so.
   */
  readonly beforeFullSync = new Map<string, VaultItem>();
  /**
   * The owners whose server the person said was restored from a backup, while everything is read
   * again: what it serves is the base, so a floor above it is let go.
   */
  readonly restoring = new Set<string>();
  cursor: string | undefined;
  /** Bumped by `reset`: a sync that began before it keeps nothing more. */
  epoch = 0;

  reset(): void {
    this.epoch += 1;
    this.items.clear();
    this.signedOwners.clear();
    this.floors.clear();
    this.dirtyFloors.clear();
    this.unreadFloors.clear();
    this.outranked.clear();
    this.held.clear();
    this.unopened.clear();
    this.deletedServed.clear();
    this.waiting.clear();
    this.siblings.clear();
    this.beforeFullSync.clear();
    this.restoring.clear();
    this.cursor = undefined;
  }

  snapshot(): VaultItem[] {
    return [...this.items.values()];
  }
}

export const vaultStore = new VaultStore();

/** What opening and sealing items needs of the worker; the space operations are optional. */
export type VaultCrypto = Pick<CryptoPort, 'openItem' | 'sealItem'> &
  Partial<Pick<CryptoPort, 'openSpaceItem' | 'sealSpaceItem'>>;

export interface VaultDeps {
  api: Pick<Api, 'sync' | 'putItem' | 'putBatch'>;
  crypto: VaultCrypto;
  /**
   * Opens the space and collection keys of a space in the worker, so its items open. Called when
   * an item of a space does not open for want of them; absent when keys are not available.
   */
  ensureSpaceKeys?: (spaceId: string) => Promise<void>;
  /**
   * Opens them again, for an item that still doesn't open: a key may have been replaced or
   * granted since. `spaceKeysSync` says a sync begins, which is how often either asks the server.
   */
  reloadSpaceKeys?: (spaceId: string) => Promise<void>;
  spaceKeysSync?: () => void;
  /** The spaces the account is a confirmed member of now; throws when that can't be read. */
  memberSpaces?: () => Promise<ReadonlySet<string>>;
  /**
   * Reports whether the space or collection key used to open an item came from an unsigned box, so
   * the item can be flagged in the UI as opened under an unverified key.
   */
  isUnsignedKey?: (spaceId: string, collectionId?: string) => boolean;
  /** Why a signed key of the space is read-only here, when it is (`untrusted` or `former`). */
  readOnlyKey?: (spaceId: string, collectionId?: string) => 'untrusted' | 'former' | undefined;
  /**
   * The key version of a collection as the space's verified chain has it, and whether its key or the
   * space's is marked; undefined for a space with no chain.
   */
  chainCollection?: (
    spaceId: string,
    collectionId: string,
  ) => Promise<{ keyVersion: number; marked: boolean } | undefined>;
  /**
   * Told of every item the server serves in a sync, as the vault takes it in: `opened` says
   * whether its envelope opened. The manifest keeper (src/manifest) is what listens. It must
   * return at once: it is called for every item of a page.
   */
  served?: (dto: ItemDto, opened: boolean, verdict?: WriteVerdict | 'older' | 'sibling') => void;
  /**
   * Told of what the page holds when the server asks for everything to be read again, before it is
   * let go of (restore.ts `putBy`).
   */
  putBy?: (items: VaultItem[]) => Promise<unknown>;
  /** Whether a removed member is back in the space: nothing of it is taken in then. */
  spaceHeld?: (spaceId: string) => Promise<boolean>;
  /**
   * Checks the write signature of an item the server serves (src/manifest/writes.ts). Without it
   * nothing is checked and every revision is taken in as before.
   */
  writes?: Pick<WriteChecker, 'verdict' | 'beginSync'>;
  /**
   * Told of a revision that was served and not taken in because of its signature: `invalid` (one
   * came and fails), or `unsigned` and `unknown` for an item of an owner whose writes are signed.
   */
  rejected?: (dto: ItemDto, verdict: Exclude<WriteVerdict, 'signed'> | 'older' | 'sibling') => void;
  /**
   * The deletions this browser remembers of an owner, the ones the server no longer keeps a
   * tombstone of included (src/manifest). Without it a copy of one is taken as any item.
   */
  deletionsSeen?: (owner: string) => Promise<DeletedRecord>;
  /** Told of a revision that was taken in: what was said of an earlier one no longer holds. */
  taken?: (dto: ItemDto) => void;
  /**
   * Whether the owner takes signed writes only (the person asked for it): then a revision with no
   * signature is refused, listed or not. Left out, or failing, the manifest rule alone applies.
   */
  signedOnly?: (owner: string) => Promise<boolean>;
  /**
   * Keeps, per owner, the highest signed revision of each item across reloads (sealed by the
   * worker, `src/spaces/anchors.ts`). Without it the memory lasts as long as the vault's.
   */
  floors?: {
    load(owner: string): Promise<SignedFloor>;
    save(owner: string, floor: SignedFloor): Promise<void>;
  };
  /**
   * The last verified manifest of an owner (src/manifest/keeper.ts), null when there is none. It
   * lists what may be taken in unsigned from an owner whose writes are signed; and, with the signed
   * floor, what an item had to be at before a member's removal for their writes to count, and
   * before a key was marked for an item under it to open.
   */
  acceptedManifest?: (owner: string) => Promise<(Manifest & { byFormer?: boolean }) | null>;
  /**
   * Called during `syncVault` immediately after `store.reset()` on `410 full-sync-required`, so
   * callers tracking personal-sync readiness clear their flag before the full re-sync finishes.
   */
  onReset?: () => void;
  /**
   * Called during `syncVault` once all personal-vault items across every page have been applied and
   * before space items are opened, so synced personal metadata (e.g. `chainedSpaces` in `settings`)
   * is available when space chains are verified.
   */
  onPersonalSynced?: () => void;
  now?: () => Date;
  newId?: () => string;
}

const SPACE_PREFIX = 'space:';

/** The space an `owner` names, or null for `user:<uuid>`. */
export function spaceOf(owner: string): string | null {
  return owner.startsWith(SPACE_PREFIX) ? owner.slice(SPACE_PREFIX.length) : null;
}

export interface ItemToSeal {
  id: string;
  owner: string;
  kind: string;
  revision: number;
  json: string;
  /** Required when `owner` is a space. */
  collectionId?: string | undefined;
}

/**
 * Seals one item for its owner: an item of the account's vault under the account's key, an item of
 * a space under the key of its collection (the worker holds both and answers the key version).
 */
export async function sealFor(crypto: VaultCrypto, item: ItemToSeal): Promise<SealedItem> {
  const space = spaceOf(item.owner);
  if (space === null) {
    return crypto.sealItem({
      id: item.id,
      owner: item.owner,
      kind: item.kind,
      revision: item.revision,
      json: item.json,
    });
  }
  if (!item.collectionId) throw new Error('an item of a space needs a collection');
  if (!crypto.sealSpaceItem) throw new Error('this build cannot seal an item of a space');
  if (spaceWritesHeld(space)) throw new SpaceWritesHeldError();
  return crypto.sealSpaceItem({
    spaceId: space,
    collectionId: item.collectionId,
    id: item.id,
    kind: item.kind,
    revision: item.revision,
    json: item.json,
  });
}

async function openJson(
  crypto: VaultCrypto,
  dto: ItemDto,
  ciphertext: Uint8Array,
  itemKey: Uint8Array,
  accepted?: boolean,
): Promise<string> {
  const space = spaceOf(dto.owner);
  if (space === null) {
    return crypto.openItem({
      id: dto.id,
      owner: dto.owner,
      kind: dto.kind,
      revision: dto.revision,
      keyVersion: dto.keyVersion,
      ciphertext,
      itemKey,
    });
  }
  if (!dto.collectionId || !crypto.openSpaceItem) throw new Error('no key for this item');
  return crypto.openSpaceItem({
    spaceId: space,
    collectionId: dto.collectionId,
    id: dto.id,
    kind: dto.kind,
    revision: dto.revision,
    keyVersion: dto.keyVersion,
    ciphertext,
    itemKey,
    ...(accepted === undefined ? {} : { accepted }),
  });
}

export async function openDto(
  crypto: VaultCrypto,
  dto: ItemDto,
  ensureSpaceKeys?: (spaceId: string) => Promise<void>,
  /**
   * Whether this revision is one this browser accepted before the key of its collection was marked
   * (at or below its signed floor or the accepted manifest). Asked only when an item of a space
   * does not open: an item under a marked key opens only when this says yes, and is held otherwise
   * (docs/crypto.md, "Using the state", Items). Left out, the worker's default stands.
   */
  acceptedBefore?: () => Promise<boolean>,
  reloadSpaceKeys?: (spaceId: string) => Promise<void>,
): Promise<VaultItem | null> {
  if (dto.deleted || !dto.ciphertext || !dto.itemKey) return null;
  const ciphertext = decodeB64(dto.ciphertext);
  const itemKey = decodeB64(dto.itemKey);
  let data: ItemData | null = null;
  let opened = false;
  // Opens, loading the space's keys once when they are not held yet.
  const openWithKeys = async (accepted?: boolean): Promise<string> => {
    try {
      return await openJson(crypto, dto, ciphertext, itemKey, accepted);
    } catch (error) {
      // An item of a space opens once the worker holds that space's keys: load them, then once more.
      const space = spaceOf(dto.owner);
      if (space === null || !ensureSpaceKeys) throw error;
      await ensureSpaceKeys(space);
      try {
        return await openJson(crypto, dto, ciphertext, itemKey, accepted);
      } catch (stillShut) {
        if (!reloadSpaceKeys) throw stillShut;
        await reloadSpaceKeys(space);
        return openJson(crypto, dto, ciphertext, itemKey, accepted);
      }
    }
  };
  try {
    let json: string;
    if (acceptedBefore && spaceOf(dto.owner) !== null) {
      try {
        json = await openWithKeys(false);
      } catch (error) {
        // Under a marked key only what was accepted before the mark opens: the rest is held.
        if (!(await acceptedBefore())) throw error;
        json = await openWithKeys(true);
      }
    } else {
      json = await openWithKeys();
    }
    opened = true;
    const parsed: unknown = JSON.parse(json);
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) data = parsed as ItemData;
  } catch {
    data = null;
  }
  return {
    id: dto.id,
    owner: dto.owner,
    kind: dto.kind,
    format: dto.format,
    revision: dto.revision,
    keyVersion: dto.keyVersion,
    ...(dto.collectionId ? { collectionId: dto.collectionId } : {}),
    data,
    opened,
    sizes: { ciphertext: ciphertext.length, itemKey: itemKey.length },
  };
}

/**
 * The signed floor of an owner: from this session, or from the sealed store. A store that can't be
 * read leaves what this session saw, which only means less is refused; it is read again at the next
 * ask, and nothing is saved over it until it has been.
 */
async function floorOf(deps: VaultDeps, store: VaultStore, owner: string): Promise<Map<string, FloorEntry>> {
  const known = store.floors.get(owner);
  if (known && !store.unreadFloors.has(owner)) return known;
  const epoch = store.epoch;
  let kept: SignedFloor | undefined;
  try {
    kept = (await deps.floors?.load(owner)) ?? {};
  } catch {
    kept = undefined;
  }
  // A store that was reset meanwhile can't be read: that floor is not the next session's.
  if (store.epoch !== epoch) return new Map(Object.entries(kept ?? {}));
  const floor = store.floors.get(owner) ?? new Map<string, FloorEntry>();
  const outranked = store.outranked.get(owner);
  for (const [id, entry] of Object.entries(kept ?? {})) {
    if (entry.revision > (outranked?.get(id) ?? Infinity)) continue;
    const seen = floor.get(id);
    if (!seen || seen.revision < entry.revision) floor.set(id, entry);
  }
  store.floors.set(owner, floor);
  if (kept) {
    store.unreadFloors.delete(owner);
    store.outranked.delete(owner);
  } else {
    store.unreadFloors.add(owner);
  }
  if (floor.size > 0) store.signedOwners.add(owner);
  return floor;
}

/**
 * Where the owner's kept floor is still unread, notes that its entry for `id` above `revision` is
 * not to come back over what this session does now.
 */
function outrank(store: VaultStore, owner: string, id: string, revision: number): void {
  if (!store.unreadFloors.has(owner)) return;
  let ids = store.outranked.get(owner);
  if (!ids) store.outranked.set(owner, (ids = new Map()));
  ids.set(id, Math.min(revision, ids.get(id) ?? Infinity));
}

/** Keeps the floors that changed. Never throws: a failure only means less is remembered. */
async function keepFloors(deps: VaultDeps, store: VaultStore): Promise<void> {
  const epoch = store.epoch;
  for (const owner of [...store.dirtyFloors]) {
    // After a reset the floors are gone: saving now would keep an empty one.
    if (store.epoch !== epoch) return;
    // Not read yet: saving now would put this session's part over all that is kept.
    if (store.unreadFloors.has(owner)) continue;
    store.dirtyFloors.delete(owner);
    try {
      await deps.floors?.save(owner, Object.fromEntries(store.floors.get(owner) ?? []));
    } catch {
      if (store.epoch === epoch) store.dirtyFloors.add(owner);
    }
  }
}

/** The hash the manifest and floor pin an item to: `TOMBSTONE_HASH` when deleted, else SHA-256(ciphertext). */
async function dtoHash(dto: ItemDto): Promise<string | undefined> {
  if (dto.deleted) return TOMBSTONE_HASH;
  if (!dto.ciphertext) return undefined;
  try {
    return await ciphertextHash(decodeB64(dto.ciphertext));
  } catch {
    return undefined;
  }
}

/** What the floor keeps of a revision taken as signed: a space item's collection with it. */
function floorEntry(dto: ItemDto, hash: string | undefined): FloorEntry {
  return {
    revision: dto.revision,
    ...(hash !== undefined ? { hash } : {}),
    deleted: dto.deleted,
    ...(spaceOf(dto.owner) !== null && dto.collectionId ? { collection: dto.collectionId } : {}),
  };
}

/** The signed floor of an item: what only remembers a collection is none. */
const signedEntry = (entry: FloorEntry | undefined): FloorEntry | undefined => (entry?.placeOnly ? undefined : entry);

/**
 * Remembers the collection of a space item taken in without a signature, so a later write that
 * moves it takes edit where it was, after a reload too.
 */
function notePlace(store: VaultStore, floor: Map<string, FloorEntry>, dto: ItemDto): void {
  if (spaceOf(dto.owner) === null || !dto.collectionId) return;
  const kept = floor.get(dto.id);
  if (kept?.collection === dto.collectionId) return;
  floor.set(
    dto.id,
    signedEntry(kept)
      ? { ...(kept as FloorEntry), collection: dto.collectionId }
      : { revision: dto.revision, collection: dto.collectionId, placeOnly: true },
  );
  store.dirtyFloors.add(dto.owner);
}

/**
 * Whether this is the very copy this browser accepted before: the signed floor's revision,
 * ciphertext hash and deleted state, or the accepted manifest's entry, which may list a sibling of
 * the floor's copy at the same revision. An older number-only floor without a hash accepts once on
 * revision match and pins the hash from this copy. What a write by a member taken out of the space,
 * or an item under a marked key, is held to.
 */
async function acceptedBefore(
  deps: VaultDeps,
  store: VaultStore,
  floor: Map<string, FloorEntry>,
  /** The floor's entry as it was before this revision was served: it must not vouch for itself. */
  floored: FloorEntry | undefined,
  dto: ItemDto,
): Promise<boolean> {
  const epoch = store.epoch;
  if (floored) {
    if (dto.revision < floored.revision) return false;
    if (floored.revision === dto.revision) {
      const hash = await dtoHash(dto);
      if (floored.hash === undefined) {
        if (hash !== undefined && store.epoch === epoch) {
          floor.set(dto.id, floorEntry(dto, hash));
          store.dirtyFloors.add(dto.owner);
        }
        return true;
      }
      if (hash !== undefined && floored.hash === hash && Boolean(floored.deleted) === dto.deleted) return true;
    }
  }
  return listedExactly(deps, store, dto);
}

/** Whether the accepted manifest lists exactly this revision: its number, ciphertext and state. */
async function listedExactly(deps: VaultDeps, store: VaultStore, dto: ItemDto): Promise<boolean> {
  const entry = await manifestEntry(deps, store, dto.owner, dto.id);
  if (!entry || entry.revision !== dto.revision || entry.deleted !== dto.deleted) return false;
  const hash = await dtoHash(dto);
  return hash !== undefined && entry.hash === hash;
}

/** Whether this is the copy the floor pins, hash and all: it was seen signed. */
async function isFloorCopy(floored: FloorEntry | undefined, dto: ItemDto): Promise<boolean> {
  if (!floored || floored.hash === undefined || floored.revision !== dto.revision) return false;
  if (Boolean(floored.deleted) !== dto.deleted) return false;
  return (await dtoHash(dto)) === floored.hash;
}

/**
 * Keeps a revision aside: the one already held stays, this one is shown to the person and judged
 * again at the next sync, when a newer manifest (or the writer's keys) may vouch for it.
 */
async function hold(
  deps: VaultDeps,
  store: VaultStore,
  floor: Map<string, FloorEntry>,
  dto: ItemDto,
  verdict: HeldRevision['verdict'],
  extra: Pick<HeldRevision, 'oldCopy' | 'ahead'> = {},
): Promise<void> {
  const epoch = store.epoch;
  // The server's own holding is no finding about the revision: it is listed in the held items.
  deps.served?.(dto, false, verdict === 'held' ? undefined : verdict);
  // Deleting what nothing here holds or lists as live changes nothing: no warning for it (a
  // tombstone signed under a key that was since replaced, for one), and nothing to keep aside.
  if (dto.deleted && !store.items.has(dto.id)) {
    const floored = signedEntry(floor.get(dto.id));
    const entry = await manifestEntry(deps, store, dto.owner, dto.id);
    if (store.epoch !== epoch) return;
    if ((!floored || floored.deleted === true) && (!entry || entry.deleted)) return;
  }
  if (verdict !== 'held') deps.rejected?.(dto, verdict);
  const current = store.items.get(dto.id);
  // At the revision accepted here, only what the server holds back is kept aside: the replacement
  // didn't take the copy this browser did.
  if (!current || dto.revision > current.revision || (verdict === 'held' && dto.revision === current.revision)) {
    store.held.set(dto.id, { dto, verdict, ...extra });
  }
  if (verdict === 'held' && current?.owner === dto.owner && dto.revision >= current.revision) {
    store.items.set(dto.id, { ...current, held: true });
  }
}

/**
 * Whether a space's served item is held rather than the item (docs/crypto.md, I4 and "Items"): the
 * server says it holds it, or the verified chain refuses it, under a key since replaced, or new
 * under a marked one. A member taken out still has those keys, so the server's flag is only a hint.
 * `keep` is for the copy already open here at this revision, which stays as it is; `ahead` holds
 * what is under a key version the chain read here hasn't reached.
 */
async function heldByKeys(
  deps: VaultDeps,
  store: VaultStore,
  floor: Map<string, FloorEntry>,
  floored: FloorEntry | undefined,
  dto: ItemDto,
  current: VaultItem | undefined,
): Promise<'hold' | 'ahead' | 'keep' | undefined> {
  const space = spaceOf(dto.owner);
  if (space === null || dto.deleted) return undefined;
  // An older revision than the one here is not taken in either way.
  if (current && current.revision > dto.revision) return undefined;
  if ((dto as ServedItemDto).held === true) return 'hold';
  if (!dto.collectionId) return undefined;
  const collection = await deps.chainCollection?.(space, dto.collectionId);
  if (!collection) return undefined;
  // A version ahead of the chain read here is held too, not refused for good: taken now it would not
  // open, would empty the item and raise its floor. It is judged again at every sync.
  if (dto.keyVersion === collection.keyVersion) {
    if (!collection.marked || (await acceptedBefore(deps, store, floor, floored, dto))) return undefined;
  }
  if (current?.revision === dto.revision && current.data !== null) return 'keep';
  return dto.keyVersion > collection.keyVersion ? 'ahead' : 'hold';
}

/** How far after a deletion was seen something must be written to count as written since. */
const CLOCK_SLACK_MS = 5 * 60_000;

const timeOf = (value: unknown): number => (typeof value === 'number' && Number.isFinite(value) ? value : 0);

/** What `deps.deletionsSeen` answered, asked once a sync. */
const deletions = new WeakMap<VaultStore, Map<string, Promise<DeletedRecord>>>();

/**
 * Whether `item` may be an old copy of one deleted for good. The server keeps a tombstone 180 days,
 * so after that a copy at or below a deletion this browser saw may be the item made again, or the
 * deleted one served once more: only what is in it, written since, says which, whatever lists it
 * and whoever signed it (docs/crypto.md, "Deleted items"). Younger deletions are the signed floor's
 * and the manifest's to judge.
 */
async function oldCopyOfDeleted(deps: VaultDeps, store: VaultStore, dto: ItemDto, item: VaultItem): Promise<boolean> {
  if (!deps.deletionsSeen) return false;
  const now = (deps.now?.() ?? new Date()).getTime();
  const written = Math.max(timeOf(item.data?.['updatedAt']), timeOf(item.data?.['addedAt']));
  // Written since any deletion old enough to matter: nothing to look up.
  if (written > now - DELETED_RETENTION_MS + CLOCK_SLACK_MS) return false;
  let owners = deletions.get(store);
  if (!owners) deletions.set(store, (owners = new Map()));
  let asked = owners.get(dto.owner);
  if (!asked) owners.set(dto.owner, (asked = deps.deletionsSeen(dto.owner).catch((): DeletedRecord => ({}))));
  const seen = (await asked)[dto.id];
  return (
    seen !== undefined &&
    dto.revision <= seen.revision &&
    tombstoneExpired(seen, now) &&
    written <= seen.seenAt + CLOCK_SLACK_MS
  );
}

/**
 * Takes one served revision into the store, or not (docs/crypto.md, "Signed item writes", "What
 * each party checks"). Nothing already taken in is ever taken away by it.
 */
async function apply(deps: VaultDeps, store: VaultStore, dto: ItemDto): Promise<void> {
  const epoch = store.epoch;
  await judgeServed(deps, store, dto);
  if (store.epoch !== epoch) return;
  // The mark on the accepted copy goes with the held revision it stood for, however that one left.
  const item = store.items.get(dto.id);
  if (!item?.held || item.owner !== dto.owner || store.held.get(dto.id)?.verdict === 'held') return;
  store.items.set(dto.id, { ...item, held: false });
}

async function judgeServed(deps: VaultDeps, store: VaultStore, dto: ItemDto): Promise<void> {
  // A lock or sign-out resets the store while this waits: nothing is kept after that, not an item
  // that did not open for want of the keys, and not a floor.
  const epoch = store.epoch;
  const stale = (): boolean => store.epoch !== epoch;
  const found = store.items.get(dto.id);
  // The same id under another owner is another thing: it never takes the place of what is held,
  // and never deletes it. The account's own vault comes first.
  if (found && found.owner !== dto.owner && (spaceOf(dto.owner) !== null || dto.deleted)) {
    deps.served?.(dto, false);
    return;
  }
  const current = found?.owner === dto.owner ? found : undefined;
  // What is served now stands in for an earlier revision kept aside.
  const aside = store.held.get(dto.id);
  if (aside && aside.dto.revision <= dto.revision) store.held.delete(dto.id);
  const floor = await floorOf(deps, store, dto.owner);
  if (stale()) return;
  if (store.restoring.has(dto.owner)) {
    outrank(store, dto.owner, dto.id, dto.revision);
    if ((floor.get(dto.id)?.revision ?? 0) > dto.revision) {
      floor.delete(dto.id);
      store.dirtyFloors.add(dto.owner);
    }
  }
  // Where the copy accepted before sits: the writer of this one must have edit there as well.
  let verdict = await deps.writes?.verdict(dto, current?.collectionId ?? floor.get(dto.id)?.collection);
  if (stale()) return;
  const kept = floor.get(dto.id);
  const before = signedEntry(kept);
  // Ahead of who signed it: a held revision raises no floor and takes no item's place.
  if (verdict !== 'invalid') {
    const held = await heldByKeys(deps, store, floor, before, dto, current);
    if (stale()) return;
    if (held === 'keep') {
      deps.served?.(dto, false, verdict);
      return;
    }
    if (held === 'hold' || held === 'ahead') {
      await hold(deps, store, floor, dto, 'held', held === 'ahead' ? { ahead: true } : {});
      return;
    }
  }
  // A write signed by a member taken out of the space counts only as the copy accepted before:
  // anything else may have been made after, by whoever holds their key.
  let former = false;
  if (verdict === 'former') {
    const accepted = await acceptedBefore(deps, store, floor, before, dto);
    if (stale()) return;
    if (!accepted) {
      await hold(deps, store, floor, dto, 'former');
      return;
    }
    verdict = 'signed';
    former = true;
  }
  // A second signed copy of a space's item at the listed revision (two servers, one revision) is
  // taken only when the listed copy is served beside it, and held otherwise (kemlock-core).
  let beside = false;
  if (verdict === 'signed' && !former && !dto.deleted && spaceOf(dto.owner) !== null) {
    const entry = await manifestEntry(deps, store, dto.owner, dto.id);
    if (stale()) return;
    if (entry && !entry.deleted && !isBlank(entry) && entry.revision === dto.revision) {
      const other = entry.hash !== (await dtoHash(dto)) && !(await isFloorCopy(before, dto));
      if (stale()) return;
      if (other) {
        beside = await shownBeside(deps, store, dto, entry, current?.collectionId ?? kept?.collection);
        if (stale()) return;
        if (!beside) {
          await hold(deps, store, floor, dto, 'sibling');
          return;
        }
      }
    }
  }
  if (verdict === 'signed') {
    store.signedOwners.add(dto.owner);
    const known = signedEntry(floor.get(dto.id));
    if (!former && (!known || known.revision <= dto.revision)) {
      const hash = await dtoHash(dto);
      if (stale()) return;
      // At the same revision the pin moves to a signed sibling: it is the head now, and must
      // still be taken in once its writer has left the space.
      if (
        known?.revision !== dto.revision ||
        (hash !== undefined && (known.hash !== hash || Boolean(known.deleted) !== dto.deleted)) ||
        known.collection !== floorEntry(dto, hash).collection
      ) {
        floor.set(dto.id, floorEntry(dto, hash));
        store.dirtyFloors.add(dto.owner);
      }
    }
  }
  const floored = signedEntry(floor.get(dto.id));
  // At the revision held, only a current member's signed copy replaces it: a sibling the server
  // now serves as the head. A copy that never opened holds nothing, and is tried again.
  if (
    current &&
    (current.revision > dto.revision ||
      (current.revision === dto.revision && current.opened !== false && (verdict !== 'signed' || former)))
  ) {
    // Not taken in, but the keeper still wants to know what the server served: an older copy is
    // exactly what it watches for.
    deps.served?.(dto, false, verdict);
    return;
  }
  // A signed revision behind what this browser accepted is an old copy served again, and a live one
  // over a deletion it saw is a deleted item come back: only the accepted list can say otherwise
  // (an id made again once the server had dropped its tombstone).
  if (
    verdict === 'signed' &&
    !former &&
    before &&
    (dto.revision < before.revision || (before.deleted && !dto.deleted && dto.revision <= before.revision))
  ) {
    const listed = await listedExactly(deps, store, dto);
    if (stale()) return;
    if (!listed) {
      // The floor must not come to say that this copy was accepted.
      if (kept) floor.set(dto.id, kept);
      else floor.delete(dto.id);
      store.dirtyFloors.add(dto.owner);
      await hold(deps, store, floor, dto, 'older');
      return;
    }
    const hash = await dtoHash(dto);
    if (stale()) return;
    floor.set(dto.id, floorEntry(dto, hash));
    store.dirtyFloors.add(dto.owner);
  }
  // A signature that fails is never taken in.
  if (verdict === 'invalid') {
    deps.served?.(dto, false, verdict);
    deps.rejected?.(dto, verdict);
    return;
  }
  // Once this browser has seen the owner sign (the floor, kept across reloads, or `signedOwners`),
  // and in a space always (kemlock-core: a new browser has seen no signature, and a server can
  // leave every one out), an unsigned or unverifiable revision is taken in only when something
  // signed names exactly it.
  // An app that can't sign writes, then signs the manifest that lists what it wrote; a server can
  // make neither.
  if (
    (verdict === 'unsigned' || verdict === 'unknown') &&
    (floored !== undefined || store.signedOwners.has(dto.owner) || spaceOf(dto.owner) !== null)
  ) {
    let refused = floored !== undefined && dto.revision < floored.revision;
    if (!refused && verdict === 'unsigned') refused = await signedOnly(deps, store, dto.owner);
    if (stale()) return;
    if (refused) {
      deps.served?.(dto, false, verdict);
      deps.rejected?.(dto, verdict);
      return;
    }
    const vouched = (await isFloorCopy(floored, dto)) || (await listedExactly(deps, store, dto));
    if (stale()) return;
    if (!vouched) {
      await hold(deps, store, floor, dto, verdict);
      return;
    }
  }
  if (dto.deleted) {
    store.items.delete(dto.id);
    store.deletedServed.set(`${dto.owner}|${dto.id}`, dto.revision);
    // Deleted since it was held: not to be written back.
    if ((store.beforeFullSync.get(dto.id)?.revision ?? dto.revision) < dto.revision) store.beforeFullSync.delete(dto.id);
    store.unopened.delete(dto.id);
    deps.served?.(dto, false, verdict);
    deps.taken?.(dto);
    return;
  }
  const item = await openDto(
    deps.crypto,
    dto,
    deps.ensureSpaceKeys,
    () => acceptedBefore(deps, store, floor, before, dto),
    deps.reloadSpaceKeys,
  );
  if (stale()) return;
  // What is already held at this revision was judged, or written, here.
  if (item && current?.revision !== dto.revision) {
    const old = await oldCopyOfDeleted(deps, store, dto, item);
    if (stale()) return;
    if (old) {
      // The floor must not come to say that this copy was accepted.
      if (kept) floor.set(dto.id, kept);
      else floor.delete(dto.id);
      store.dirtyFloors.add(dto.owner);
      await hold(deps, store, floor, dto, 'older', { oldCopy: true });
      return;
    }
  }
  // A copy taken beside the listed one that doesn't open never takes the place of one that did.
  if (beside && item && !item.opened && current && current.opened !== false) {
    if (kept) floor.set(dto.id, kept);
    else floor.delete(dto.id);
    store.dirtyFloors.add(dto.owner);
    await hold(deps, store, floor, dto, 'sibling');
    return;
  }
  const space = spaceOf(dto.owner);
  if (item && space !== null && item.opened && deps.isUnsignedKey?.(space, dto.collectionId ?? undefined)) {
    item.unsignedKey = true;
  }
  const readOnlyKey =
    space !== null && item?.opened ? deps.readOnlyKey?.(space, dto.collectionId ?? undefined) : undefined;
  if (item && readOnlyKey) item.readOnlyKey = readOnlyKey;
  if (item && verdict === 'unsigned') item.unsigned = true;
  if (item && verdict === 'unknown') item.unverified = true;
  deps.served?.(dto, item?.opened === true, verdict);
  if (item) store.items.set(item.id, item);
  if (item && verdict !== 'signed') notePlace(store, floor, dto);
  if (item && space !== null && !item.opened) {
    store.unopened.set(dto.id, dto);
  } else {
    store.unopened.delete(dto.id);
  }
  deps.taken?.(dto);
}

/**
 * Whether the running sync's answer also holds the listed copy of a space's item beside `head`,
 * signed by someone who may write the item's collection (docs/crypto.md, "Signed item writes",
 * "What each party checks"). Both versions are then on the server and nothing is hidden, so the
 * head may be taken although the list names the other. `head` itself was verified by the caller.
 */
async function shownBeside(
  deps: VaultDeps,
  store: VaultStore,
  head: ItemDto,
  listedEntry: { revision: number; hash: string },
  from: string | undefined,
): Promise<boolean> {
  for (const version of store.siblings.get(head.id) ?? []) {
    if (
      version.id !== head.id ||
      version.owner !== head.owner ||
      version.deleted ||
      (version as ServedItemDto).held === true ||
      version.revision !== listedEntry.revision ||
      version.collectionId !== head.collectionId ||
      (await dtoHash(version)) !== listedEntry.hash
    ) {
      continue;
    }
    if ((await deps.writes?.verdict(version, from)) === 'signed') return true;
  }
  return false;
}

/** Whether nothing of an owner is to be taken in now, asked once for each owner of a sync. */
function heldOwners(deps: VaultDeps): (owner: string) => Promise<boolean> {
  const asked = new Map<string, Promise<boolean>>();
  return (owner) => {
    const space = spaceOf(owner);
    if (space === null || !deps.spaceHeld) return Promise.resolve(false);
    let answer = asked.get(space);
    if (!answer) asked.set(space, (answer = deps.spaceHeld(space).catch(() => false)));
    return answer;
  };
}

/** Takes in what waited for a space that nothing holds back any more. */
async function takeWaiting(
  deps: VaultDeps,
  store: VaultStore,
  judged: ReadonlySet<string>,
  held: (owner: string) => Promise<boolean>,
): Promise<void> {
  const epoch = store.epoch;
  for (const [id, dto] of [...store.waiting]) {
    if (store.epoch !== epoch) return;
    if (judged.has(id) || (await held(dto.owner))) continue;
    store.waiting.delete(id);
    await apply(deps, store, dto);
  }
}

/**
 * Judges again what earlier syncs held: a newer manifest, a member list that could be read at
 * last or a space now trusted may vouch for it. `judged` were served by this sync already.
 */
async function judgeHeld(
  deps: VaultDeps,
  store: VaultStore,
  judged: ReadonlySet<string>,
  held: (owner: string) => Promise<boolean>,
): Promise<void> {
  const epoch = store.epoch;
  for (const [id, { dto, verdict }] of [...store.held]) {
    if (store.epoch !== epoch) return;
    if (judged.has(id) || (await held(dto.owner))) continue;
    const current = store.items.get(id);
    // This browser has written past it since. What the server holds back stays at the revision
    // accepted here until it is written again.
    if (current && (current.revision > dto.revision || (current.revision === dto.revision && verdict !== 'held'))) {
      store.held.delete(id);
      continue;
    }
    await apply(deps, store, dto);
  }
}

/** Tries again the space items that did not open, those of this sync apart. */
async function retryUnopened(
  deps: VaultDeps,
  store: VaultStore,
  judged: ReadonlySet<string>,
  held: (owner: string) => Promise<boolean>,
): Promise<void> {
  const epoch = store.epoch;
  for (const [id, dto] of [...store.unopened]) {
    if (store.epoch !== epoch) return;
    if (judged.has(id) || (await held(dto.owner))) continue;
    const current = store.items.get(id);
    // Gone, opened or written past since.
    if (!current || current.opened !== false || current.revision > dto.revision) {
      store.unopened.delete(id);
      continue;
    }
    await apply(deps, store, dto);
  }
}

/**
 * Drops what the store holds of spaces the account has left or was removed from: the server stops
 * sending them and sends no deletions.
 */
async function dropLeftSpaces(deps: VaultDeps, store: VaultStore): Promise<void> {
  if (!deps.memberSpaces || !store.snapshot().some((item) => spaceOf(item.owner) !== null)) return;
  const epoch = store.epoch;
  let member: ReadonlySet<string>;
  try {
    member = await deps.memberSpaces();
  } catch {
    return;
  }
  if (store.epoch !== epoch) return;
  const left = (owner: string): boolean => {
    const space = spaceOf(owner);
    return space !== null && !member.has(space);
  };
  for (const [id, item] of store.items) if (left(item.owner)) store.items.delete(id);
  for (const [id, dto] of store.unopened) if (left(dto.owner)) store.unopened.delete(id);
  for (const [id, { dto }] of store.held) if (left(dto.owner)) store.held.delete(id);
  for (const [id, dto] of store.waiting) if (left(dto.owner)) store.waiting.delete(id);
}

/** Of items with the same id, the one with the highest revision. */
export function newestOf(items: readonly VaultItem[]): VaultItem[] {
  const out = new Map<string, VaultItem>();
  for (const item of items) if ((out.get(item.id)?.revision ?? 0) < item.revision) out.set(item.id, item);
  return [...out.values()];
}

/** Pulls every change since the stored cursor (everything, the first time) into the store. */
export async function syncVault(deps: VaultDeps, store: VaultStore): Promise<VaultItem[]> {
  deps.writes?.beginSync();
  deps.spaceKeysSync?.();
  manifests.delete(store);
  deletions.delete(store);
  signedOnlyOwners.delete(store);
  store.siblings.clear();
  /** The ids this sync served: what was held of others is judged again at the end. */
  const judged = new Set<string>();
  // A lock or sign-out resets the store: this sync then stops, and leaves the cursor unset so the
  // next one asks for everything.
  let epoch = store.epoch;
  let since = store.cursor;
  let lastCursor = store.cursor;
  const deferredSpace: ItemDto[] = [];
  for (;;) {
    let result: SyncResult;
    try {
      result = await deps.api.sync(since, 500);
    } catch (error) {
      if (isApiError(error, 'full-sync-required') && since !== undefined && store.epoch === epoch) {
        const held = [...store.beforeFullSync.values(), ...store.items.values()];
        const had = newestOf(held);
        // Sealed in this browser before the page lets go of it: a lock or a reload loses nothing.
        // Both copies of an item where there are two: the lower revision can be the newer one.
        await deps.putBy?.(held).catch(() => undefined);
        if (store.epoch !== epoch) return store.snapshot();
        store.reset();
        for (const item of had) store.beforeFullSync.set(item.id, item);
        epoch = store.epoch;
        deps.onReset?.();
        deferredSpace.length = 0;
        since = undefined;
        lastCursor = undefined;
        continue;
      }
      throw error;
    }
    if (result.notModified) break;
    // Listed on the last page (an older server lists them on each): the last page's word stands.
    store.siblings.clear();
    for (const set of result.page.siblings ?? []) store.siblings.set(set.itemId, set.versions);
    // Process personal items first across all pages (signed before unsigned) and defer space items
    // until personal metadata (such as `chainedSpaces` in the `settings` item) is opened.
    const personal = result.page.items.filter((dto) => spaceOf(dto.owner) === null);
    const orderedPersonal = [
      ...personal.filter((dto) => Boolean(dto.writeSignature)),
      ...personal.filter((dto) => !dto.writeSignature),
    ];
    for (const dto of orderedPersonal) {
      if (store.epoch !== epoch) return store.snapshot();
      judged.add(dto.id);
      await apply(deps, store, dto);
    }
    for (const dto of result.page.items) {
      if (spaceOf(dto.owner) !== null) deferredSpace.push(dto);
    }
    // Kept page by page: what was seen signed outlasts a later page that never arrives.
    await keepFloors(deps, store);
    if (store.epoch !== epoch) return store.snapshot();
    lastCursor = result.page.cursor;
    since = result.page.cursor;
    if (!result.page.more) break;
  }
  if (store.epoch !== epoch) return store.snapshot();
  deps.onPersonalSynced?.();
  const spaceWaits = heldOwners(deps);
  if (deferredSpace.length > 0) {
    const orderedSpace = [
      ...deferredSpace.filter((dto) => Boolean(dto.writeSignature)),
      ...deferredSpace.filter((dto) => !dto.writeSignature),
    ];
    for (const dto of orderedSpace) {
      if (store.epoch !== epoch) return store.snapshot();
      judged.add(dto.id);
      if (await spaceWaits(dto.owner)) {
        store.waiting.set(dto.id, dto);
        continue;
      }
      store.waiting.delete(dto.id);
      await apply(deps, store, dto);
    }
  }
  if (store.epoch !== epoch) return store.snapshot();
  await takeWaiting(deps, store, judged, spaceWaits);
  if (store.epoch !== epoch) return store.snapshot();
  await judgeHeld(deps, store, judged, spaceWaits);
  if (store.epoch !== epoch) return store.snapshot();
  await retryUnopened(deps, store, judged, spaceWaits);
  if (store.epoch !== epoch) return store.snapshot();
  await dropLeftSpaces(deps, store);
  if (store.epoch !== epoch) return store.snapshot();
  await keepFloors(deps, store);
  if (store.epoch !== epoch) return store.snapshot();
  store.siblings.clear();
  store.cursor = lastCursor;
  return store.snapshot();
}

export function isTrashed(item: VaultItem): boolean {
  return Boolean(item.data?.trashedAt);
}

/** When a trashed item goes for good. */
export function goneOn(item: VaultItem): Date | null {
  const at = item.data?.trashedAt;
  if (!at) return null;
  const date = new Date(at);
  if (Number.isNaN(date.getTime())) return null;
  date.setUTCDate(date.getUTCDate() + TRASH_DAYS);
  return date;
}

export interface SaveInput {
  /** The item being edited; absent for a new one. */
  existing?: VaultItem;
  /** The id of a new item whose id is not random (the account's report settings); ignored for an edit. */
  id?: string;
  kind: string;
  /** `user:<uuid>` for a new item, or `space:<uuid>` to make it in a space; an edit keeps its owner. */
  owner: string;
  /** The collection of a new item of a space; an edit keeps its own. */
  collectionId?: string | undefined;
  /**
   * Moves an item of a space to another collection of the same space: it keeps its id, and is
   * sealed again under the new collection's key. Only for an `existing` item of a space.
   */
  recollect?: string | undefined;
  /** The fields the form owns; other fields of `existing.data` survive. */
  fields: ItemData;
  /**
   * The item is an entry of the Klavidor app (a key or a contact): it carries its own `id`, the
   * item's, and `addedAt` and `updatedAt` as epoch milliseconds, as the app reads them.
   */
  entry?: boolean;
  /**
   * The `updatedAt` to write, in epoch ms, instead of now. For a write nobody asked for, which must
   * not pass for a later change than those other devices made (`saveBatch` only).
   */
  at?: number | undefined;
  /**
   * The second half of an item's first save, once its files are up: the half before it is no earlier
   * version (`saveItem` only).
   */
  completesFirst?: boolean;
}

/** Seals and stores one item. A new item is revision 1; an edit is the previous revision plus one. */
export async function saveItem(
  deps: VaultDeps,
  store: VaultStore,
  input: SaveInput,
): Promise<VaultItem> {
  const { existing } = input;
  if (existing?.held) throw new ItemHeldError();
  // A lock or sign-out while this waits empties the store: nothing opened goes back into it.
  const epoch = store.epoch;
  const id = existing?.id ?? input.id ?? (deps.newId ?? (() => globalThis.crypto.randomUUID()))();
  const revision = existing ? existing.revision + 1 : 1;
  const owner = existing?.owner ?? input.owner;
  const now = deps.now?.() ?? new Date();
  const data = sealedData(existing, id, input.fields, now, input.completesFirst);
  // The apps read a missing `addedAt` as 1970: an entry of theirs always has one, and so does every
  // new item a person makes, copies included. The account's own data (`settings`) is left as it is.
  const made = !existing && !isHiddenKind(input.kind);
  if ((input.entry || made) && typeof data['addedAt'] !== 'number') data['addedAt'] = now.getTime();
  const collectionId = input.recollect ?? existing?.collectionId ?? input.collectionId;
  const sealed = await sealFor(deps.crypto, {
    id,
    owner,
    kind: input.kind,
    revision,
    json: JSON.stringify(data),
    collectionId,
  });
  const dto: ItemDto = {
    id,
    owner,
    kind: input.kind,
    format: 'kem1',
    revision,
    keyVersion: sealed.keyVersion,
    ciphertext: encodeB64(sealed.ciphertext),
    itemKey: encodeB64(sealed.itemKey),
    deleted: false,
    // An item of a space is written into its collection; an item of a vault has none.
    ...(spaceOf(owner) !== null && collectionId ? { collectionId } : {}),
  };
  await deps.api.putItem(dto, existing ? { ifMatch: existing.revision } : { ifNoneMatch: true });
  const saved: VaultItem = {
    id,
    owner,
    kind: input.kind,
    format: 'kem1',
    revision,
    keyVersion: sealed.keyVersion,
    ...(dto.collectionId ? { collectionId: dto.collectionId } : {}),
    data,
    sizes: { ciphertext: sealed.ciphertext.length, itemKey: sealed.itemKey.length },
  };
  if (store.epoch === epoch) store.items.set(id, saved);
  return saved;
}

/** Moves an item to the Trash: it stays, encrypted, with a `trashedAt` for 30 days. */
export function trashItem(deps: VaultDeps, store: VaultStore, item: VaultItem): Promise<VaultItem> {
  return saveItem(deps, store, {
    existing: item,
    kind: item.kind,
    owner: item.owner,
    fields: { trashedAt: (deps.now?.() ?? new Date()).toISOString() },
  });
}

export function restoreItem(
  deps: VaultDeps,
  store: VaultStore,
  item: VaultItem,
): Promise<VaultItem> {
  return saveItem(deps, store, {
    existing: item,
    kind: item.kind,
    owner: item.owner,
    fields: { trashedAt: undefined },
  });
}

export function tombstone(item: VaultItem): ItemDto {
  // A deletion is a write too: none goes out while the space's writes are held.
  if (deletionHeld(item)) throw new SpaceWritesHeldError();
  return {
    id: item.id,
    owner: item.owner,
    kind: item.kind,
    format: 'kem1',
    revision: item.revision + 1,
    keyVersion: item.keyVersion,
    deleted: true,
    ...(item.collectionId ? { collectionId: item.collectionId } : {}),
  };
}

function deletionHeld(item: VaultItem): boolean {
  const space = spaceOf(item.owner);
  return space !== null && spaceWritesHeld(space);
}

/** Deletes one item for good: a tombstone whose revision moves on, so every app sees it. */
export async function deleteForGood(
  deps: VaultDeps,
  store: VaultStore,
  item: VaultItem,
): Promise<void> {
  await deps.api.putItem(tombstone(item), { ifMatch: item.revision });
  store.items.delete(item.id);
}

/** Empties the Trash in batches of up to 500, all or none within a batch. */
export async function emptyTrash(
  deps: VaultDeps,
  store: VaultStore,
  items: VaultItem[],
): Promise<void> {
  // What a held space keeps stays in the Trash, and doesn't keep the rest of it there.
  const free = items.filter((item) => !deletionHeld(item));
  for (let i = 0; i < free.length; i += 500) {
    const batch = free.slice(i, i + 500);
    await deps.api.putBatch({
      writes: batch.map((item) => ({ expectedRevision: item.revision, item: tombstone(item) })),
    });
    for (const item of batch) store.items.delete(item.id);
  }
  if (free.length < items.length) throw new SpaceWritesHeldError();
}

/** What to show for an item that has no readable name. */
export function itemName(item: VaultItem): string {
  const data = item.data;
  const text = (key: string) => (typeof data?.[key] === 'string' ? (data[key] as string) : '');
  // A note's name is `title` in the apps; `name` is what the web vault wrote alone before.
  if (item.kind === 'note' && text('title') !== '') return text('title');
  const name = data?.name;
  if (typeof name === 'string' && name !== '') return name;
  // A passkey an app made is named by its label, then its site, as core's `displayName` does.
  if (item.kind === 'passkey') {
    return text('label').trim() || text('rpName').trim() || text('rpId') || item.kind;
  }
  // The app's one-time codes and backup codes have no `name`: an issuer and account, a service.
  const code = [text('issuer'), text('label')].filter((part) => part !== '').join(': ');
  return code || text('serviceName') || item.kind;
}

export function loginOf(item: VaultItem): { username: string; password: string; urls: string[] } {
  const data: ItemData = item.data ?? {};
  const username = data['username'];
  const password = data['password'];
  const rawUrls = data['urls'];
  return {
    username: typeof username === 'string' ? username : '',
    password: typeof password === 'string' ? password : '',
    urls: Array.isArray(rawUrls) ? rawUrls.filter((u): u is string => typeof u === 'string') : [],
  };
}

export function noteOf(item: VaultItem): string {
  const text = item.data?.['text'];
  return typeof text === 'string' ? text : '';
}

/** The accepted manifests read during one sync, by owner: asked once per owner, however many items. */
const manifests = new WeakMap<VaultStore, Map<string, Promise<(Manifest & { byFormer?: boolean }) | null>>>();

/** What `deps.signedOnly` answered during one sync, by owner. */
const signedOnlyOwners = new WeakMap<VaultStore, Map<string, Promise<boolean>>>();

function signedOnly(deps: VaultDeps, store: VaultStore, owner: string): Promise<boolean> {
  if (!deps.signedOnly) return Promise.resolve(false);
  let byOwner = signedOnlyOwners.get(store);
  if (!byOwner) {
    byOwner = new Map();
    signedOnlyOwners.set(store, byOwner);
  }
  let asked = byOwner.get(owner);
  if (!asked) {
    asked = deps.signedOnly(owner).catch(() => false);
    byOwner.set(owner, asked);
  }
  return asked;
}

/** The accepted manifest of an owner, asked once a sync. */
async function listOf(
  deps: VaultDeps,
  store: VaultStore,
  owner: string,
): Promise<(Manifest & { byFormer?: boolean }) | null> {
  if (!deps.acceptedManifest) return null;
  let byOwner = manifests.get(store);
  if (!byOwner) {
    byOwner = new Map();
    manifests.set(store, byOwner);
  }
  let asked = byOwner.get(owner);
  if (!asked) {
    asked = deps.acceptedManifest(owner).catch(() => null);
    byOwner.set(owner, asked);
  }
  return asked;
}

/** Each list's entries by item id, made once: a large vault asks for many. */
const listed = new WeakMap<Manifest, Map<string, Manifest['entries'][number]>>();

/** The accepted manifest's entry for an item, when there is one. */
async function manifestEntry(
  deps: VaultDeps,
  store: VaultStore,
  owner: string,
  id: string,
): Promise<Manifest['entries'][number] | undefined> {
  const list = await listOf(deps, store, owner);
  if (!list) return undefined;
  let entries = listed.get(list);
  if (!entries) listed.set(list, (entries = new Map(list.entries.map((entry) => [entry.id, entry]))));
  return entries.get(id);
}

/**
 * Pins an item's floor to a revision this browser has just written itself, which the server holds:
 * after a restore its revisions start again, and what was seen before says nothing of this one.
 * Only for the caller's own write, or the same body served back.
 */
export async function pinFloor(deps: VaultDeps, store: VaultStore, dto: ItemDto): Promise<void> {
  const epoch = store.epoch;
  const hash = await dtoHash(dto);
  const floor = await floorOf(deps, store, dto.owner);
  if (store.epoch !== epoch) return;
  outrank(store, dto.owner, dto.id, 0);
  floor.set(dto.id, floorEntry(dto, hash));
  store.signedOwners.add(dto.owner);
  store.dirtyFloors.add(dto.owner);
  await keepFloors(deps, store);
}

/** Drops what is remembered of an item that is about to be written anew. */
export async function forgetFloor(deps: VaultDeps, store: VaultStore, owner: string, id: string): Promise<void> {
  const floor = await floorOf(deps, store, owner);
  outrank(store, owner, id, 0);
  if (!floor.delete(id)) return;
  store.dirtyFloors.add(owner);
  await keepFloors(deps, store);
}
