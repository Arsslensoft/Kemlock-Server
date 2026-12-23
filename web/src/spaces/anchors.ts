// What this browser remembers about spaces, kept for the account and sealed by its worker:
//
//  - the **anchor** of each space's chain (docs/crypto.md, "Hash link": the `seq` and `epoch` of the
//    last record it accepted, and the link of every record up to it). It is why a server can't roll
//    a chain back, fork it, or serve another one, unnoticed, and its presence says first contact was
//    done for that space, so it is only ever stored after the person compared the fingerprint (or
//    the chain is the account's own);
//  - the **pins**: members whose fingerprint a person compared in this browser. A member's
//    confirmation vouches for another member's keys only when the confirmer is me or a pinned one;
//  - what a server **restored from a backup** needs ("Restored server"): the shorter chains the
//    person accepted, and who was in each space by the last chain verified here.
//
// Both live in IndexedDB, in a database of their own, keyed by account and space or member, and
// each value is sealed by the worker under the account's user key (`sealLocal`), bound to its key:
// the server can't reach them, and a script that can write to IndexedDB can't make a value the
// worker opens. A value that doesn't open, or isn't what it should be, is an error, never "none":
// a space whose anchor was damaged is "can't be checked", not a space met for the first time.
//
// A rotation of the account's root key (docs/crypto.md, "Rotating the root key") changes the key they
// are sealed under. The rotating browser seals them again (`resealAll`, registered in `local/`); one
// that did not rotate finds them unreadable. Each account has a canary value beside them, sealed
// the same way: when the canary does not open either, the keys changed, and the account's values
// are dropped, so every space is met again (first contact), which is the safe way to lose them.
// A value that does not open while the canary does is damaged, and is still an error.
//
// Where IndexedDB isn't available (private windows in some browsers) they last until the page
// closes, and first contact and comparisons are asked again next time: safe, only more asking.
import { type ChainAnchor, type ChainAnchorOwner, type ChainAnchorPromotion, CryptoError } from '@/crypto/types';
import { assertKeysOf, withKeys } from '@/local/gate';
import { type Reseal, registerLocalStore } from '@/local/registry';

/** What seals and opens a value for the unlocked account: the crypto worker. */
export interface LocalSeal {
  sealLocal(label: string, text: string): Promise<string>;
  openLocal(label: string, sealed: string): Promise<string>;
}

export interface AnchorStore {
  load(account: string, space: string): Promise<ChainAnchor | undefined>;
  /**
   * Replaces the anchor of a space, unless the one kept is further along: an anchor never goes
   * back, except by a fence ("Epochs"), which `afterFence` says this is.
   */
  save(account: string, space: string, anchor: ChainAnchor, afterFence?: boolean): Promise<void>;
  /**
   * Whether this account has ever been served a chain for the space, whether or not first contact
   * was done: a space served with none after that is a chain taken back, not a space with none.
   */
  seen(account: string, space: string): Promise<boolean>;
  markSeen(account: string, space: string): Promise<void>;
  /** Forgets the anchor of a space: only once the person accepted a restored server's chain. */
  drop(account: string, space: string): Promise<void>;
}

/** One shorter chain the person accepted: it names the first record that was given up. */
export interface ChainRestore {
  seq: number;
  link: string;
  /** When it was accepted, in milliseconds since the epoch. */
  at: number;
  /** Counts the times the same record was given up. */
  generation: number;
  /** A chain holding that record was verified again: the server has it after all. */
  lifted?: boolean;
  /** The members this browser knew as removed who are in the space in the shorter chain. */
  returned?: string[];
  /** Those of them removed since, or whom the person chose to keep. */
  cleared?: string[];
  /**
   * Those of `returned` this browser couldn't compare, because what was lost couldn't all be told:
   * they may never have been removed.
   */
  unchecked?: string[];
}

/** Who was in a space by the last chain verified here: what a shorter chain is compared with. */
export interface KeptRoster {
  head: { seq: number; link: string };
  spaceKeyVersion: number;
  /** Each collection's key version. */
  collections: Record<string, number>;
  members: Record<string, { rank: number; in: boolean; access: Record<string, number> }>;
}

export interface RestoreMemory {
  restores: ChainRestore[];
  /**
   * The accepted shorter chain while its fingerprint hasn't been compared again: what is served
   * has to extend it, and no key is opened.
   */
  uncompared?: ChainAnchor;
  roster?: KeptRoster;
}

export interface RestoreStore {
  load(account: string, space: string): Promise<RestoreMemory>;
  save(account: string, space: string, memory: RestoreMemory): Promise<void>;
}

/**
 * The fingerprint of the bundle an account had at a key version, as this browser saw it vouched
 * (the account's own keys, or a space's member list) when it was the account's current one. A bundle
 * the server serves for an older version is taken only when it has this fingerprint: the server can
 * give a key version only the bundle this browser already saw it have
 * (docs/crypto.md, "Signed item writes", "Key versions").
 */
export interface BundlePinStore {
  load(account: string, writer: string, version: number): Promise<string | undefined>;
  /** Keeps the fingerprint for a version, unless one is kept: a version names one bundle. */
  save(account: string, writer: string, version: number, fingerprint: string): Promise<void>;
}

/** The members a person compared the fingerprint of, here. A pin is a fingerprint, 12 groups of 5 digits. */
export interface PinStore {
  /** The fingerprint pinned for a member, if any. */
  load(account: string, member: string): Promise<string | undefined>;
  /** Pins a member's fingerprint, replacing the one before. */
  save(account: string, member: string, fingerprint: string): Promise<void>;
}

/**
 * One item's signed floor: the highest revision seen with a valid write signature, pinned to the
 * ciphertext hash the manifest uses (or `TOMBSTONE_HASH` when deleted) and its `deleted` state.
 * Floors stored by earlier versions held only the revision number, so `hash` and `deleted` may be
 * absent until the item is seen again.
 */
export type FloorEntry = {
  revision: number;
  hash?: string;
  deleted?: boolean;
  /** A space item's collection, where a later writer must have edit too. */
  collection?: string;
  /**
   * Nothing signed was seen of this item: only the collection of the unsigned copy accepted is
   * remembered. It is no floor for anything else.
   */
  placeOnly?: boolean;
};

/**
 * The highest revision of each item of an owner that this browser has seen with a valid write
 * signature (docs/crypto.md, "Signed item writes"): an item id to its pinned floor entry. A newer
 * revision of such an item that comes without a signature is not taken in, after a reload or on a
 * fresh full sync as in the session that saw the signature, and a same-revision copy from a removed
 * member or under a marked key must match its hash and deleted state. It lives beside the anchors,
 * sealed the same way.
 */
export type SignedFloor = Record<string, FloorEntry>;

export interface FloorStore {
  /** The floor kept for an owner; empty when none is. */
  load(account: string, owner: string): Promise<SignedFloor>;
  save(account: string, owner: string, floor: SignedFloor): Promise<void>;
}

const DATABASE = 'kemlock-space-anchors';
const ANCHORS = 'anchors';
const PINS = 'pins';

const anchorKey = (account: string, space: string) => `anchor/${account}/${space}`;
const canaryKey = (account: string) => `canary/${account}`;
const SEEN_PREFIX = 'seen/';
const seenKey = (account: string, space: string) => `${SEEN_PREFIX}${account}/${space}`;
const pinKey = (account: string, member: string) => `pin/${account}/${member}`;
const floorKey = (account: string, owner: string) => `floor/${account}/${owner}`;
const restoreKey = (account: string, space: string) => `restore/${account}/${space}`;
const bundleKey = (account: string, writer: string, version: number) =>
  `bundle/${account}/${writer}/${version}`;

/**
 * Reads a kept floor from its text; anything that isn't one is an error. Earlier pages stored a
 * bare revision number per item; those are read as `{ revision }` with no hash so they remain
 * readable and get hash-pinned on the next sync.
 */
export function parseFloor(text: string): SignedFloor {
  const value: unknown = JSON.parse(text);
  if (typeof value !== 'object' || value === null || Array.isArray(value)) throw new Error('the kept floor is damaged');
  const floor: SignedFloor = {};
  for (const [id, raw] of Object.entries(value)) {
    if (typeof raw === 'number') {
      if (!Number.isSafeInteger(raw) || raw < 1) throw new Error('the kept floor is damaged');
      floor[id] = { revision: raw };
      continue;
    }
    if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
      throw new Error('the kept floor is damaged');
    }
    const { revision, hash, deleted, collection, placeOnly } = raw as Record<string, unknown>;
    if (!Number.isSafeInteger(revision) || (revision as number) < 1) {
      throw new Error('the kept floor is damaged');
    }
    if (hash !== undefined && (typeof hash !== 'string' || hash.length === 0)) {
      throw new Error('the kept floor is damaged');
    }
    if (deleted !== undefined && typeof deleted !== 'boolean') {
      throw new Error('the kept floor is damaged');
    }
    if (collection !== undefined && (typeof collection !== 'string' || collection.length === 0)) {
      throw new Error('the kept floor is damaged');
    }
    floor[id] = {
      revision: revision as number,
      ...(hash !== undefined ? { hash: hash as string } : {}),
      ...(deleted !== undefined ? { deleted: deleted as boolean } : {}),
      ...(collection !== undefined ? { collection: collection as string } : {}),
      ...(placeOnly === true ? { placeOnly: true } : {}),
    };
  }
  return floor;
}

/** Reads what is kept for restored servers; anything that isn't it is an error. */
export function parseRestoreMemory(text: string): RestoreMemory {
  const damaged = () => new Error('what is kept of a restore is damaged');
  const value = JSON.parse(text) as Partial<RestoreMemory> | null;
  if (typeof value !== 'object' || value === null || !Array.isArray(value.restores)) throw damaged();
  for (const restore of value.restores) {
    if (!Number.isSafeInteger(restore.seq) || !isText(restore.link) || !Number.isSafeInteger(restore.generation)) {
      throw damaged();
    }
    const lists = [restore.returned ?? [], restore.cleared ?? [], restore.unchecked ?? []];
    if (!lists.every((ids) => Array.isArray(ids) && ids.every(isText))) {
      throw damaged();
    }
  }
  return {
    restores: value.restores,
    ...(value.uncompared ? { uncompared: parseAnchor(JSON.stringify(value.uncompared)) } : {}),
    ...(value.roster ? { roster: value.roster } : {}),
  };
}

/** Whether `kept` is at least as far along as `next`, so `next` must not replace it. */
function further(kept: ChainAnchor | undefined, next: ChainAnchor): boolean {
  return kept !== undefined && kept.seq > next.seq;
}

const isText = (value: unknown): value is string => typeof value === 'string';

/**
 * Reads the owners of a kept anchor: the list the worker takes (`[{id, bundle}]`), or the record of
 * owner id to bundle hash an earlier page kept; undefined when there are none.
 */
function ownersOf(value: unknown): ChainAnchorOwner[] | undefined {
  if (value === undefined) return undefined;
  if (Array.isArray(value)) {
    const owners: ChainAnchorOwner[] = [];
    for (const owner of value) {
      if (typeof owner !== 'object' || owner === null) throw new Error('the kept anchor is damaged');
      const { id, bundle } = owner as Record<string, unknown>;
      if (!isText(id) || !isText(bundle)) throw new Error('the kept anchor is damaged');
      owners.push({ id, bundle });
    }
    return owners;
  }
  if (typeof value === 'object' && value !== null) {
    const entries = Object.entries(value);
    if (!entries.every(([, bundle]) => isText(bundle))) throw new Error('the kept anchor is damaged');
    return entries.map(([id, bundle]) => ({ id, bundle: bundle as string }));
  }
  throw new Error('the kept anchor is damaged');
}

/** Reads the promotions of a kept anchor: `[{home, promotion}]`, or the pairs an earlier page kept. */
function promotionsOf(value: unknown): ChainAnchorPromotion[] | undefined {
  if (value === undefined) return undefined;
  if (!Array.isArray(value)) throw new Error('the kept anchor is damaged');
  return value.map((promotion): ChainAnchorPromotion => {
    if (Array.isArray(promotion) && promotion.length === 2 && isText(promotion[0]) && isText(promotion[1])) {
      return { home: promotion[0], promotion: promotion[1] };
    }
    if (typeof promotion === 'object' && promotion !== null && !Array.isArray(promotion)) {
      const { home, promotion: hash } = promotion as Record<string, unknown>;
      if (isText(home) && isText(hash)) return { home, promotion: hash };
    }
    throw new Error('the kept anchor is damaged');
  });
}

/**
 * Reads a kept anchor from its text; anything that isn't one is an error. An anchor kept before it
 * carried owners and promotions is still one, and so is one kept in an earlier shape of them.
 */
export function parseAnchor(text: string): ChainAnchor {
  const value: unknown = JSON.parse(text);
  if (typeof value !== 'object' || value === null) throw new Error('the kept anchor is damaged');
  const v = value as Record<string, unknown>;
  if (
    !Number.isSafeInteger(v.seq) ||
    !Number.isSafeInteger(v.epoch) ||
    !Array.isArray(v.links) ||
    !v.links.every(isText)
  ) {
    throw new Error('the kept anchor is damaged');
  }
  const owners = ownersOf(v.owners);
  const promotions = promotionsOf(v.promotions);
  return {
    seq: v.seq as number,
    epoch: v.epoch as number,
    links: v.links as string[],
    ...(owners ? { owners } : {}),
    ...(promotions ? { promotions } : {}),
  };
}

/** The anchors and pins in memory: for tests, and the fallback when IndexedDB can't be used. */
export function memoryStores(): {
  anchors: AnchorStore;
  pins: PinStore;
  floors: FloorStore;
  bundles: BundlePinStore;
  restores: RestoreStore;
} {
  const restores = new Map<string, string>();
  const floors = new Map<string, SignedFloor>();
  const bundles = new Map<string, string>();
  const anchors = new Map<string, ChainAnchor>();
  const pins = new Map<string, string>();
  const seen = new Set<string>();
  return {
    anchors: {
      async load(account, space) {
        return anchors.get(anchorKey(account, space));
      },
      async save(account, space, anchor, afterFence = false) {
        const key = anchorKey(account, space);
        if (afterFence || !further(anchors.get(key), anchor)) anchors.set(key, anchor);
      },
      async seen(account, space) {
        return seen.has(seenKey(account, space));
      },
      async markSeen(account, space) {
        seen.add(seenKey(account, space));
      },
      async drop(account, space) {
        anchors.delete(anchorKey(account, space));
      },
    },
    restores: {
      async load(account, space) {
        const text = restores.get(restoreKey(account, space));
        return text === undefined ? { restores: [] } : parseRestoreMemory(text);
      },
      async save(account, space, memory) {
        restores.set(restoreKey(account, space), JSON.stringify(memory));
      },
    },
    pins: {
      async load(account, member) {
        return pins.get(pinKey(account, member));
      },
      async save(account, member, fingerprint) {
        pins.set(pinKey(account, member), fingerprint);
      },
    },
    floors: {
      async load(account, owner) {
        const kept = floors.get(floorKey(account, owner));
        if (!kept) return {};
        const out: SignedFloor = {};
        for (const [id, entry] of Object.entries(kept)) out[id] = { ...entry };
        return out;
      },
      async save(account, owner, floor) {
        const copy: SignedFloor = {};
        for (const [id, entry] of Object.entries(floor)) copy[id] = { ...entry };
        floors.set(floorKey(account, owner), copy);
      },
    },
    bundles: {
      async load(account, writer, version) {
        return bundles.get(bundleKey(account, writer, version));
      },
      async save(account, writer, version, fingerprint) {
        const key = bundleKey(account, writer, version);
        if (!bundles.has(key)) bundles.set(key, fingerprint);
      },
    },
  };
}

export function memoryAnchorStore(): AnchorStore {
  return memoryStores().anchors;
}

export function memoryPinStore(): PinStore {
  return memoryStores().pins;
}

export function memoryBundlePinStore(): BundlePinStore {
  return memoryStores().bundles;
}

export function memoryFloorStore(): FloorStore {
  return memoryStores().floors;
}

/** The account a key was made for: its second segment. */
function accountOf(key: string): string | undefined {
  return key.split('/')[1];
}

function request<T>(req: IDBRequest<T>): Promise<T> {
  return new Promise((resolve, reject) => {
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error ?? new Error('indexeddb'));
  });
}

function open(factory: IDBFactory): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const req = factory.open(DATABASE, 1);
    req.onupgradeneeded = () => {
      req.result.createObjectStore(ANCHORS);
      req.result.createObjectStore(PINS);
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error ?? new Error('indexeddb'));
    req.onblocked = () => reject(new Error('indexeddb'));
  });
}

/**
 * The anchors and pins in IndexedDB, sealed by `seal`. `factory` is injectable for tests. A read
 * or write that fails, and a value that doesn't open or isn't what it should be, is thrown.
 */
export function indexedDbStores(
  seal: LocalSeal,
  factory: IDBFactory = indexedDB,
): { anchors: AnchorStore; pins: PinStore; floors: FloorStore; bundles: BundlePinStore; restores: RestoreStore } {
  async function withStore<T>(
    name: string,
    mode: IDBTransactionMode,
    run: (store: IDBObjectStore) => IDBRequest<T>,
  ): Promise<T> {
    const db = await open(factory);
    try {
      return await request(run(db.transaction(name, mode).objectStore(name)));
    } finally {
      db.close();
    }
  }
  async function put(store: string, key: string, text: string): Promise<void> {
    const sealed = await seal.sealLocal(key, text);
    await withStore(store, 'readwrite', (s) => s.put(sealed, key));
  }
  /**
   * Drops every value kept for the account, the canary included, except the marks of a space that
   * was served a chain: those are sealed again under the keys the worker holds now. A mark holds
   * nothing but its own presence, and dropping it would let a server that is asked for the space
   * after a rotation on another device serve none, as a space that never had a chain.
   */
  async function forget(account: string): Promise<void> {
    const marks: string[] = [];
    for (const store of [ANCHORS, PINS]) {
      const keys: IDBValidKey[] = await withStore(store, 'readonly', (s) => s.getAllKeys());
      for (const key of keys) {
        if (typeof key === 'string' && accountOf(key) === account) {
          if (store === ANCHORS && key.startsWith(SEEN_PREFIX)) {
            marks.push(key);
            continue;
          }
          await withStore(store, 'readwrite', (s) => s.delete(key));
        }
      }
    }
    for (const key of marks) await put(ANCHORS, key, '1');
  }
  /**
   * Checks the account's canary against the keys the worker holds now. Missing: it is made (a store
   * from before canaries). Opens: `ok`. Does not open: the keys changed, so the account's values
   * are dropped, a new canary is made, and the answer is `stale`.
   */
  async function checkCanary(account: string): Promise<'ok' | 'stale'> {
    const key = canaryKey(account);
    const held: unknown = await withStore(ANCHORS, 'readonly', (s) => s.get(key));
    if (typeof held === 'string') {
      try {
        await seal.openLocal(key, held);
        return 'ok';
      } catch (error) {
        // Only a value that doesn't open says the keys changed. A locked or crashed worker says
        // nothing, and a lock during a sync must not drop what this browser keeps.
        if (!(error instanceof CryptoError && error.code === 'invalid')) throw error;
        // Nor do the keys of an account signed in since this was asked for.
        await assertKeysOf(account);
        await forget(account);
        await put(ANCHORS, key, '1');
        return 'stale';
      }
    }
    // Where nothing can be written what is kept is still read: the canary is made another time.
    await put(ANCHORS, key, '1').catch(() => undefined);
    return 'ok';
  }
  /** The text kept under a key, opened; undefined when nothing is kept, or the keys changed. */
  const read = (store: string, key: string): Promise<string | undefined> =>
    withKeys(accountOf(key), () => readNow(store, key));
  async function readNow(store: string, key: string): Promise<string | undefined> {
    const value: unknown = await withStore(store, 'readonly', (s) => s.get(key));
    if (value === undefined) return undefined;
    if (typeof value !== 'string') throw new Error('a kept value is damaged');
    const account = accountOf(key);
    let text: string;
    try {
      text = await seal.openLocal(key, value);
    } catch (error) {
      // After a rotation on another device nothing opens, and the canary doesn't either: ask again.
      if (account !== undefined && (await checkCanary(account)) === 'stale') return undefined;
      throw error;
    }
    if (account !== undefined && (await checkCanary(account)) === 'stale') return undefined;
    return text;
  }
  function write(store: string, key: string, text: string): Promise<void> {
    const account = accountOf(key);
    return withKeys(account, async () => {
      if (account !== undefined) await checkCanary(account);
      await put(store, key, text);
    });
  }
  const anchors: AnchorStore = {
    async load(account, space) {
      const text = await read(ANCHORS, anchorKey(account, space));
      return text === undefined ? undefined : parseAnchor(text);
    },
    async save(account, space, anchor, afterFence = false) {
      if (!afterFence && further(await this.load(account, space), anchor)) return;
      await write(ANCHORS, anchorKey(account, space), JSON.stringify(anchor));
    },
    async seen(account, space) {
      const key = seenKey(account, space);
      let text = await read(ANCHORS, key);
      // The read that finds the keys changed resets the store and keeps the mark, sealed again:
      // it is read once more after that.
      if (text === undefined) text = await read(ANCHORS, key);
      return text === '1';
    },
    async markSeen(account, space) {
      await write(ANCHORS, seenKey(account, space), '1');
    },
    async drop(account, space) {
      await withKeys(account, () => withStore(ANCHORS, 'readwrite', (s) => s.delete(anchorKey(account, space))));
    },
  };
  const restores: RestoreStore = {
    async load(account, space) {
      const text = await read(ANCHORS, restoreKey(account, space));
      return text === undefined ? { restores: [] } : parseRestoreMemory(text);
    },
    save: (account, space, memory) => write(ANCHORS, restoreKey(account, space), JSON.stringify(memory)),
  };
  const pins: PinStore = {
    load: (account, member) => read(PINS, pinKey(account, member)),
    save: (account, member, fingerprint) => write(PINS, pinKey(account, member), fingerprint),
  };
  const floors: FloorStore = {
    async load(account, owner) {
      const text = await read(ANCHORS, floorKey(account, owner));
      return text === undefined ? {} : parseFloor(text);
    },
    save: (account, owner, floor) => write(ANCHORS, floorKey(account, owner), JSON.stringify(floor)),
  };
  const bundles: BundlePinStore = {
    load: (account, writer, version) => read(ANCHORS, bundleKey(account, writer, version)),
    async save(account, writer, version, fingerprint) {
      const key = bundleKey(account, writer, version);
      if ((await read(ANCHORS, key)) === undefined) await write(ANCHORS, key, fingerprint);
    },
  };
  return { anchors, pins, floors, bundles, restores };
}

/**
 * Seals again, through `reseal`, every value kept for `account` in `factory`'s database (the canary
 * too). A value that doesn't open is left as it is. Used by a rotation, while the worker holds both
 * the old and the new keys.
 */
export async function resealIndexedDb(factory: IDBFactory, account: string, reseal: Reseal): Promise<void> {
  const db = await open(factory);
  try {
    for (const name of [ANCHORS, PINS]) {
      const keys = await request<IDBValidKey[]>(db.transaction(name, 'readonly').objectStore(name).getAllKeys());
      const values = await request<unknown[]>(db.transaction(name, 'readonly').objectStore(name).getAll());
      const moved: Array<[string, string]> = [];
      for (const [i, key] of keys.entries()) {
        const value = values[i];
        if (typeof key !== 'string' || accountOf(key) !== account || typeof value !== 'string') continue;
        try {
          moved.push([key, await reseal(key, value)]);
        } catch {
          // Does not open now: not this account's, or damaged. Left as it is.
        }
      }
      if (moved.length === 0) continue;
      await new Promise<void>((resolve, reject) => {
        const tx = db.transaction(name, 'readwrite');
        const objects = tx.objectStore(name);
        for (const [key, value] of moved) objects.put(value, key);
        tx.oncomplete = () => resolve();
        tx.onerror = () => reject(tx.error ?? new Error('indexeddb'));
        tx.onabort = () => reject(tx.error ?? new Error('indexeddb'));
      });
    }
  } finally {
    db.close();
  }
}

registerLocalStore({
  name: 'space-anchors',
  async resealAll(account, reseal) {
    if (typeof indexedDB === 'undefined') return;
    await resealIndexedDb(indexedDB, account, reseal);
  },
});

/** The stores the app uses: IndexedDB where there is one, memory otherwise. */
export function defaultStores(seal: LocalSeal): {
  anchors: AnchorStore;
  pins: PinStore;
  floors: FloorStore;
  bundles: BundlePinStore;
  restores: RestoreStore;
} {
  try {
    if (typeof indexedDB !== 'undefined') return indexedDbStores(seal);
  } catch {
    // Falls through to memory.
  }
  return memoryStores();
}
