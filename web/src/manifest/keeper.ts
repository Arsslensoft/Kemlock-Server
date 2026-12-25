// The web vault's use of the signed manifest (docs/crypto.md, "Signed manifest"). No React in here,
// so it is tested with fakes.
//
// What it does, for the account's own vault and for each space the account's items come from:
//
//   - keeps a ledger of what the server served of each item: its revision and the hash of its
//     ciphertext, tombstones included (`served`, from the vault as it takes in each sync page,
//     with whether the envelope opened; `wrote`, from this browser's own writes);
//   - after a sync (`verify`), fetches the owner's manifest, checks its signature (the account's
//     own sig1 key for its own vault; the signer's bundle for a space, through `spaceSigner`) and
//     its counter against the highest this browser has seen (`records`), and sorts the ledger
//     against it (compare.ts). A lower counter, a manifest that doesn't verify or one that has
//     gone missing, items older than their entry, missing items and deleted items that came back
//     are reported in `getWarning()`;
//   - after this browser's own writes (`wrote`), and only then, signs and `PUT`s the next manifest:
//     the last one accepted, with each opened item served at a higher revision taken in, at a
//     counter one above the highest known (compare.ts, `mergeEntries`, says what is never taken
//     in: a rollback, a hidden item, a tombstone the server made, a resurrection, anything flagged).
//
// The manifest is a floor, not a list the server must match exactly: other apps write items too,
// and what they write is newer than, or absent from, the last manifest, which is accepted.
import { isApiError } from '@/api/errors';
import { type ManifestDto, type ManifestsApi, currentCounter } from '@/api/manifests';
import type { ItemDto } from '@/api/types';
import type { CryptoPort } from '@/crypto-port';
import { decodeB64, encodeB64 } from '@/lib/b64url';
import {
  MAX_JUMP,
  type DeletedRecord,
  type Finding,
  tombstoneExpired,
  type Ledger,
  type Served,
  compareLedger,
  mergeEntries,
  recordDeleted,
  sameEntries,
} from './compare';
import {
  type Manifest,
  type ManifestEntry,
  TOMBSTONE_HASH,
  ciphertextHash,
  decodeManifest,
  encodeManifest,
  isBlank,
} from './format';
import type { WriteVerdict } from './writes';
import type { ManifestRecord, RecordStore } from './records';

/** What is wrong with a whole manifest. */
export type ManifestProblem =
  /** The server served a lower counter than this browser has seen, or another manifest at the same one. */
  | 'rolled-back'
  /** The one it served is not a manifest of this owner, or its signature does not verify. */
  | 'invalid'
  /** The server has none, though this browser has seen one. */
  | 'dropped'
  /**
   * A space's list is signed by someone who may write there no more, and the space has gone on
   * since. It clears when a member who may write syncs a change; a restore of the server would not
   * help.
   */
  | 'former-signer'
  /**
   * The space waits for first contact in this browser: until a person has compared its fingerprint
   * here nobody's signature counts, so its list can't be checked. Nothing speaks against the
   * server. Nothing of the space is taken in or signed, as for a list that is refused.
   */
  | 'uncompared';

/** What the page shows: nothing at all when everything matches. */
export interface ManifestWarning {
  /** After a restore: what the list to be signed would leave out, until the person agrees. */
  leftOut?: Array<{ owner: string; ids: string[] }>;
  manifests: Array<{ owner: string; problem: ManifestProblem }>;
  items: Array<Finding & { owner: string }>;
  /**
   * Revisions kept aside only because their space isn't checked in this browser yet, so their
   * signatures can't be: said calmly, and apart from `items`. They are held like any other, and
   * nothing is said of the server, for better or worse.
   */
  unchecked?: Array<Finding & { owner: string }>;
  /**
   * This browser could not store the signed list it made after a write (too big for the server,
   * a counter it would not go above, no network): until one is stored, a rollback or a hidden
   * item may go unseen.
   */
  publishFailed: boolean;
}

export const NO_WARNING: ManifestWarning = { manifests: [], items: [], publishFailed: false };

/** The most bytes a manifest may hold: the server refuses more (docs/crypto.md, "What the server checks"). */
export const MAX_MANIFEST_BYTES = 2 * 1024 * 1024;

/**
 * The bundle of the member who signed a space's manifest, or null when the space does not vouch
 * for that member. This is where the space chain's verified state plugs in: for a chained space
 * the answer must be the bundle the chain records for the signer, who must be `confirmed` with
 * `edit` on at least one collection (docs/crypto.md, "Using the state", Manifest). Until the
 * chain is verified in the web vault, `spaceSigner.ts` answers from the member list the server
 * serves, which is the server's word.
 */
export interface SpaceSigner {
  (
    space: string,
    signer: string,
    /**
     * For a write signature: a member taken out since, or one who has since lost the right to edit
     * `collection`, signed what they signed before.
     */
    options?: { former?: boolean; collection?: string | undefined; manifest?: { holdsOne: boolean } | undefined },
  ): Promise<Uint8Array | null>;
  /**
   * Whether the bundle it answers for a member other than this account is vouched: by the verified
   * space chain, or by keys this browser can trace to a confirmation. A signer that is only the
   * server's member list is not, and nothing is pinned from it (`writes.ts`): a pin would hold the
   * server to a bundle it made up.
   */
  vouched?: boolean;
  /**
   * Whether it answered for nobody in `space` last time because the space waits for first contact
   * in this browser: a write there can't be checked until a person has compared its fingerprint.
   */
  unchecked?: (space: string) => boolean;
  /**
   * Whether the signer it last answered for in `space` (and `collection`) may still write there
   * (`member`) or not any more (`removed`: taken out, or their edit gone). A write signed by the
   * latter counts only up to what this browser accepted before (`writes.ts`, `vault.ts`). Left out,
   * every signer is a member.
   */
  standing?: (space: string, signer: string, collection?: string) => 'member' | 'removed' | undefined;
  /**
   * After a former signer of a space's list was answered for: per collection of the chain, the first
   * key version made since they could write. Undefined while the space key hasn't been replaced
   * since.
   */
  formerSince?: (space: string, signer: string) => Record<string, number> | undefined;
}

export interface KeeperDeps {
  api: Pick<ManifestsApi, 'get' | 'put'>;
  crypto: Pick<CryptoPort, 'manifestSign' | 'manifestVerifyOwn' | 'manifestVerify'>;
  records: RecordStore;
  /** The signed-in account's id, or null. */
  accountId: () => string | null;
  spaceSigner: SpaceSigner;
  /**
   * The ids of the spaces the account is a confirmed member of now. Their manifests are checked
   * whether or not the sync served any item of them (a server that withholds all of a space's
   * items would otherwise go unseen), and a space not on the list is one the account has left: a
   * 404 for it is no manifest dropped. Without it, only spaces that served items are checked.
   */
  spaces?: () => Promise<string[]>;
  /**
   * Whether a removed member is back in the space after a restore: nothing of it is checked or
   * signed then (kemlock-core stops the run before it reads any item).
   */
  held?: (space: string) => Promise<boolean>;
  /** Whether the space waits for first contact in this browser: no signer of it can be named yet. */
  uncompared?: (space: string) => Promise<boolean>;
  now?: () => number;
  /** The most bytes a manifest may hold; the server's limit when left out. */
  maxBytes?: number;
  /** Runs `run` after `ms` and returns what cancels it. */
  schedule?: (run: () => void, ms: number) => () => void;
}

/** How long without a change in the ledger before a sync is checked again anyway. */
export const VERIFY_EVERY_MS = 5 * 60_000;
/** How long after a write the next manifest is signed, so a burst of writes is one manifest. */
export const PUBLISH_AFTER_MS = 2_000;
/** The longest wait before another try at storing a manifest. */
const RETRY_MAX_MS = 60_000;

function defaultSchedule(run: () => void, ms: number): () => void {
  const timer = setTimeout(run, ms);
  return () => clearTimeout(timer);
}

const isOwnVault = (owner: string): boolean => owner.startsWith('user:');

/** What the server served of an item, or null for one this can not vouch for. */
async function servedOf(
  dto: ItemDto,
  opened: boolean,
  own: boolean,
  verdict?: WriteVerdict | 'older' | 'sibling',
): Promise<Served | null> {
  // This browser's own writes are signed by it; what the server served is signed when its write
  // signature verified (writes.ts).
  const signed = own || verdict === 'signed';
  const under = dto.collectionId ? { collection: dto.collectionId, keyVersion: dto.keyVersion } : {};
  if (dto.deleted) {
    return { ...under, revision: dto.revision, hash: TOMBSTONE_HASH, deleted: true, opened: false, own, signed };
  }
  if (!dto.ciphertext) return null;
  try {
    const hash = await ciphertextHash(decodeB64(dto.ciphertext));
    return { ...under, revision: dto.revision, hash, deleted: false, opened: opened || own, own, signed };
  } catch {
    return null;
  }
}

/** The manifest this browser accepted last, from its record; null when it has none or can't read it. */
function recordedManifest(record: ManifestRecord | undefined): Manifest | null {
  if (!record) return null;
  try {
    return decodeManifest(decodeB64(record.manifest));
  } catch {
    return null;
  }
}

/** The served manifest is refused: nothing is signed over it until the person says why. */
class ManifestHeld extends Error {
  constructor() {
    super('the served manifest is refused');
    this.name = 'ManifestHeld';
  }
}

/** The list to be signed over a refused one would leave items out: the person is asked first. */
class LeftOut extends ManifestHeld {}

/** Nothing is signed for the space now: it is tried again when something of it changes. */
class Waiting extends ManifestHeld {}

/** The last list of `owner` that is good, and what of it vouches for an item. */
export interface AcceptedList {
  /** Why the served list is refused; then there is no list to go by. */
  problem?: ManifestProblem;
  manifest: Manifest | null;
  /** The list was signed by a member who may no longer write. */
  byFormer: boolean;
  /** The entries that vouch by themselves: all of them, but for a former writer's list. */
  vouched: ManifestEntry[];
  /** The ids this browser saw deleted. */
  deleted: DeletedRecord;
}

interface Checked {
  /** What to compare against and to build on: the newest manifest known to be good. */
  accepted: Manifest | undefined;
  /** The bytes of `accepted`, base64url. */
  acceptedBytes: string | undefined;
  /** Whether `accepted` is newer than the record: it must be stored. */
  fresh: boolean;
  /** The highest counter known, which the next manifest goes above. */
  floor: number;
  problem: ManifestProblem | undefined;
  record: ManifestRecord | undefined;
  key: string;
  /** Who signed the served list. */
  signer?: string;
  /** What this browser saw deleted, a restore forgetting the record included. */
  deleted: DeletedRecord;
  /** Whether `accepted` was signed by a former writer, and the last list before it that wasn't. */
  byFormer: boolean;
  trusted: string | undefined;
  /** The entries of a list that is signed over after a restore, for what can be carried of it. */
  refusedEntries: ManifestEntry[];
}

/** A list's entries by id, from its bytes; none when there are none or they can't be read. */
function entriesOf(bytes: string | undefined): Map<string, ManifestEntry> {
  let list: Manifest | null = null;
  try {
    list = bytes ? decodeManifest(decodeB64(bytes)) : null;
  } catch {
    list = null;
  }
  return new Map((list?.entries ?? []).map((entry) => [entry.id, entry]));
}

const listBytes = (owner: string, counter: number, entries: ManifestEntry[]): string =>
  encodeB64(encodeManifest({ owner, counter, entries }));

/** For each blank entry of `list`, what `before` said of that revision: it was accepted here. */
function knownFor(list: Manifest, before: ReadonlyMap<string, ManifestEntry>): string | undefined {
  const known = list.entries.flatMap((entry) => {
    const was = before.get(entry.id);
    return isBlank(entry) && was && !was.deleted && !isBlank(was) && was.revision === entry.revision ? [was] : [];
  });
  return known.length > 0 ? listBytes(list.owner, list.counter, known) : undefined;
}

/**
 * The entries of `checked` that vouch by themselves. A former writer's vouch for nothing that
 * wasn't accepted before them (kemlock-core); a blank entry vouches for the copy this browser was
 * told of at its revision before.
 */
function vouchedEntries(checked: Pick<Checked, 'accepted' | 'byFormer' | 'trusted'>): ManifestEntry[] {
  const entries = checked.accepted?.entries ?? [];
  const known = entriesOf(checked.trusted);
  if (!checked.byFormer) {
    return entries.map((entry) => {
      const was = known.get(entry.id);
      return isBlank(entry) && was && !was.deleted && was.revision === entry.revision ? was : entry;
    });
  }
  return entries.filter((entry) => {
    const old = known.get(entry.id);
    return old?.revision === entry.revision && old.hash === entry.hash && old.deleted === entry.deleted;
  });
}

/**
 * The accepted list as what is served is compared against it. A former writer's list never takes
 * an item off: a deletion only it names counts for nothing.
 */
function comparedWith(checked: Checked): Manifest | undefined {
  const { accepted } = checked;
  if (!accepted || !checked.byFormer) return accepted;
  const vouched = new Set(vouchedEntries(checked).map((entry) => entry.id));
  return { ...accepted, entries: accepted.entries.filter((entry) => !entry.deleted || vouched.has(entry.id)) };
}

/**
 * What the next list starts from: what `checked` vouches for, and a blank entry for every other
 * item a former writer's names, so that none drops off it because this browser didn't take it in.
 * The former writer's own entry is never copied, and where theirs says deleted the last trusted
 * one stands (an accepted copy is listed as it is served, `mergeEntries`).
 */
function carriedEntries(checked: Checked): ManifestEntry[] {
  const vouched = vouchedEntries(checked);
  if (!checked.byFormer) return vouched;
  const kept = new Set(vouched.map((entry) => entry.id));
  const trusted = entriesOf(checked.trusted);
  const rest = (checked.accepted?.entries ?? [])
    .filter((entry) => !kept.has(entry.id))
    .flatMap((entry) => {
      if (!entry.deleted) return [{ ...entry, hash: TOMBSTONE_HASH }];
      const was = trusted.get(entry.id);
      return was ? [was] : [];
    });
  return [...vouched, ...rest];
}

/** What this browser keeps of an accepted list. */
function recordOf(checked: Checked, manifest: string, counter: number, deleted: DeletedRecord): ManifestRecord {
  return {
    manifest,
    counter,
    deleted,
    ...(checked.byFormer ? { byFormer: true } : {}),
    ...(checked.trusted ? { trusted: checked.trusted } : {}),
  };
}

/** How far above the stored list's counter a rotation signs its own. */
const ROTATION_ROOM = 1_000;

export function createManifestKeeper(deps: KeeperDeps) {
  const now = deps.now ?? (() => Date.now());
  const schedule = deps.schedule ?? defaultSchedule;
  let ledgers = new Map<string, Ledger>();
  /** Items the server served lower than it already had, this session: `owner|id`. */
  /** `unchecked`: held only for want of the space being checked here (`ManifestWarning.unchecked`). */
  const anomalies = new Map<string, Finding & { owner: string; refused?: boolean; unchecked?: boolean }>();
  const results = new Map<string, { problem?: ManifestProblem; findings: Finding[] }>();
  const pending = new Set<string>();
  /** Owners the server refused our manifest for (not allowed to write); not asked again. */
  const refused = new Set<string>();
  /** Spaces whose list is to be signed again as it is: its signer may write no more. */
  const resign = new Set<string>();
  /** Owners whose last manifest could not be stored. */
  const failed = new Set<string>();
  /**
   * `account|owner` the person said were restored from a backup, until a manifest is stored again:
   * what is served is taken as the base. Kept across `reset`: the full sync that follows resets.
   */
  const restored = new Set<string>();
  /** With `restored`: what the record held before it was dropped, to carry over. */
  const before = new Map<string, ManifestEntry[]>();
  /**
   * With `restored`: by owner, what the list to be signed would leave out, and what was agreed
   * to.
   */
  const leftOut = new Map<string, string[]>();
  const agreed = new Map<string, Set<string>>();
  let complete = false;
  /** The owners something changed for since their last check. */
  const dirty = new Set<string>();
  let lastVerify = 0;
  /** Bumped by `reset`: work that began before it drops what it found. */
  let epoch = 0;
  let warning: ManifestWarning = NO_WARNING;
  let cancelTimer: (() => void) | undefined;
  /** Flushes in a row that left something unstored: the wait before the next try grows with it. */
  let misses = 0;
  /** Writes told and not yet in the ledger, and flushes not yet done: what a lock waits for. */
  let writing = 0;
  let flushing = 0;
  let queue: Promise<void> = Promise.resolve();
  /** Ledger updates, in the order the server served them; hashing runs ahead of it, in parallel. */
  let ledgerTail: Promise<void> = Promise.resolve();
  const listeners = new Set<() => void>();

  function setWarning(next: ManifestWarning): void {
    warning = next;
    for (const listener of listeners) listener();
  }

  function publishWarning(): void {
    const manifests: ManifestWarning['manifests'] = [];
    const items: ManifestWarning['items'] = [];
    for (const [owner, result] of results) {
      if (result.problem) manifests.push({ owner, problem: result.problem });
      // With nobody's signature to count yet, an item that isn't vouched for says nothing.
      if (result.problem === 'uncompared') continue;
      for (const finding of result.findings) items.push({ ...finding, owner });
    }
    const seen = new Set(items.map((item) => `${item.owner}|${item.id}`));
    const unchecked: ManifestWarning['items'] = [];
    for (const [key, finding] of anomalies) {
      if (finding.unchecked) unchecked.push(finding);
      else if (!seen.has(key) && (results.get(finding.owner)?.problem !== 'uncompared' || finding.verdict === 'forged')) {
        items.push(finding);
      }
    }
    const publishFailed = failed.size > 0;
    const unlisted = [...leftOut].map(([owner, ids]) => ({ owner, ids }));
    setWarning(
      manifests.length === 0 && items.length === 0 && unchecked.length === 0 && unlisted.length === 0 && !publishFailed
        ? NO_WARNING
        : {
            manifests,
            items,
            publishFailed,
            ...(unchecked.length > 0 ? { unchecked } : {}),
            ...(unlisted.length > 0 ? { leftOut: unlisted } : {}),
          },
    );
  }

  /** Runs `task` after everything queued before it, whatever became of that. */
  function serially(task: () => Promise<void>): Promise<void> {
    const next = queue.then(task, task);
    queue = next.catch(() => undefined);
    return next;
  }

  function ledgerOf(owner: string): Ledger {
    let ledger = ledgers.get(owner);
    if (!ledger) {
      ledger = new Map();
      ledgers.set(owner, ledger);
    }
    return ledger;
  }

  /** Whether an item of the space was served under a key made since `since`. */
  function newerThan(owner: string, since: Record<string, number>): boolean {
    for (const item of ledgers.get(owner)?.values() ?? []) {
      if (!item.collection || item.keyVersion === undefined) continue;
      const first = since[item.collection];
      if (first !== undefined && item.keyVersion >= first) return true;
    }
    return false;
  }

  /**
   * A manifest the server served, if it is one of `owner`'s with a good signature, or the very bytes
   * this browser accepted before (`record`); else null, or `former-signer` when a former writer
   * signed it and it can't be taken any more (kemlock-core's `checkSpaceManifest`).
   */
  async function read(
    owner: string,
    dto: ManifestDto,
    record: ManifestRecord | undefined,
  ): Promise<{ manifest: Manifest; bytes: Uint8Array; byFormer: boolean } | 'former-signer' | null> {
    let bytes: Uint8Array;
    let signature: Uint8Array;
    let manifest: Manifest | null;
    try {
      bytes = decodeB64(dto.manifest);
      signature = decodeB64(dto.signature);
      manifest = decodeManifest(bytes);
    } catch {
      return null;
    }
    if (!manifest || manifest.owner !== owner || manifest.counter !== dto.counter) return null;
    // Verified when it was recorded; its signer may have lost the right to sign since.
    if (record && encodeB64(bytes) === record.manifest) {
      return { manifest, bytes, byFormer: record.byFormer === true };
    }
    if (isOwnVault(owner)) {
      // The account's own key, never a bundle the server served.
      if (!(await deps.crypto.manifestVerifyOwn(bytes, signature))) return null;
      return { manifest, bytes, byFormer: false };
    }
    // A failure to reach the member list is not a verdict: it propagates.
    const space = owner.slice('space:'.length);
    const signed = async (bundle: Uint8Array | null): Promise<boolean> =>
      bundle !== null && (await deps.crypto.manifestVerify(bundle, bytes, signature));
    // The key of a member who may write now first: what it verifies is theirs as a writer.
    if (await signed(await deps.spaceSigner(space, dto.signer))) return { manifest, bytes, byFormer: false };
    // The last list may be signed by someone who may write no more: there may be no other, and the
    // server takes none while the space key is marked (spaceSigner.ts says when theirs counts).
    const former = (holdsOne: boolean) =>
      deps.spaceSigner(space, dto.signer, { former: true, manifest: { holdsOne } });
    if (!(await signed(await former(record !== undefined)))) {
      // A good signature, and only the right is gone: a restore of the server would not help.
      if (record !== undefined && manifest.counter >= record.counter && (await signed(await former(false)))) {
        return 'former-signer';
      }
      return null;
    }
    if (record === undefined) {
      // With nothing to compare it with, a former writer's list is believed only where a key
      // replacement that stopped would leave the space: nothing under a key made since.
      const since = deps.spaceSigner.formerSince?.(space, dto.signer);
      if (since && (!complete || newerThan(owner, since))) return 'former-signer';
    }
    return { manifest, bytes, byFormer: true };
  }

  /** Where the deletions of `key` wait while a restore has its record forgotten. */
  const carriedKey = (key: string) => `${key}|deleted`;

  /** What two records saw deleted, each id at its higher revision. */
  function bothDeleted(a: DeletedRecord = {}, b: DeletedRecord = {}): DeletedRecord {
    const out: DeletedRecord = { ...a };
    for (const [id, seen] of Object.entries(b)) {
      const had = out[id];
      if (!had || had.revision <= seen.revision) out[id] = seen;
    }
    return out;
  }

  async function check(owner: string, account: string): Promise<Checked> {
    const key = `${account}|${owner}`;
    const record = await deps.records.get(key);
    const local = recordedManifest(record);
    const served = await deps.api.get(owner);
    const checked: Checked = {
      accepted: local ?? undefined,
      acceptedBytes: local ? record?.manifest : undefined,
      fresh: false,
      floor: Math.max(local?.counter ?? 0, record?.counter ?? 0),
      problem: undefined,
      record,
      key,
      deleted: bothDeleted((await deps.records.get(carriedKey(key)).catch(() => undefined))?.deleted, record?.deleted),
      byFormer: record?.byFormer === true,
      trusted: record?.trusted,
      refusedEntries: [],
    };
    if (!served) {
      if (record) checked.problem = 'dropped';
      return checked;
    }
    checked.signer = served.signer;
    const verified = await read(owner, served, record);
    if (verified === 'former-signer') {
      checked.problem = 'former-signer';
      return checked;
    }
    if (!verified) {
      // Restored, on the person's word: a list that can't be read is signed over, above its counter.
      if (restored.has(key) && served.counter <= checked.floor + MAX_JUMP) {
        checked.floor = Math.max(checked.floor, served.counter);
        checked.refusedEntries = recordedManifest({ manifest: served.manifest, counter: 0, deleted: {} })?.entries ?? [];
        return checked;
      }
      const space = isOwnVault(owner) ? undefined : owner.slice('space:'.length);
      checked.problem = space !== undefined && (await deps.uncompared?.(space)) ? 'uncompared' : 'invalid';
      return checked;
    }
    // Counters go up by one a write: one far above any this browser has seen is a server trying to
    // use up the counter so that nothing can be signed above it.
    if (verified.manifest.counter > (record?.counter ?? 0) + MAX_JUMP) {
      checked.problem = 'invalid';
      return checked;
    }
    const encoded = encodeB64(verified.bytes);
    if (
      record &&
      (verified.manifest.counter < record.counter ||
        (verified.manifest.counter === record.counter && encoded !== record.manifest))
    ) {
      checked.problem = 'rolled-back';
      return checked;
    }
    checked.accepted = verified.manifest;
    checked.acceptedBytes = encoded;
    checked.byFormer = verified.byFormer;
    // What was accepted before is kept: all of it beside a former writer's list, else the copies a
    // newer one only names.
    // A list whose signer may write no more, the same bytes or not, keeps all of what was accepted
    // before it; a newer list keeps the copies it only names.
    const turned = verified.byFormer && record?.byFormer !== true;
    if (turned || (!verified.byFormer && encoded !== record?.manifest)) {
      const before =
        local && record
          ? vouchedEntries({ accepted: local, byFormer: record.byFormer === true, trusted: record.trusted })
          : [];
      if (turned) {
        checked.trusted = local ? listBytes(owner, local.counter, before) : undefined;
      } else {
        const known = new Map([...entriesOf(record?.trusted), ...before.map((entry) => [entry.id, entry] as const)]);
        checked.trusted = knownFor(verified.manifest, known);
      }
    }
    checked.fresh = !record || verified.manifest.counter > record.counter;
    checked.floor = Math.max(checked.floor, verified.manifest.counter);
    return checked;
  }

  /** What `owner`'s refused items are, so that none of their tombstones is taken for a deletion. */
  function heldOf(owner: string): Set<string> {
    const held = new Set<string>();
    for (const anomaly of anomalies.values()) {
      if (anomaly.owner !== owner) continue;
      if (anomaly.verdict === 'unsigned' || anomaly.verdict === 'forged' || anomaly.verdict === 'after-removal') {
        held.add(anomaly.id);
      }
    }
    return held;
  }

  /** Keeps a list items are about to be taken in on: its counter is one the server is held to. */
  async function remember(checked: Checked): Promise<void> {
    if (!checked.fresh || !checked.acceptedBytes || !checked.accepted) return;
    await deps.records.put(
      checked.key,
      recordOf(checked, checked.acceptedBytes, checked.accepted.counter, checked.deleted),
    );
  }

  /**
   * Whether the signer of a space's list may write no more, and this account may sign it in their
   * place: a browser with no copy of its own takes next to nothing on a former writer's list.
   */
  async function signerLeft(owner: string, account: string, checked: Checked): Promise<boolean> {
    const { signer } = checked;
    if (!owner.startsWith('space:') || !checked.accepted || !signer || signer === account) {
      return false;
    }
    const space = owner.slice('space:'.length);
    if (await deps.spaceSigner(space, signer)) return false;
    return (await deps.spaceSigner(space, account)) !== null;
  }

  async function verifyOwner(
    owner: string,
    account: string,
    mine: number,
    knownMember: boolean,
  ): Promise<void> {
    const checked = await check(owner, account);
    if (mine !== epoch) return;
    // Without the list of spaces, a space with no manifest may be one the account has just left.
    if (!knownMember && checked.problem === 'dropped') checked.problem = undefined;
    const ledger = ledgers.get(owner) ?? new Map<string, Served>();
    const deletedBefore = checked.deleted;
    const list = comparedWith(checked);
    const findings = list ? compareLedger(list, deletedBefore, ledger, now()) : [];
    if (checked.accepted && checked.acceptedBytes) {
      const deleted = recordDeleted(deletedBefore, list, ledger, now(), heldOf(owner));
      if (checked.fresh || JSON.stringify(deleted) !== JSON.stringify(deletedBefore)) {
        await deps.records.put(
          checked.key,
          recordOf(checked, checked.acceptedBytes, checked.accepted.counter, deleted),
        );
      }
    }
    if (mine !== epoch) return;
    results.set(owner, { ...(checked.problem ? { problem: checked.problem } : {}), findings });
    // What the account itself signed and no manifest lists (a tab closed before it could, a phone
    // that stopped after its write) is listed now: the apps hold an unlisted item back.
    if (checked.problem || refused.has(owner)) return;
    // A blank entry vouches for no copy: one naming an item that isn't there, or a revision above
    // what is served, can't be borne out, and the person may sign without it.
    if (!restored.has(checked.key)) {
      const unborne = new Set(
        findings.filter((finding) => finding.verdict === 'missing' || finding.verdict === 'rolled-back').map((finding) => finding.id),
      );
      const stale = vouchedEntries(checked)
        .filter((entry) => isBlank(entry) && unborne.has(entry.id))
        .map((entry) => entry.id);
      if (stale.length > 0) leftOut.set(owner, stale.sort());
      else leftOut.delete(owner);
    }
    const listed = new Map(vouchedEntries(checked).map((entry) => [entry.id, entry.revision]));
    const flagged = new Set(findings.map((finding) => finding.id));
    const blank = new Map(
      (checked.accepted?.entries ?? []).filter(isBlank).map((entry) => [entry.id, entry.revision]),
    );
    // A blank entry whose item was taken in is signed with its hash.
    const behind = [...ledger].some(
      ([id, item]) =>
        !flagged.has(id) &&
        ((item.mine === true && (item.opened || item.deleted) && (listed.get(id) ?? 0) < item.revision) ||
          (item.opened && blank.get(id) === item.revision)),
    );
    const left = await signerLeft(owner, account, checked);
    if (mine !== epoch) return;
    if (left) resign.add(owner);
    if (behind || left) {
      pending.add(owner);
      planPublish();
    }
  }

  const isHeld = async (owner: string): Promise<boolean> =>
    owner.startsWith('space:') && deps.held !== undefined && (await deps.held(owner.slice('space:'.length)));

  /** Checks every owner (`all`), or only those something changed for. */
  async function runVerify(all: boolean): Promise<void> {
    const account = deps.accountId();
    if (!account || !complete) return;
    const mine = epoch;
    const own = `user:${account}`;
    // A change that lands while this runs makes the next sync check again.
    const changed = new Set(dirty);
    dirty.clear();
    if (!all && changed.size === 0) return;
    let member: Set<string> | null = null;
    if (all || [...changed].some((owner) => owner !== own)) {
      try {
        const listed = await deps.spaces?.();
        if (listed) member = new Set(listed.map((id) => `space:${id}`));
      } catch {
        // No list: spaces that served items are checked, and a missing manifest says nothing.
      }
    }
    const every = new Set([own, ...(member ?? [...ledgers.keys()])]);
    if (member) for (const owner of results.keys()) if (!every.has(owner)) results.delete(owner);
    const owners = all ? every : [...changed].filter((owner) => every.has(owner));
    for (const owner of owners) {
      try {
        if (await isHeld(owner)) {
          results.delete(owner);
          continue;
        }
        await verifyOwner(owner, account, mine, member !== null || owner === own);
      } catch {
        // The server or the member list could not be reached: what was found before stands.
      }
      if (mine !== epoch) return;
    }
    if (all) lastVerify = now();
    publishWarning();
  }

  async function publish(owner: string, account: string, mine: number): Promise<void> {
    let above = 0;
    if (await isHeld(owner)) throw new Waiting();
    for (let attempt = 0; attempt < 3; attempt += 1) {
      const checked = await check(owner, account);
      if (mine !== epoch) return;
      // Signing over a rolled-back, missing or unreadable list would make the loss permanent, and
      // leave out what this browser can't open: the warning asks first.
      if (checked.problem) {
        results.set(owner, { problem: checked.problem, findings: results.get(owner)?.findings ?? [] });
        pending.add(owner);
        throw new ManifestHeld();
      }
      const accepted = checked.accepted;
      const ledger = ledgers.get(owner) ?? new Map<string, Served>();
      const restoring = restored.has(checked.key);
      // Signed over a list that can't be trusted, after a restore.
      const over = restoring && !checked.accepted;
      const again = resign.has(owner);
      if (!ledgers.has(owner) && !over && !again) {
        // The served list reads and nothing is to be added: a restore asks for no more.
        if (accepted) restored.delete(checked.key);
        return;
      }
      // What the check flags, and what this device saw deleted, is not signed in: a write of the
      // person's own must not make a rollback, a hidden item or a resurrection permanent.
      const list = comparedWith(checked);
      const deleted = recordDeleted(checked.deleted, list, ledger, now(), heldOf(owner));
      const skip = new Set<string>((list ? compareLedger(list, deleted, ledger, now()) : []).map((finding) => finding.id));
      // Blank entries the person said to sign without: what is served of them is listed as it is.
      const without = over ? undefined : agreed.get(checked.key);
      const dropped = new Set(
        without ? carriedEntries(checked).filter((entry) => isBlank(entry) && without.has(entry.id)).map((entry) => entry.id) : [],
      );
      for (const id of dropped) skip.delete(id);
      for (const anomaly of anomalies.values()) if (anomaly.owner === owner) skip.add(anomaly.id);
      // What a former writer's list names is never signed on: only what was accepted before it.
      const carried = over ? [...(before.get(checked.key) ?? []), ...checked.refusedEntries] : [];
      const base = over
        ? carried.filter((entry) => {
            const item = ledger.get(entry.id);
            return (
              item?.revision === entry.revision && item.hash === entry.hash && item.deleted === entry.deleted
            );
          })
        : carriedEntries(checked).filter((entry) => !dropped.has(entry.id));
      const entries = mergeEntries(
        base,
        ledger,
        deleted,
        skip,
        now(),
        over || checked.byFormer,
        owner.startsWith('space:'),
      );
      if (over) {
        const signing = new Set(entries.map((entry) => entry.id));
        const lost = new Set(
          [
            ...[...ledger].filter(([, item]) => !item.deleted).map(([id]) => id),
            ...carried.filter((entry) => !entry.deleted).map((entry) => entry.id),
          ].filter((id) => !signing.has(id)),
        );
        if ([...lost].some((id) => !agreed.get(checked.key)?.has(id))) {
          leftOut.set(owner, [...lost].sort());
          throw new LeftOut();
        }
      }
      if (accepted ? !again && sameEntries(entries, accepted.entries) : entries.length === 0) {
        restored.delete(checked.key);
        return;
      }
      const counter = Math.max(checked.floor, above) + 1;
      const next: Manifest = { owner, counter, entries };
      const bytes = encodeManifest(next);
      if (bytes.length > (deps.maxBytes ?? MAX_MANIFEST_BYTES)) throw new Error('size');
      const signature = await deps.crypto.manifestSign(bytes);
      try {
        await deps.api.put(owner, { manifest: encodeB64(bytes), signature: encodeB64(signature) });
      } catch (error) {
        if (isApiError(error) && error.status === 409) {
          // Another device wrote first, or the server holds a counter this browser never saw:
          // go above whatever it says.
          const held = currentCounter(error) ?? counter;
          // A counter far above any known is not adopted: nothing could be signed above it.
          if (held > Math.max(checked.floor, above) + MAX_JUMP) throw new Error('counter');
          above = Math.max(above, held);
          continue;
        }
        if (isApiError(error) && (error.status === 403 || error.status === 404)) {
          refused.add(owner);
          // Nothing of this browser's will be stored over the list: it is no longer waived.
          restored.delete(checked.key);
        }
        throw error;
      }
      const known = knownFor(
        next,
        new Map([...entriesOf(checked.trusted), ...vouchedEntries(checked).map((entry) => [entry.id, entry] as const)]),
      );
      await deps.records.put(checked.key, {
        manifest: encodeB64(bytes),
        counter,
        deleted: recordDeleted(deleted, next, ledger, now(), heldOf(owner)),
        ...(known ? { trusted: known } : {}),
      });
      resign.delete(owner);
      restored.delete(checked.key);
      before.delete(checked.key);
      agreed.delete(checked.key);
      leftOut.delete(owner);
      return;
    }
    // Other devices wrote first every time.
    throw new Error('contended');
  }

  function planPublish(delay = PUBLISH_AFTER_MS): void {
    cancelTimer?.();
    cancelTimer = schedule(() => void flush(), delay);
  }

  /** A random wait that grows with each miss, so that devices that collided don't again. */
  function retryDelay(): number {
    misses += 1;
    const ceiling = Math.min(RETRY_MAX_MS, PUBLISH_AFTER_MS * 2 ** Math.min(misses, 6));
    return Math.round(ceiling * (0.5 + Math.random() / 2));
  }

  /**
   * Signs and stores the next manifest of every owner written to, now. False when one of them
   * couldn't be stored.
   */
  function flush(): Promise<boolean> {
    cancelTimer?.();
    cancelTimer = undefined;
    const owners = [...pending].filter((owner) => !refused.has(owner));
    pending.clear();
    const account = deps.accountId();
    // Nothing new: whatever is being stored now is still waited for.
    if (!account || owners.length === 0) return queue.then(() => failed.size === 0);
    const mine = epoch;
    let stored = true;
    let again = false;
    flushing += 1;
    return serially(async () => {
      for (const owner of owners) {
        try {
          await publish(owner, account, mine);
          failed.delete(owner);
        } catch (error) {
          // Not allowed to write a space's manifest is no failure. Anything else (too big, a
          // counter it would not go above, no network) is shown, and the next write tries again.
          stored = false;
          // 423: the space waits for new keys, and the list is signed after them.
          if (error instanceof LeftOut || error instanceof Waiting || (isApiError(error) && error.status === 423)) {
            if (mine === epoch) pending.add(owner);
          } else if (!(isApiError(error) && (error.status === 403 || error.status === 404))) {
            failed.add(owner);
            // Still to be listed. A refused list waits for the person, not for a timer.
            if (mine === epoch) {
              pending.add(owner);
              if (!(error instanceof ManifestHeld)) again = true;
            }
          }
        }
        if (mine !== epoch) {
          stored = false;
          return;
        }
      }
      if (again) planPublish(retryDelay());
      else if (stored) misses = 0;
      publishWarning();
    })
      .finally(() => {
        flushing -= 1;
      })
      .then(() => stored);
  }

  function verify(force: boolean): Promise<void> {
    if (!complete) return Promise.resolve();
    return serially(async () => {
      // What a sync has just served counts as a change once it is in the ledger, not before.
      await ledgerTail;
      await runVerify(force || now() - lastVerify >= VERIFY_EVERY_MS);
    }).catch(() => undefined);
  }

  return {
    /** Forgets everything but what is stored: a sync starts from scratch, or the vault locks. */
    reset(): void {
      epoch += 1;
      ledgers = new Map();
      ledgerTail = Promise.resolve();
      anomalies.clear();
      results.clear();
      pending.clear();
      refused.clear();
      failed.clear();
      leftOut.clear();
      resign.clear();
      misses = 0;
      cancelTimer?.();
      cancelTimer = undefined;
      complete = false;
      dirty.clear();
      lastVerify = 0;
      setWarning(NO_WARNING);
    },

    /**
     * Takes in an item the server served in a sync, as the vault takes it in (`opened`: its
     * envelope opened). Hashing starts at once and runs in parallel; the ledger is updated in the
     * order the items were served. Anything served lower than before is flagged. A tombstone is
     * recorded as served, but never signed in for an item this browser did not delete.
     */
    served(dto: ItemDto, opened: boolean, verdict?: WriteVerdict | 'older' | 'sibling'): void {
      const mine = epoch;
      const hashing = servedOf(dto, opened, false, verdict);
      const bySelf = verdict === 'signed' && dto.writer === deps.accountId();
      ledgerTail = ledgerTail.then(async () => {
        const hashed = await hashing;
        if (!hashed || mine !== epoch) return;
        const served: Served = bySelf ? { ...hashed, mine: true } : hashed;
        const ledger = ledgerOf(dto.owner);
        const have = ledger.get(dto.id);
        if (have) {
          const lower = served.revision < have.revision;
          const back = served.revision <= have.revision && have.deleted && !served.deleted;
          const differs =
            served.revision === have.revision &&
            (served.deleted !== have.deleted || served.hash !== have.hash);
          // A signed copy that says something else at the same revision is a sibling: it takes
          // the ledger's place (compare.ts). One that isn't signed is a conflict.
          const sibling = differs && served.signed === true && !back;
          const conflict = differs && !sibling;
          if (lower || back || conflict) {
            anomalies.set(`${dto.owner}|${dto.id}`, {
              owner: dto.owner,
              id: dto.id,
              verdict: have.deleted && !served.deleted ? 'resurrected' : conflict ? 'conflict' : 'rolled-back',
              revision: served.revision,
              manifestRevision: have.revision,
            });
            publishWarning();
          }
          if (served.revision <= have.revision && !sibling) {
            // The same revision again, saying more: opened now where it was held or unopened, or
            // its signature verified now that the writer's keys are known (a deletion opens
            // nothing, so that is all that tells). It may be listed from here on.
            const more = (served.opened && !have.opened) || (served.signed === true && have.signed !== true);
            if (served.revision === have.revision && !differs && more) {
              ledger.set(dto.id, {
                ...have,
                opened: have.opened || served.opened,
                signed: have.signed === true || served.signed === true,
                ...(served.mine ? { mine: true } : {}),
              });
              dirty.add(dto.owner);
            }
            return;
          }
        }
        // A newer copy that is held (or opens nothing) doesn't replace the accepted one in the list.
        const took =
          have && !have.deleted && (have.opened || have.own)
            ? { revision: have.revision, hash: have.hash }
            : have?.kept;
        ledger.set(dto.id, !served.opened && !served.deleted && took ? { ...served, kept: took } : served);
        dirty.add(dto.owner);
      });
    },

    /**
     * Takes note of a revision the vault served and did not take in because of its write signature
     * (`invalid`: one came and fails; `unsigned` or `unknown`: the owner's writes are signed and this
     * one isn't or can't be checked), and shows it.
     */
    rejected(dto: ItemDto, verdict: Exclude<WriteVerdict, 'signed'> | 'older' | 'sibling'): void {
      const said = {
        invalid: 'forged',
        former: 'after-removal',
        unsigned: 'unsigned',
        unknown: 'unsigned',
        older: 'rolled-back',
        sibling: 'conflict',
      } as const;
      // No verdict because nobody's signature counts in this space yet, not because of the write.
      const unchecked =
        verdict === 'unknown' &&
        dto.owner.startsWith('space:') &&
        deps.spaceSigner.unchecked?.(dto.owner.slice('space:'.length)) === true;
      anomalies.set(`${dto.owner}|${dto.id}`, {
        owner: dto.owner,
        id: dto.id,
        verdict: said[verdict],
        revision: dto.revision,
        refused: true,
        ...(unchecked ? { unchecked } : {}),
      });
      publishWarning();
    },

    /**
     * The vault took a revision in: a warning that one of this item's was not taken in, at this
     * revision or an earlier one, is over.
     */
    taken(dto: ItemDto): void {
      const key = `${dto.owner}|${dto.id}`;
      const finding = anomalies.get(key);
      if (finding?.refused && dto.revision >= (finding.revision ?? 0)) {
        anomalies.delete(key);
        publishWarning();
      }
    },

    /**
     * Before a write to the account's own vault while it has no list at all: signs one of what is
     * there. The write is signed, and of an owner seen to sign an unsigned item is taken in only
     * when a list names it, so a tab closed between the first write and its list would leave every
     * other item held. Never throws: the write goes on without it.
     */
    listFirst(owner: string): Promise<void> {
      const account = deps.accountId();
      if (!account || owner !== `user:${account}` || !complete) return Promise.resolve();
      const mine = epoch;
      return serially(async () => {
        await ledgerTail;
        const key = `${account}|${owner}`;
        // In the middle of a restore there is no record either: the list is signed once the person
        // has answered for what the backup brought back, or it would vouch for all of it.
        if (mine !== epoch || restored.has(key) || (await deps.records.get(key))) return;
        await publish(owner, account, mine);
      }).catch(() => undefined);
    },

    /** Takes in what this browser just wrote, and plans the manifest that lists it. */
    wrote(items: ItemDto[]): Promise<void> {
      const mine = epoch;
      const hashing = items.map((dto) => servedOf(dto, true, true));
      writing += 1;
      ledgerTail = ledgerTail.then(async () => {
        const all = await Promise.all(hashing).finally(() => {
          writing -= 1;
        });
        items.forEach((dto, index) => {
          const served = all[index];
          if (!served || mine !== epoch) return;
          const ledger = ledgerOf(dto.owner);
          const have = ledger.get(dto.id);
          if (have && have.revision > served.revision) return;
          ledger.set(dto.id, served);
          // Written by the person since a revision of it was refused: that warning is over.
          const key = `${dto.owner}|${dto.id}`;
          const finding = anomalies.get(key);
          if (finding?.refused && served.revision >= (finding.revision ?? 0)) {
            anomalies.delete(key);
            publishWarning();
          }
          pending.add(dto.owner);
          dirty.add(dto.owner);
        });
        if (pending.size > 0 && mine === epoch) planPublish();
      });
      return ledgerTail;
    },

    /**
     * The last manifest of `owner` that is good: the server's, fetched and checked as a sync's is
     * (its signature, its signer, its counter against the highest seen), or null when there is
     * none or something is wrong with it. What an item has to match to be taken as accepted: of a
     * former writer's list (`byFormer`) only what was accepted before it is in there.
     * Throws when the server or the member list can't be reached.
     */
    async acceptedManifest(owner: string): Promise<(Manifest & { byFormer?: boolean }) | null> {
      const account = deps.accountId();
      if (!account) return null;
      const checked = await check(owner, account);
      if (checked.problem || !checked.accepted) return null;
      await remember(checked);
      return { ...checked.accepted, entries: vouchedEntries(checked), ...(checked.byFormer ? { byFormer: true } : {}) };
    },

    /** As `acceptedManifest`, with why there is none and what a key replacement also asks. */
    async acceptedList(owner: string): Promise<AcceptedList> {
      const account = deps.accountId();
      if (!account) return { problem: 'invalid', manifest: null, byFormer: false, vouched: [], deleted: {} };
      const checked = await check(owner, account);
      const deleted = checked.deleted;
      if (checked.problem) {
        return { problem: checked.problem, manifest: null, byFormer: false, vouched: [], deleted };
      }
      await remember(checked);
      return {
        manifest: checked.accepted ?? null,
        byFormer: checked.byFormer,
        vouched: vouchedEntries(checked),
        deleted,
      };
    },

    /**
     * Which of `items`, unsigned revisions this browser opened, no signed list names and none says
     * are older or gone: what the person may be asked to keep (features/vault/repair.ts). Null while
     * the owner's signed list is refused, which is settled first.
     */
    async repairable(
      owner: string,
      items: Array<{ id: string; revision: number }>,
    ): Promise<ReadonlySet<string> | null> {
      const account = deps.accountId();
      if (!account) return null;
      const checked = await check(owner, account);
      if (checked.problem) return null;
      const listed = new Map(vouchedEntries(checked).map((entry) => [entry.id, entry]));
      const deleted = checked.deleted;
      return new Set(
        items
          .filter(({ id, revision }) => {
            const flagged = anomalies.get(`${owner}|${id}`)?.verdict;
            if (flagged === 'rolled-back' || flagged === 'resurrected' || flagged === 'conflict') return false;
            const entry = listed.get(id);
            const seen = deleted[id];
            // Written over a deletion, or an id made again long after one: the person may keep it.
            if (entry?.deleted && revision <= entry.revision && !(seen && tombstoneExpired(seen, now()))) return false;
            if (seen && revision <= seen.revision && !tombstoneExpired(seen, now())) return false;
            return !entry || entry.revision < revision || (isBlank(entry) && entry.revision === revision);
          })
          .map((item) => item.id),
      );
    },

    /**
     * The list of the account's own vault as it will be once a root-key rotation installs
     * `rewritten`, for the install to store with them. Null when nothing should be signed: the
     * served list is refused, or the next would be too big.
     */
    async rotationManifest(rewritten: ItemDto[]): Promise<Uint8Array | null> {
      const account = deps.accountId();
      if (!account) return null;
      const owner = `user:${account}`;
      await ledgerTail;
      const checked = await check(owner, account);
      if (checked.problem) return null;
      const base = checked.accepted;
      // Recorded, so that it is still read here if the server keeps it past the change of keys.
      await remember(checked);
      const ledger: Ledger = new Map(ledgers.get(owner) ?? []);
      const deleted = recordDeleted(checked.deleted, base, ledger, now(), heldOf(owner));
      const skip = new Set<string>();
      for (const anomaly of anomalies.values()) if (anomaly.owner === owner) skip.add(anomaly.id);
      const listed = new Map((base?.entries ?? []).map((entry) => [entry.id, entry]));
      for (const dto of rewritten) {
        const entry = listed.get(dto.id);
        const next = await servedOf(dto, true, true);
        // A rewrite of a copy older than the list, or of an item said to be gone, is not signed in.
        const gone = deleted[dto.id] !== undefined && !entry && dto.revision <= deleted[dto.id]!.revision;
        if (!next || entry?.deleted || gone || (entry && entry.revision >= dto.revision)) {
          skip.add(dto.id);
        } else {
          ledger.set(dto.id, next);
        }
      }
      if (base) {
        for (const finding of compareLedger(base, deleted, ledger, now())) {
          if (finding.verdict !== 'missing') skip.add(finding.id);
        }
      }
      const bytes = encodeManifest({
        owner,
        // Room for the lists this browser's other tabs sign before the install takes this one: it
        // must still be above the stored one then, or the second-step proof is asked for again.
        counter: checked.floor + ROTATION_ROOM,
        entries: mergeEntries(carriedEntries(checked), ledger, deleted, skip, now()),
      });
      return bytes.length > (deps.maxBytes ?? MAX_MANIFEST_BYTES) ? null : bytes;
    },

    /** Resolves once every item told to `served` and `wrote` so far is in the ledger. */
    settled: (): Promise<void> => ledgerTail,

    /** The ledger now holds everything the server serves: a check can say what is missing. */
    markComplete(): void {
      complete = true;
    },

    /**
     * Checks the ledger against the manifests: of the owners something changed for, and of every one
     * when it has been a while (or `force`). Never throws: a server that can't be reached leaves the
     * last answer standing.
     */
    verify(force = false): Promise<void> {
      return verify(force);
    },

    /**
     * Checks one owner's list again, after a change that touched no other: an account with many spaces
     * would otherwise ask the server for all of their lists at every change inside one.
     */
    recheck(owner: string): Promise<void> {
      dirty.add(owner);
      return verify(false);
    },

    flush,

    /**
     * Stores what is still to be listed, before the keys or the page go; undefined when there is
     * nothing, so that a lock with nothing to do doesn't wait.
     */
    publishPending(): Promise<boolean> | undefined {
      const waiting = [...pending].some((owner) => !refused.has(owner));
      if (writing === 0 && flushing === 0 && !waiting) return undefined;
      return ledgerTail.then(() => flush());
    },

    /** The deletions this browser remembers of `owner` (compare.ts `recordDeleted`). */
    async deletionsSeen(owner: string): Promise<DeletedRecord> {
      const account = deps.accountId();
      if (!account) return {};
      const key = `${account}|${owner}`;
      const [record, carried] = await Promise.all(
        [key, carriedKey(key)].map((at) => deps.records.get(at).catch(() => undefined)),
      );
      return bothDeleted(carried?.deleted, record?.deleted);
    },

    /**
     * The person said the server was restored from a backup: what it serves for `owner` is the new
     * base, whatever this browser saw before (docs/crypto.md, "Sync cursor"). What it saw deleted
     * is kept. Returns those the restore may bring back and is to delete again, each with its
     * tombstone's revision and when it was first seen.
     */
    async acceptServed(owner: string): Promise<DeletedRecord> {
      const account = deps.accountId();
      const gone: DeletedRecord = {};
      if (!account) return gone;
      await serially(async () => {
        const key = `${account}|${owner}`;
        const record = await deps.records.get(key).catch(() => undefined);
        const held = recordedManifest(record);
        if (held) before.set(key, held.entries);
        const live = new Map(held?.entries.filter((entry) => !entry.deleted).map((entry) => [entry.id, entry.revision]));
        const carried = await deps.records.get(carriedKey(key)).catch(() => undefined);
        // In a space every deletion seen is made again (kemlock-core). In the account's own vault
        // one the server keeps no tombstone of may have been undone on purpose since: it is only
        // kept, and a copy of it is held for the person.
        const space = owner.startsWith('space:');
        const keep: DeletedRecord = {};
        for (const [id, seen] of Object.entries(bothDeleted(carried?.deleted, record?.deleted))) {
          // Listed live above it, the item was made again.
          if ((live.get(id) ?? 0) > seen.revision) continue;
          keep[id] = seen;
          if (!live.has(id) && (space || !tombstoneExpired(seen, now()))) gone[id] = seen;
        }
        await deps.records.put(carriedKey(key), { manifest: '', counter: 0, deleted: keep });
        await deps.records.remove(key);
        restored.add(key);
        agreed.delete(key);
        leftOut.delete(owner);
        results.delete(owner);
        failed.delete(owner);
        pending.delete(owner);
        for (const [id, anomaly] of anomalies) if (anomaly.owner === owner) anomalies.delete(id);
        publishWarning();
      });
      return gone;
    },

    /**
     * Lets go of these deletions: after a restore the server holds the items again, and the
     * deletions are made anew from what the restore put by (kemlock-core drops them the same way,
     * before it compares).
     */
    forgetDeletions(owner: string, ids: string[]): Promise<void> {
      const account = deps.accountId();
      if (!account) return Promise.resolve();
      return serially(async () => {
        const key = `${account}|${owner}`;
        for (const at of [key, carriedKey(key)]) {
          const record = await deps.records.get(at);
          if (!record || !ids.some((id) => record.deleted[id])) continue;
          const deleted = { ...record.deleted };
          for (const id of ids) delete deleted[id];
          await deps.records.put(at, { ...record, deleted });
        }
      });
    },

    /** Whether the last check found nothing wrong with `owner`'s signed list itself. */
    listed(owner: string): boolean {
      const result = results.get(owner);
      return result !== undefined && !result.problem;
    },

    /** Whether the last check found `owner`'s signed list and what is served to agree. */
    clean(owner: string): boolean {
      const result = results.get(owner);
      return (
        result !== undefined &&
        !result.problem &&
        result.findings.length === 0 &&
        ![...anomalies.values()].some((anomaly) => anomaly.owner === owner)
      );
    },

    /** What was found before says nothing of what is read from here on. */
    forgetResults(): void {
      results.clear();
    },

    /** The person has seen what the list leaves out and says to sign it without them. */
    agreeLeftOut(owner: string): Promise<boolean> {
      const account = deps.accountId();
      const ids = leftOut.get(owner);
      if (!account || !ids) return Promise.resolve(true);
      agreed.set(`${account}|${owner}`, new Set(ids));
      leftOut.delete(owner);
      // Signed again even where nothing else changed.
      resign.add(owner);
      pending.add(owner);
      publishWarning();
      return flush();
    },

    /** Signs the list of `owner` as this browser now has it, after a restore. */
    republish(owner: string): Promise<boolean> {
      pending.add(owner);
      return flush();
    },

    getWarning: (): ManifestWarning => warning,
    subscribe(listener: () => void): () => void {
      listeners.add(listener);
      return () => listeners.delete(listener);
    },
  };
}

export type ManifestKeeper = ReturnType<typeof createManifestKeeper>;
