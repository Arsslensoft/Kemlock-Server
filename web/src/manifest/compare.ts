// How a device sorts what the server serves against the signed manifest, after kemlock-core's
// `manifest_compare.dart` (one item at a time). The manifest is a floor, not a full list: items a
// device other than this one wrote after the manifest was signed (the Klavidor app, Amethystora
// Vault) are newer than their entry or unlisted, and that is fine. What is not fine:
//
//   rolled-back  the item has a lower revision than its entry;
//   missing      the entry is live and the server serves the item not at all, not even a tombstone;
//   resurrected  an id this device saw deleted comes back at or below the tombstone's revision, or
//                is served live where the manifest lists it deleted. Above that revision it was
//                written since, and is unlisted like any other;
//   deleted      a tombstone for an item the manifest lists live, which this browser did not write
//                and whose write signature did not verify: an app that can't sign deleted it, or the
//                server is hiding it, and nothing here can tell. A tombstone signed by the account
//                itself or by a member allowed to write the collection is a deletion by that writer
//                and is accepted (docs/crypto.md, "Signed item writes");
//   implausible  a revision no run of writes could have reached from the entry's;
//   conflict     an item at its entry's revision with a different ciphertext hash, or a tombstone
//                where the manifest lists a live entry at that revision, in a copy no current
//                member signed.
//
// Items newer than or absent from the manifest are accepted; the next signed manifest lists them.
// So is a signed copy at its entry's revision that says something else (a sibling, after
// kemlock-core): two servers of a federation may each pick another head at one revision, and the
// next signed manifest lists the one served. A copy signed by a member since removed counts as
// signed only when it is the very copy this browser accepted before (vault.ts).
import {
  TOMBSTONE_HASH,
  type Manifest,
  type ManifestEntry,
  isBlank,
} from './format';

/** What the server served of one item: its revision and the hash of its ciphertext (hex). */
export interface Served {
  revision: number;
  hash: string;
  deleted: boolean;
  /**
   * The envelope opened under the account's keys. Only an item that opened is signed into a
   * manifest: its revision is part of what it was sealed under, so a revision the server made up
   * can not open. A tombstone has no envelope and never counts as opened.
   */
  opened: boolean;
  /** This browser wrote it (a tombstone it wrote is a deletion the person asked for). */
  own: boolean;
  /**
   * The write carried a signature that verified (src/manifest/writes.ts): a tombstone so signed is
   * a deletion by the account itself, or by a member allowed to write the space's collection, not
   * one the server or an app that can't sign made.
   */
  signed?: boolean;
  /** Signed by this account, on whichever device: its own to list when no manifest does. */
  mine?: boolean;
  /** For an item of a space: its collection and the key version it was served under. */
  collection?: string;
  keyVersion?: number;
  /** The copy taken in before this newer one, which is held: it stays the one listed. */
  kept?: { revision: number; hash: string };
}

/**
 * The furthest a revision or a counter may be above the one known before it is taken for a server
 * making numbers up: no run of writes gets 2^32 steps ahead of what a device last saw.
 */
export const MAX_JUMP = 2 ** 32;

/** Every item of one owner the server has served, by item id. */
export type Ledger = Map<string, Served>;

/** An id seen deleted, with the tombstone's revision and when this device first saw it (ms). */
export interface SeenDeleted {
  revision: number;
  seenAt: number;
}

export type DeletedRecord = Record<string, SeenDeleted>;

/**
 * How long the server keeps a tombstone. After that an id may honestly be made again from revision
 * 1, and a deleted entry leaves the manifest; what a device saw deleted it remembers for good.
 */
export const DELETED_RETENTION_MS = 180 * 24 * 3600 * 1000;

/** Whether a tombstone first seen then is older than the server keeps one. */
export const tombstoneExpired = (seen: SeenDeleted, now: number): boolean =>
  seen.seenAt < now - DELETED_RETENTION_MS;

export type FlaggedVerdict =
  | 'rolled-back'
  | 'missing'
  | 'resurrected'
  | 'deleted'
  | 'implausible'
  /** An item at its manifest entry's revision with a different ciphertext hash or deleted state. */
  | 'conflict'
  /** A revision whose write signature fails: never taken in. */
  | 'forged'
  /** A newer revision, without a signature, of an item of an owner whose writes are signed. */
  | 'unsigned'
  /** A revision signed by a member the space has taken out, above what was accepted before: never taken in. */
  | 'after-removal';

export interface Finding {
  id: string;
  verdict: FlaggedVerdict;
  /** The revision the server served; absent for a missing item. */
  revision?: number;
  /** The revision the manifest lists. */
  manifestRevision?: number;
}

type Verdict = FlaggedVerdict | 'expected' | 'unlisted' | 'sibling';

function classify(
  item: Served,
  entry: ManifestEntry | undefined,
  seen: SeenDeleted | undefined,
  now: number,
): Verdict {
  if (!item.own && entry && item.revision > entry.revision + MAX_JUMP) return 'implausible';
  const listedLive = entry !== undefined && !entry.deleted;
  if (!item.deleted) {
    // A tombstone is a revision of its own: a live copy at or below it is not the item's. A later
    // live entry the manifest lists (an undelete its writer signed) is the one way through.
    const seenAtOrAbove =
      seen !== undefined && item.revision <= seen.revision && !(listedLive && entry.revision > seen.revision);
    const listedDeleted = entry !== undefined && entry.deleted && item.revision <= entry.revision;
    if (seenAtOrAbove || listedDeleted) {
      if (seen === undefined) return 'resurrected';
      if (item.revision <= seen.revision) {
        if (!tombstoneExpired(seen, now)) return 'resurrected';
        // An id made again since the server dropped the tombstone: only the list vouches for it.
        if (listedLive && item.revision < entry.revision) return 'rolled-back';
        return listedLive && item.revision === entry.revision && item.hash === entry.hash ? 'expected' : 'unlisted';
      }
      return 'unlisted';
    }
  }
  if (!entry) return 'unlisted';
  if (item.deleted && !item.own && !item.signed && !entry.deleted && item.revision > entry.revision) {
    return 'deleted';
  }
  if (item.revision < entry.revision) return 'rolled-back';
  if (item.revision > entry.revision) return 'unlisted';
  if (item.deleted === entry.deleted && item.hash === entry.hash) return 'expected';
  // A blank entry says nothing of the copy: its signature, or the vault, decides.
  if (!item.deleted && isBlank(entry)) return 'unlisted';
  return item.signed ? 'sibling' : 'conflict';
}

/**
 * The findings that are a warning, in item id order. `deleted` is what this device saw before
 * this answer (record the answer's own tombstones after, with `recordDeleted`). A space's members are
 * sent every envelope of it, the collections they hold no key for included (sync_delta.rs), so an
 * entry the server did not serve is missing there as in an account's own vault.
 */
export function compareLedger(
  manifest: Manifest,
  deleted: DeletedRecord,
  ledger: Ledger,
  now: number = Date.now(),
): Finding[] {
  const entries = new Map(manifest.entries.map((entry) => [entry.id, entry]));
  const findings: Finding[] = [];
  for (const [id, item] of ledger) {
    const entry = entries.get(id);
    const verdict = classify(item, entry, deleted[id], now);
    if (
      verdict === 'rolled-back' ||
      verdict === 'resurrected' ||
      verdict === 'deleted' ||
      verdict === 'implausible' ||
      verdict === 'conflict'
    ) {
      findings.push({
        id,
        verdict,
        revision: item.revision,
        ...(entry ? { manifestRevision: entry.revision } : {}),
      });
    }
  }
  for (const entry of manifest.entries) {
    if (!entry.deleted && !ledger.has(entry.id)) {
      findings.push({ id: entry.id, verdict: 'missing', manifestRevision: entry.revision });
    }
  }
  return findings.sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
}

/**
 * The deleted ids after seeing `manifest` and `ledger`, at their highest revision, with the time
 * that deletion was first seen: a tombstone two revisions or more above the one recorded is another
 * deletion, of an item made again in between, and has its own time. None is ever dropped: once the server and the manifest have dropped a
 * tombstone, this is all that says an old copy of the item was deleted. Only a deletion someone
 * allowed made counts (kemlock-core): one the list names, which its signer vouches for, and one
 * served that this account wrote or whose write signature verified. A server's own, which it can
 * make for any id, is none, and nor is one in `held` (the vault refused it).
 */
export function recordDeleted(
  before: DeletedRecord,
  manifest: Manifest | undefined,
  ledger: Ledger,
  now: number,
  held: ReadonlySet<string> = new Set(),
): DeletedRecord {
  const out: DeletedRecord = { ...before };
  const see = (id: string, revision: number) => {
    const existing = out[id];
    if (!existing || existing.revision < revision) {
      // The next revision is the same deletion written again; further up, the item lived between.
      const same = existing !== undefined && revision <= existing.revision + 1;
      out[id] = { revision, seenAt: same ? existing.seenAt : now };
    }
  };
  for (const entry of manifest?.entries ?? []) if (entry.deleted) see(entry.id, entry.revision);
  for (const [id, item] of ledger) {
    if (item.deleted && !held.has(id) && (item.own || item.signed)) see(id, item.revision);
  }
  return out;
}

/**
 * The entries of the next manifest: what the last signed one lists, with items this device was
 * served taken in, and only these:
 *
 * - a live item whose envelope opened (or that this browser wrote), at a higher revision than
 *   listed, no more than `MAX_JUMP` above it;
 * - a signed sibling: a copy at the listed revision of a live entry that says something else and
 *   carries a verified write signature. Not with `keepListed`, which a space's list is made with:
 *   the listed copy stays listed beside the one served, until someone merges the two and writes the
 *   next revision (kemlock-core);
 * - a tombstone this browser wrote, one with a verified signature, or a higher one for an entry
 *   already deleted. An unsigned tombstone the server served for a live item is never signed in:
 *   it may be the server hiding the item;
 * - the copy taken in before a newer one that is held (`kept`);
 * - nothing for an id in `skip` (what the check flagged). A live item over a tombstone this device
 *   saw is listed only when it is above it and this account's or a member's signed write (kemlock-
 *   core takes those too), or, once the server keeps the tombstone no longer, made again by this
 *   account or listed live already.
 *
 * With `unopened`, a signed item that doesn't open here and no entry names is listed as well: what
 * a list signed over one that can't be trusted must not leave out.
 *
 * Nothing is taken from a lower revision (a rollback) and no entry is dropped for being unserved (a
 * hidden item), so signing never makes what the server did permanent. A tombstone the server no
 * longer serves, and that was first seen (with `now`) longer ago than the retention, is dropped, so
 * the manifest does not grow for ever.
 */
export function mergeEntries(
  base: ManifestEntry[],
  ledger: Ledger,
  deleted: DeletedRecord,
  skip: ReadonlySet<string>,
  now?: number,
  unopened = false,
  keepListed = false,
): ManifestEntry[] {
  const remembered = (id: string): boolean => {
    const seen = deleted[id];
    return seen !== undefined && (now === undefined || !tombstoneExpired(seen, now));
  };
  /** Whether a live item may be listed for all that this device saw its id deleted. */
  const afterDeletion = (item: Served, listed: ManifestEntry | undefined, seen: SeenDeleted): boolean => {
    const live = listed !== undefined && !listed.deleted;
    if (live && listed.revision > seen.revision) return true;
    if (item.revision > seen.revision) return item.own || item.signed === true;
    const expired = now !== undefined && tombstoneExpired(seen, now);
    return expired && (item.own || (item.signed === true && live));
  };
  const byId = new Map(base.map((entry) => [entry.id, entry]));
  for (const [id, item] of ledger) {
    const before = byId.get(id);
    // Held for a newer copy nobody vouches for: the accepted one stays listed, so that it can't be
    // withheld or served older to a device that never had it.
    if (item.kept && !item.opened && !item.own && !item.deleted && !deleted[id]) {
      if (
        !before ||
        (!before.deleted && item.kept.revision > before.revision) ||
        (isBlank(before) && item.kept.revision === before.revision)
      ) {
        byId.set(id, { id, revision: item.kept.revision, hash: item.kept.hash, deleted: false });
      }
    }
    if (skip.has(id)) continue;
    const listed = byId.get(id);
    const seen = deleted[id];
    if (item.deleted) {
      if (!item.own && !item.signed && !listed?.deleted) continue;
    } else {
      if (!item.opened && !item.own && !(unopened && item.signed && !listed)) continue;
      if (seen && !afterDeletion(item, listed, seen)) continue;
      // Listed deleted and nothing seen of it: only its writer's later write takes the entry.
      if (!seen && listed?.deleted && !item.own && !item.signed) continue;
    }
    if (listed && !item.own && item.revision > listed.revision + MAX_JUMP) continue;
    const entry: ManifestEntry = {
      id,
      revision: item.revision,
      hash: item.deleted ? TOMBSTONE_HASH : item.hash,
      deleted: item.deleted,
    };
    if (!listed) byId.set(id, entry);
    else if (item.revision > listed.revision) {
      byId.set(id, entry);
    } else if (!item.deleted && listed.deleted && seen && now !== undefined && tombstoneExpired(seen, now)) {
      // Made again from revision 1: it takes the place of the tombstone the server dropped.
      byId.set(id, entry);
    } else if (item.revision === listed.revision && !listed.deleted && (item.signed || isBlank(listed))) {
      // A space's second copy at the listed revision is left beside the listed one.
      if (!keepListed || item.own || item.deleted || isBlank(listed) || item.hash === listed.hash) byId.set(id, entry);
    }
  }
  return [...byId.values()].filter(
    (entry) => !entry.deleted || ledger.has(entry.id) || remembered(entry.id),
  );
}

/** Whether two entry lists say the same, whatever their order. */
export function sameEntries(a: ManifestEntry[], b: ManifestEntry[]): boolean {
  if (a.length !== b.length) return false;
  const other = new Map(b.map((entry) => [entry.id, entry]));
  return a.every((entry) => {
    const match = other.get(entry.id);
    return (
      match !== undefined &&
      match.revision === entry.revision &&
      match.hash === entry.hash &&
      match.deleted === entry.deleted
    );
  });
}
