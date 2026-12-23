// How a device sorts what the server serves against the signed manifest, after kemlock-core's
// `manifest_compare.dart` (one item at a time). The manifest is a floor, not a full list: items a
// device other than this one wrote after the manifest was signed (the Kemlock app, Amethystora
// Vault) are newer than their entry or unlisted, and that is fine. What is not fine:
//
//   rolled-back  the item has a lower revision than its entry;
//   missing      the entry is live and the server serves the item not at all, not even a tombstone;
//   resurrected  an id this device saw deleted comes back at or below the tombstone's revision, or
//                is served live where the manifest lists it deleted;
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
import { TOMBSTONE_HASH, type Manifest, type ManifestEntry } from './format';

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

/** How long a device remembers an id it saw deleted: as long as the server keeps tombstones. */
export const DELETED_RETENTION_MS = 180 * 24 * 3600 * 1000;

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

function classify(item: Served, entry: ManifestEntry | undefined, seenDeletedAt: number | undefined): Verdict {
  if (!item.own && entry && item.revision > entry.revision + MAX_JUMP) return 'implausible';
  if (!item.deleted) {
    if (seenDeletedAt !== undefined) {
      // An id this device saw deleted is back. A later live entry the manifest lists (an undelete
      // its writer signed) is the one way through.
      const listedLaterAndLive = entry !== undefined && !entry.deleted && entry.revision > seenDeletedAt;
      if (item.revision <= seenDeletedAt || !listedLaterAndLive) return 'resurrected';
    }
    // A tombstone is a revision of its own: a live copy at or below it is not the item's.
    if (entry?.deleted && item.revision <= entry.revision) return 'resurrected';
  }
  if (!entry) return 'unlisted';
  if (item.deleted && !item.own && !item.signed && !entry.deleted && item.revision > entry.revision) {
    return 'deleted';
  }
  if (item.revision < entry.revision) return 'rolled-back';
  if (item.revision > entry.revision) return 'unlisted';
  if (item.deleted === entry.deleted && item.hash === entry.hash) return 'expected';
  return item.signed ? 'sibling' : 'conflict';
}

/**
 * The findings that are a warning, in item id order. `deleted` is what this device saw before
 * this answer (record the answer's own tombstones after, with `recordDeleted`). A space's members are
 * sent every envelope of it, the collections they hold no key for included (sync_delta.rs), so an
 * entry the server did not serve is missing there as in an account's own vault.
 */
export function compareLedger(manifest: Manifest, deleted: DeletedRecord, ledger: Ledger): Finding[] {
  const entries = new Map(manifest.entries.map((entry) => [entry.id, entry]));
  const findings: Finding[] = [];
  for (const [id, item] of ledger) {
    const entry = entries.get(id);
    const verdict = classify(item, entry, deleted[id]?.revision);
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
 * The deleted ids after seeing `manifest` and `ledger`: every tombstone in either, at its highest
 * revision, with the time it was first seen. Ids seen more than the retention ago are dropped once
 * neither lists them: dropped earlier, they would be read back from the manifest as new ones.
 * `mergeEntries` leaves the old ones out of the next manifest.
 */
export function recordDeleted(
  before: DeletedRecord,
  manifest: Manifest | undefined,
  ledger: Ledger,
  now: number,
): DeletedRecord {
  const out: DeletedRecord = { ...before };
  const see = (id: string, revision: number) => {
    const existing = out[id];
    if (!existing || existing.revision < revision) {
      out[id] = { revision, seenAt: existing?.seenAt ?? now };
    }
  };
  const listed = new Set<string>();
  for (const entry of manifest?.entries ?? []) {
    if (!entry.deleted) continue;
    listed.add(entry.id);
    see(entry.id, entry.revision);
  }
  for (const [id, item] of ledger) {
    if (!item.deleted) continue;
    listed.add(id);
    see(id, item.revision);
  }
  for (const [id, seen] of Object.entries(out)) {
    if (!listed.has(id) && seen.seenAt < now - DELETED_RETENTION_MS) delete out[id];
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
 *   carries a verified write signature;
 * - a tombstone this browser wrote, or a higher one for an entry already deleted. A tombstone the
 *   server served for a live item is never signed in: it may be the server hiding the item;
 * - nothing for an id in `skip` (what the check flagged), and no live item for an id this device
 *   saw deleted unless the last manifest lists it live above that tombstone: a person's own write
 *   to an item the server brought back must not sign the resurrection in.
 *
 * Nothing is taken from a lower revision (a rollback), no entry is dropped for being unserved (a
 * hidden item), and a deleted entry stays deleted, so signing never makes what the server did
 * permanent. A tombstone the server no longer serves, and that this device no longer remembers
 * deleting or (with `now`) first saw longer ago than the retention, is dropped, so the manifest
 * does not grow for ever.
 */
export function mergeEntries(
  base: ManifestEntry[],
  ledger: Ledger,
  deleted: DeletedRecord,
  skip: ReadonlySet<string>,
  now?: number,
): ManifestEntry[] {
  const remembered = (id: string): boolean => {
    const seen = deleted[id];
    return seen !== undefined && (now === undefined || seen.seenAt >= now - DELETED_RETENTION_MS);
  };
  const byId = new Map(base.map((entry) => [entry.id, entry]));
  for (const [id, item] of ledger) {
    if (skip.has(id)) continue;
    const listed = byId.get(id);
    if (item.deleted) {
      if (!item.own && !item.signed && !listed?.deleted) continue;
    } else {
      if (!item.opened && !item.own) continue;
      const seen = deleted[id];
      if (seen && !(listed && !listed.deleted && listed.revision > seen.revision)) continue;
    }
    if (listed && !item.own && item.revision > listed.revision + MAX_JUMP) continue;
    const entry: ManifestEntry = {
      id,
      revision: item.revision,
      hash: item.deleted ? TOMBSTONE_HASH : item.hash,
      deleted: item.deleted,
    };
    if (!listed) byId.set(id, entry);
    else if (item.revision > listed.revision && !(listed.deleted && !item.deleted)) {
      byId.set(id, entry);
    } else if (item.revision === listed.revision && item.signed && !listed.deleted) {
      byId.set(id, entry);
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
