// A space whose server was restored from an older backup (docs/crypto.md, "Restored server"): the
// chain it serves agrees with the one accepted here and ends before it. A server can't be told from
// a hostile one by that, and the shorter chain may hold a member removed since, so nothing moves on
// by itself: the person reads what it changes, accepts it, and compares the fingerprint again. The
// records the server lost can't be offered back: a browser keeps their links, not the records. No
// React in here.
import type { ChainAnchor, ChainView } from '@/crypto/types';
import type { ChainRestore, KeptRoster } from '@/spaces/anchors';
import { holdSpaceWrites } from '@/spaces/holds';
import { type ChainDeps, anchorStoreOf, atHome, restoresOf } from './chain';
import { rosterOf } from './roster';

/** The most restores kept for one space. */
const MAX_RESTORES = 16;

export interface RestorePreview {
  /** The `seq` of the last record accepted here, past the served head. */
  acceptedSeq: number;
  servedSeq: number;
  head: string;
  /** Whether the lists name everything: this browser kept who was in the space at `acceptedSeq`. */
  complete: boolean;
  /** Members removed before who would be in the space again. */
  returning: string[];
  /** Members whose role or access would be wider again. */
  widened: string[];
  /** Members who would not be in the space any more. */
  missing: string[];
  /** With a preview that isn't `complete`: every other member, any of whom may have been removed. */
  unchecked?: string[];
  /** Whether keys would go back to ones replaced since. */
  keysRolledBack: boolean;
}

/** Why the shorter chain can't be accepted now. */
export class RestoreRefused extends Error {
  constructor(readonly reason: 'not-rolled-back' | 'changed' | 'away') {
    super(reason);
    this.name = 'RestoreRefused';
  }
}

/** What the served chain (`view`) changes against who was in the space before (`kept`). */
export function previewOf(view: ChainView, kept: KeptRoster | undefined, anchor: ChainAnchor): RestorePreview {
  const head = view.head;
  if (!head) throw new RestoreRefused('not-rolled-back');
  const base = { acceptedSeq: anchor.seq, servedSeq: head.seq, head: head.link };
  // A state no further on than the served chain shows nothing that was given up.
  if (!kept || kept.head.seq <= head.seq) {
    return { ...base, complete: false, returning: [], widened: [], missing: [], keysRolledBack: false };
  }
  const now = rosterOf(view);
  const returning: string[] = [];
  const widened: string[] = [];
  for (const [id, member] of Object.entries(now.members)) {
    const before = kept.members[id];
    if (!member.in || !before) continue;
    if (!before.in) returning.push(id);
    else if (
      member.rank > before.rank ||
      Object.entries(member.access).some(([collection, bits]) => (bits & ~(before.access[collection] ?? 0)) !== 0)
    ) {
      widened.push(id);
    }
  }
  const missing = Object.entries(kept.members)
    .filter(([id, member]) => member.in && !now.members[id]?.in)
    .map(([id]) => id);
  const keysRolledBack =
    kept.spaceKeyVersion > now.spaceKeyVersion ||
    Object.entries(kept.collections).some(([id, version]) => version > (now.collections[id] ?? version));
  return {
    ...base,
    complete: kept.head.seq === anchor.seq && kept.head.link === anchor.links[anchor.seq],
    returning,
    widened,
    missing,
    keysRolledBack,
  };
}

/**
 * A preview that couldn't name everyone leaves any other member as one who may have been removed
 * since: each is held until kept or removed, like a returning one.
 */
function withUnchecked(preview: RestorePreview, view: ChainView, me: string): RestorePreview {
  if (preview.complete) return preview;
  const unchecked = view.members
    .filter((member) => member.status !== 'removed' && member.id !== me && !preview.returning.includes(member.id))
    .map((member) => member.id);
  return unchecked.length > 0 ? { ...preview, unchecked } : preview;
}

/** The served chain, checked to agree with what was accepted here and only end before it. */
async function restorable(deps: ChainDeps, spaceId: string, me: string) {
  if (!(await atHome(deps, spaceId))) throw new RestoreRefused('away');
  const memory = await restoresOf(deps).load(me, spaceId);
  const anchor = memory.uncompared ?? (await anchorStoreOf(deps).load(me, spaceId));
  if (!anchor) throw new RestoreRefused('not-rolled-back');
  // The chain the worker holds would be an anchor of its own, and refuse the shorter one.
  await deps.crypto.forgetSpaceChain(spaceId);
  const records = await deps.api.chain(spaceId);
  const view = await deps.crypto.verifySpaceChain({ spaceId, records });
  // Nothing is opened from the view: it was read to be shown, and is forgotten again.
  await deps.crypto.forgetSpaceChain(spaceId);
  if (
    !view.ok ||
    !view.chained ||
    !view.head ||
    view.head.seq >= anchor.seq ||
    view.links.some((link, i) => link !== anchor.links[i])
  ) {
    throw new RestoreRefused('not-rolled-back');
  }
  return { memory, anchor, view };
}

/** What accepting the server's shorter chain would change. Nothing is stored. */
export async function restorePreview(deps: ChainDeps, spaceId: string, me: string): Promise<RestorePreview> {
  const { memory, anchor, view } = await restorable(deps, spaceId, me);
  return withUnchecked(previewOf(view, memory.roster, anchor), view, me);
}

/**
 * Accepts the server's shorter chain, as the person chose after reading `reviewed`. The anchor held
 * is dropped and the shorter chain kept **uncompared**: no key is opened until the fingerprint is
 * compared again (`acceptFirstContact`).
 */
export async function acceptRestoredChain(
  deps: ChainDeps,
  spaceId: string,
  me: string,
  reviewed: RestorePreview,
  now: () => number = Date.now,
): Promise<void> {
  const { memory, anchor, view } = await restorable(deps, spaceId, me);
  const preview = withUnchecked(previewOf(view, memory.roster, anchor), view, me);
  if (preview.acceptedSeq !== reviewed.acceptedSeq || preview.head !== reviewed.head) {
    throw new RestoreRefused('changed');
  }
  const seq = preview.servedSeq + 1;
  const link = anchor.links[seq] as string;
  const generation = Math.max(
    1,
    ...memory.restores.filter((r) => r.seq === seq && r.link === link).map((r) => r.generation + 1),
  );
  const unchecked = preview.unchecked ?? [];
  const returned = [...preview.returning, ...unchecked];
  const restore: ChainRestore = {
    seq,
    link,
    at: now(),
    generation,
    ...(returned.length > 0 ? { returned } : {}),
    ...(unchecked.length > 0 ? { unchecked } : {}),
  };
  // Saved first: from here on the old anchor counts for nothing, whatever happens next.
  await restoresOf(deps).save(me, spaceId, {
    restores: [...memory.restores, restore].slice(-MAX_RESTORES),
    uncompared: {
      seq: preview.servedSeq,
      epoch: view.epoch,
      links: view.links,
      ...(view.anchorOwners ? { owners: view.anchorOwners } : {}),
      ...(anchor.promotions ? { promotions: anchor.promotions } : {}),
    },
    roster: rosterOf(view),
  });
  await anchorStoreOf(deps).drop(me, spaceId);
}

/** Writes go on although a restore brought `members` back: the person chose to keep them. */
export async function keepReturned(deps: ChainDeps, spaceId: string, me: string, members: string[]): Promise<void> {
  const memory = await restoresOf(deps).load(me, spaceId);
  const kept = new Set(members);
  await restoresOf(deps).save(me, spaceId, {
    ...memory,
    restores: memory.restores.map((restore) => {
      const chosen = (restore.returned ?? []).filter((id) => kept.has(id));
      return chosen.length === 0 ? restore : { ...restore, cleared: [...new Set([...(restore.cleared ?? []), ...chosen])] };
    }),
  });
  holdSpaceWrites(spaceId, false);
}
