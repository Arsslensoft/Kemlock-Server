// A space's chain as the page uses it (docs/crypto.md, "Space chain"). The worker verifies the
// records the server serves and keeps the state; this reads them, keeps the anchor in this browser,
// asks the person to compare the fingerprint first contact needs, and says how far a space can be
// trusted:
//
//  - `unchained`: the server serves no chain, as for a space made before chains. Its roster is only as good as what `verify.ts` can check.
//  - `verified`: the chain verified, and first contact is done (the anchor is kept, or this
//    account's own key made the chain). Members, roles, grants, key versions and keys come from
//    the chain.
//  - `first-contact`: the chain verifies but nobody compared a fingerprint yet. No key is opened,
//    and nothing about the space is shown as checked.
//  - `unverified`: the chain didn't verify, or couldn't be read. The space is "can't be checked":
//    no key is opened, nothing is sealed, and its items aren't synced.
import type {
  CollectionPermission,
  CustomPermission,
  MemberDto,
  MemberViewDto,
  SpaceViewDto,
  SpacesApi,
} from '@/api/spaces';
import type { ChainAnchor, ChainAnchorPromotion, ChainMember, ChainView } from '@/crypto/types';
import { decodeB64 } from '@/lib/b64url';
import {
  type AnchorStore,
  type ChainRestore,
  type KeptRoster,
  type PinStore,
  type RestoreMemory,
  type RestoreStore,
  memoryStores,
} from '@/spaces/anchors';
import type { ChainReads } from '@/spaces/chainReads';
import type { ChainedSpaceStore } from '@/spaces/chainedSync';
import type { SpaceCrypto } from '@/spaces/crypto';
import { holdSpaceWrites } from '@/spaces/holds';
import { markOpenedKey } from './boxes';
import { rosterOf } from './roster';

export interface ChainDeps {
  api: SpacesApi & Partial<Pick<ChainReads, 'headOf'>>;
  crypto: SpaceCrypto;
  /** Where this browser keeps its anchors; in memory for the page when left out. */
  anchors?: AnchorStore;
  /** Account-synced set of space IDs known to have a chain (in the personal vault `settings` item). */
  chainedSpaces?: ChainedSpaceStore;
  /** Where it keeps the members whose fingerprint a person compared; in memory when left out. */
  pins?: PinStore;
  /** What it keeps for restored servers; in memory when left out. */
  restores?: RestoreStore;
  /**
   * Whether this server is the space's home: a replica may only be behind. Taken as the home when
   * left out, for a server that federates nothing.
   */
  atHome?: (spaceId: string) => Promise<boolean>;
}

export type SpaceTrust =
  | { kind: 'unchained' }
  // `returned`: members a restored server brought back, for whom nothing is written yet.
  // `unchecked`: those of them who only may have been removed, a restore not being comparable.
  | { kind: 'verified'; view: ChainView; returned?: string[]; unchecked?: string[] }
  // `restored`: the fingerprint is compared again because a shorter chain was accepted.
  | { kind: 'first-contact'; view: ChainView; restored?: boolean }
  // `restorable`: the chain only ends earlier than the one accepted here, at the space's home.
  | { kind: 'unverified'; reason: string; seq: number | null; restorable?: boolean };

let fallback: ReturnType<typeof memoryStores> | undefined;

export function anchorStoreOf(deps: ChainDeps): AnchorStore {
  if (deps.anchors) return deps.anchors;
  fallback ??= memoryStores();
  return fallback.anchors;
}

export function restoresOf(deps: ChainDeps): RestoreStore {
  if (deps.restores) return deps.restores;
  fallback ??= memoryStores();
  return fallback.restores;
}

/**
 * Changes what is kept of restores, on what is kept now: a check that was under way while the
 * person accepted a restore must not write over that.
 */
async function updateMemory(
  deps: ChainDeps,
  me: string,
  spaceId: string,
  change: (latest: RestoreMemory) => RestoreMemory,
): Promise<RestoreMemory> {
  const store = restoresOf(deps);
  const next = change(await store.load(me, spaceId));
  await store.save(me, spaceId, next);
  return next;
}

/** Whether the chain `view` is of holds the record a restore gave up. */
function holdsRecord(restore: ChainRestore, links: readonly string[]): boolean {
  return links[restore.seq] === restore.link;
}

/**
 * The members a restore brought back who are in the space and neither removed again nor kept.
 * One seen out of the space is noted: a later invitation is a new decision.
 */
async function holdReturned(
  deps: ChainDeps,
  me: string,
  spaceId: string,
  view: ChainView,
  memory: RestoreMemory,
): Promise<string[]> {
  const inSpace = new Set(view.members.filter((m) => m.status !== 'removed').map((m) => m.id));
  const returned = new Set<string>();
  const gone = new Set<string>();
  for (const restore of memory.restores) {
    if (restore.lifted) continue;
    for (const id of restore.returned ?? []) {
      if (restore.cleared?.includes(id)) continue;
      if (!inSpace.has(id)) gone.add(id);
      else if (id !== me) returned.add(id);
    }
  }
  if (gone.size > 0) {
    await updateMemory(deps, me, spaceId, (latest) => ({
      ...latest,
      restores: latest.restores.map((restore) => {
        const out = (restore.returned ?? []).filter((id) => gone.has(id));
        return out.length === 0 ? restore : { ...restore, cleared: [...new Set([...(restore.cleared ?? []), ...out])] };
      }),
    }));
  }
  holdSpaceWrites(spaceId, returned.size > 0);
  return [...returned];
}

/** Those of `held` that no restore which holds them knows to have been removed. */
function uncheckedOf(memory: RestoreMemory, held: readonly string[]): string[] {
  return held.filter((id) =>
    memory.restores
      .filter((restore) => !restore.lifted && restore.returned?.includes(id))
      .every((restore) => restore.unchecked?.includes(id)),
  );
}

/** How far a verified view is trusted, given what is kept of restores. */
async function settle(
  deps: ChainDeps,
  me: string,
  spaceId: string,
  view: ChainView,
  memory: RestoreMemory,
): Promise<SpaceTrust> {
  if (!view.chained) return { kind: 'unchained' };
  // No shortcut after a restore, the account's own chain included.
  if (memory.uncompared) {
    holdSpaceWrites(spaceId, true);
    return { kind: 'first-contact', view, restored: true };
  }
  if (!view.trusted) return { kind: 'first-contact', view };
  const returned = await holdReturned(deps, me, spaceId, view, memory);
  if (returned.length === 0) return { kind: 'verified', view };
  const unchecked = uncheckedOf(memory, returned);
  return { kind: 'verified', view, returned, ...(unchecked.length > 0 ? { unchecked } : {}) };
}

/** Keeps who is in the space by this chain, unless a chain further along was noted. */
function rosterFor(view: ChainView, kept: KeptRoster | undefined): KeptRoster | undefined {
  if (!view.head || (kept && kept.head.seq > view.head.seq)) return kept;
  return rosterOf(view);
}

/** The promotions of both lists, each once: what the page already holds is never dropped. */
function mergePromotions(
  kept: ChainAnchorPromotion[] | undefined,
  reported: ChainAnchorPromotion[] | undefined,
): ChainAnchorPromotion[] | undefined {
  const merged = new Map<string, ChainAnchorPromotion>();
  for (const promotion of [...(kept ?? []), ...(reported ?? [])]) {
    merged.set(`${promotion.home}/${promotion.promotion}`, promotion);
  }
  return merged.size === 0 ? undefined : [...merged.values()];
}

/**
 * The anchor a verified chain gives: its head, epoch and links, with the confirmed owners at the
 * head (`anchorOwners`, as the worker takes them back). The promotions are those of the anchor kept
 * before and any the view reports, merged (`kept` is what this browser held when the chain was read).
 */
function anchorOf(view: ChainView, kept?: ChainAnchor): ChainAnchor | undefined {
  if (!view.head) return undefined;
  const promotions = mergePromotions(kept?.promotions, view.promotions);
  return {
    seq: view.head.seq,
    epoch: view.epoch,
    links: view.links,
    ...(view.anchorOwners ? { owners: view.anchorOwners } : {}),
    ...(promotions ? { promotions } : {}),
  };
}

/**
 * Keeps the anchor of a trusted chain this unlock already holds, when what is kept lacks the owners
 * it now has (an anchor from before they were kept) or is at another head. It is the first chance
 * after an upgrade, and it comes before any fence is met: the verifier moves a chain over a fence
 * only for an anchor that has owners to compare the fence's signer with. Never throws: the next
 * verified chain writes it too.
 */
async function keepHeldAnchor(deps: ChainDeps, me: string, spaceId: string, view: ChainView): Promise<void> {
  try {
    if (!view.trusted || !view.head) return;
    const store = anchorStoreOf(deps);
    const kept = await store.load(me, spaceId);
    if (kept?.owners && kept.seq === view.head.seq) return;
    const next = anchorOf(view, kept);
    if (next) await store.save(me, spaceId, next);
  } catch {
    // Not written now; a later verified chain does it.
  }
}

/**
 * Records `spaceId` in the account's synced chained-space set. Never throws: the local `seen` mark
 * is already written, and a later verification retries if the personal-vault write failed transiently.
 * The check does not wait for it: the write needs a sync, which may itself be opening this space.
 */
async function rememberChained(deps: ChainDeps, me: string, spaceId: string): Promise<void> {
  if (!deps.chainedSpaces) return;
  try {
    await deps.chainedSpaces.remember(me, spaceId);
  } catch {
    // Local `seen` mark stands; a later check retries persisting the synced set.
  }
}

/**
 * Whether this account already knows `spaceId` to have a space chain, either locally in IndexedDB
 * (`store.seen`) or in its synced personal-vault `chainedSpaces` set. Any failure reading the
 * synced set propagates so `checkSpaceChain` fails closed (`unverified`) instead of trusting
 * `/chain: []`.
 */
async function isKnownChained(
  deps: ChainDeps,
  store: AnchorStore,
  me: string,
  spaceId: string,
): Promise<boolean> {
  if (await store.seen(me, spaceId)) return true;
  if (!deps.chainedSpaces) return false;
  const synced = await deps.chainedSpaces.load(me);
  if (!synced.has(spaceId)) return false;
  try {
    await store.markSeen(me, spaceId);
  } catch {
    // Refusal still stands from the synced set even if IndexedDB cannot write.
  }
  return true;
}

/**
 * Reads a space's chain and verifies it. A chain this unlock already verified is kept in the
 * worker; only when the server has records past its head is the whole chain read and verified
 * again. Anything that goes wrong (the server can't be reached, the anchor can't be read, a record
 * is refused) is `unverified`: a space whose chain can't be read is not read as one with none.
 */
export async function checkSpaceChain(
  deps: ChainDeps,
  spaceId: string,
  me: string,
): Promise<SpaceTrust> {
  try {
    const held = await deps.crypto.spaceChainView(spaceId);
    if (held?.chained && held.head) {
      const { seq, link } = held.head;
      const now = await deps.api.headOf?.(spaceId);
      // Read from the head itself: a server that no longer has it was rolled back, not up to date.
      const same = now ? now.seq === seq && now.link === link : (await deps.api.chain(spaceId, seq)).length === 1;
      const accepted = await anchorStoreOf(deps).load(me, spaceId);
      if (same && (accepted?.seq ?? 0) <= seq) {
        const memory = await restoresOf(deps).load(me, spaceId);
        if (!memory.uncompared) await keepHeldAnchor(deps, me, spaceId, held);
        void rememberChained(deps, me, spaceId);
        return await settle(deps, me, spaceId, held, memory);
      }
    }
    const store = anchorStoreOf(deps);
    const [records, stored, memory] = await Promise.all([
      deps.api.chain(spaceId),
      store.load(me, spaceId),
      restoresOf(deps).load(me, spaceId),
    ]);
    let anchor = stored;
    // An anchor from before an accepted restore, which a tab that still held it may have put back.
    if (anchor && (memory.uncompared || memory.restores.some((r) => !r.lifted && holdsRecord(r, anchor?.links ?? [])))) {
      await store.drop(me, spaceId);
      anchor = undefined;
    }
    // A chain this worker verified before the restore was accepted, in another tab say, would
    // refuse the accepted one.
    if (held && memory.restores.some((r) => !r.lifted && holdsRecord(r, held.links))) {
      await deps.crypto.forgetSpaceChain(spaceId);
    }
    // When the server serves an empty chain and this browser holds no anchor, check both local
    // `seen` marks and the account's synced chained-space set before verifying so the worker itself
    // refuses the stripped chain and closes the space to unchained key operations.
    const knownChained =
      records.length === 0 && !anchor ? await isKnownChained(deps, store, me, spaceId) : false;
    const verdict = await deps.crypto.verifySpaceChain({
      spaceId,
      records,
      ...(anchor ? { anchor } : {}),
      ...(knownChained ? { knownChained: true } : {}),
    });
    if (!verdict.ok) {
      // A chain that was refused is still a chain: remember it, so none served next is not "none".
      if (records.length > 0) {
        await store.markSeen(me, spaceId);
        void rememberChained(deps, me, spaceId);
      }
      // Only a chain that agrees with the anchor and ends before it has a `seq` here.
      const restorable =
        verdict.reason === 'rolled back' && verdict.seq !== null && anchor !== undefined && (await atHome(deps, spaceId));
      return {
        kind: 'unverified',
        reason: verdict.reason,
        seq: verdict.seq,
        ...(restorable ? { restorable: true } : {}),
      };
    }
    const accepted = memory.uncompared;
    if (accepted && verdict.links[accepted.seq] !== accepted.links[accepted.seq]) {
      // Not the chain the person accepted: shorter still, or another one.
      const shorter = verdict.head !== undefined && verdict.head.seq < accepted.seq;
      const agrees = verdict.links.every((link, i) => link === accepted.links[i]);
      await deps.crypto.forgetSpaceChain(spaceId);
      return shorter && agrees
        ? {
            kind: 'unverified',
            reason: 'rolled back',
            seq: verdict.head?.seq ?? null,
            ...((await atHome(deps, spaceId)) ? { restorable: true } : {}),
          }
        : { kind: 'unverified', reason: 'forked', seq: null };
    }
    if (verdict.chained) {
      await store.markSeen(me, spaceId);
      void rememberChained(deps, me, spaceId);
    } else if (await isKnownChained(deps, store, me, spaceId)) {
      // This account has been served a chain for the space before (locally or in its synced vault
      // state): a server that serves none now has taken it back.
      return { kind: 'unverified', reason: 'rolled back', seq: null };
    }
    let kept = memory;
    if (memory.restores.some((r) => !r.lifted && holdsRecord(r, verdict.links))) {
      kept = await updateMemory(deps, me, spaceId, (latest) => ({
        ...latest,
        restores: latest.restores.map((r) => (holdsRecord(r, verdict.links) ? { ...r, lifted: true } : r)),
      }));
    }
    // The anchor is kept once first contact is done, and moves forward with every chain verified.
    const trusted = verdict.chained && verdict.trusted && !kept.uncompared;
    const next = trusted ? anchorOf(verdict, anchor) : undefined;
    if (next) {
      await store.save(me, spaceId, next, verdict.divergence !== undefined);
      const roster = rosterFor(verdict, kept.roster);
      if (roster && roster.head.link !== kept.roster?.head.link) {
        // Not over a restore accepted while this check ran: its roster is the one it kept.
        kept = await updateMemory(deps, me, spaceId, (latest) => (latest.uncompared ? latest : { ...latest, roster }));
      }
    }
    return await settle(deps, me, spaceId, verdict, kept);
  } catch {
    return { kind: 'unverified', reason: 'unreachable', seq: null };
  }
}

/** `ChainDeps.atHome`, taken as away when it can't be told. */
export async function atHome(deps: ChainDeps, spaceId: string): Promise<boolean> {
  try {
    return deps.atHome ? await deps.atHome(spaceId) : true;
  } catch {
    return false;
  }
}

/**
 * The person compared the fingerprint and it matched: the worker trusts the chain from now on, and
 * this browser keeps the anchor at the head that was compared.
 */
export async function acceptFirstContact(
  deps: ChainDeps,
  spaceId: string,
  me: string,
): Promise<SpaceTrust> {
  await deps.crypto.acceptFirstContact(spaceId);
  const view = await deps.crypto.spaceChainView(spaceId);
  if (!view?.chained) return { kind: 'unverified', reason: 'unreachable', seq: null };
  const anchor = anchorOf(view);
  if (anchor) await anchorStoreOf(deps).save(me, spaceId, anchor);
  const compared = await updateMemory(deps, me, spaceId, (latest) => {
    const roster = rosterFor(view, latest.roster);
    return { restores: latest.restores, ...(roster ? { roster } : {}) };
  });
  return settle(deps, me, spaceId, view, compared);
}

/** What a space is called in one of its keys' lists: the key of the space or of a collection. */
function chainKeyOf(collection: string | null): string {
  return collection === null ? 'space' : `collection:${collection}`;
}

/**
 * Opens one key through the chain (`collection` null is the space key): at the chain's current key
 * version, under the commitment's digest, the box's aad and the key check (`open_key`). Throws when
 * the chain has no seal of it for this account or any of those checks fails.
 */
export async function openChainedKey(
  deps: ChainDeps,
  spaceId: string,
  chain: ChainView,
  collection: string | null,
  servedVersion: number,
  sealed: string,
): Promise<void> {
  const key = chainKeyOf(collection);
  const held = chain.keys.find((k) => k.key === key);
  if (!held || held.sealSeq === undefined) {
    throw new Error('the chain has no seal of this key for this account');
  }
  const list = held.needsList ? await deps.api.chainSeals(spaceId, held.sealSeq) : undefined;
  await deps.crypto.openChainKey({
    spaceId,
    key,
    servedVersion,
    sealed: decodeB64(sealed),
    ...(list ? { list } : {}),
  });
  markOpenedKey(spaceId, key, null);
}

/**
 * Opens the space key and the collection keys this account holds, through the chain. The space key
 * must open; a collection key that doesn't is left out of what is returned, as one this account
 * doesn't hold.
 */
export async function openChainedKeys(
  deps: ChainDeps,
  spaceId: string,
  chain: ChainView,
  view: Pick<SpaceViewDto, 'me' | 'space' | 'collectionKeys'>,
): Promise<Set<string>> {
  const sealedSpaceKey = view.me.sealedSpaceKey;
  if (!sealedSpaceKey) throw new Error('the space key is not sealed to this account yet');
  await openChainedKey(
    deps,
    spaceId,
    chain,
    null,
    view.me.keyVersion ?? view.space.keyVersion,
    sealedSpaceKey,
  );
  const opened = new Set<string>();
  for (const copy of view.collectionKeys) {
    try {
      await openChainedKey(deps, spaceId, chain, copy.collection, copy.keyVersion, copy.sealed);
      opened.add(copy.collection);
    } catch {
      // A collection whose key doesn't check against the chain is one this account can't open.
    }
  }
  return opened;
}

const CHAIN_STATE: Record<ChainMember['status'], MemberDto['state']> = {
  invited: 'invited',
  confirmed: 'confirmed',
  removed: 'revoked',
};

/**
 * A member the chain has and the server's list doesn't: only what the chain says of them. `erased`
 * when the server would have listed an account that is there.
 */
function unlisted(member: ChainMember, erased: boolean): MemberViewDto {
  return {
    ...(erased ? { erased } : {}),
    user: member.id,
    role: member.role,
    custom: member.custom as CustomPermission[],
    state: CHAIN_STATE[member.status],
    invitedBy: member.invitedBy,
    invitedAt: 0,
    acceptedAt: null,
    sealedSpaceKey: null,
    keyVersion: null,
    confirmation: null,
    revokedAt: null,
    email: member.id,
    name: null,
    publicBundle: member.bundle ?? '',
    bundleSignature: '',
    userKeyVersion: member.bundleVersion ?? 0,
    needsReconfirmation: false,
  };
}

/**
 * The space as the verified chain says it is: who is in it and in what role, the collections and
 * their key versions, the groups and who is in them, and the grants. The server's lists give
 * names, emails and times and nothing else; a member the chain doesn't have, a collection or
 * group it doesn't have, and a grant it doesn't have are dropped. The one thing taken from the
 * server beside names and times is a newer bundle of a confirmed member than the chain's, which
 * is what asks for a new confirmation.
 */
export function overlayChain(
  view: SpaceViewDto,
  members: MemberViewDto[],
  chain: ChainView,
): { view: SpaceViewDto; members: MemberViewDto[] } {
  const serverMember = new Map(members.map((m) => [m.user, m]));
  // The server leaves out an erased account. Who manages users is otherwise sent everyone, and
  // anyone else the confirmed members only.
  const own = chain.members.find((m) => m.id === view.me.user);
  const seesAll =
    own?.role === 'owner' || own?.role === 'admin' || (own?.role === 'custom' && own.custom.includes('manage-users'));
  const merged: MemberViewDto[] = [];
  for (const chained of chain.members) {
    if (chained.status === 'removed') continue;
    const server = serverMember.get(chained.id) ?? unlisted(chained, seesAll || chained.status === 'confirmed');
    const state: MemberDto['state'] =
      chained.status === 'confirmed'
        ? 'confirmed'
        : // What an invited account answered is the server's to say: it has no key in the chain yet.
          server.state === 'accepted' || server.state === 'revoked'
          ? server.state
          : 'invited';
    // A confirmed member's keys are the chain's. When the server lists keys of a newer version
    // (the member replaced them since), those are shown instead, and the member is to be confirmed
    // again: a person compares the new fingerprint, and a `confirm` record makes the chain's
    // bundle the new one. Until then keys are sealed to the chain's bundle only.
    const newer =
      serverMember.has(chained.id) &&
      chained.bundleVersion !== undefined &&
      server.userKeyVersion > chained.bundleVersion;
    merged.push({
      ...server,
      role: chained.role,
      custom: chained.custom as CustomPermission[],
      state,
      invitedBy: chained.invitedBy,
      ...(chained.bundle && !newer
        ? { publicBundle: chained.bundle, userKeyVersion: chained.bundleVersion ?? server.userKeyVersion }
        : {}),
      ...(newer && chained.status === 'confirmed' ? { needsReconfirmation: true } : {}),
    });
  }
  const me = merged.find((m) => m.user === view.me.user);
  const chainedCollection = new Map(chain.collections.map((c) => [c.id, c]));
  const chainedGroup = new Map(chain.groups.map((g) => [g.id, g]));
  return {
    members: merged,
    view: {
      ...view,
      space: { ...view.space, keyVersion: chain.space.keyVersion },
      me: me
        ? { ...view.me, role: me.role, custom: me.custom, state: me.state, invitedBy: me.invitedBy }
        : view.me,
      collections: view.collections
        .filter((c) => chainedCollection.has(c.id))
        .map((c) => {
          const chained = chainedCollection.get(c.id);
          return { ...c, keyVersion: chained?.keyVersion ?? c.keyVersion, parent: chained?.parent ?? null };
        }),
      groups: view.groups
        .filter((g) => chainedGroup.has(g.id))
        .map((g) => ({ ...g, members: chainedGroup.get(g.id)?.members ?? [] })),
      grants: chain.grants.map((g) => ({
        collection: g.collection,
        grantee: g.grantee,
        permission: g.permission as CollectionPermission,
      })),
    },
  };
}

/** The name version a name of the chained space must be opened at: the one the chain recorded. */
export function nameVersionOf(
  chain: ChainView,
  kind: 'space' | 'collection' | 'group',
  id: string,
): number {
  if (kind === 'space') return chain.space.nameVersion;
  const found =
    kind === 'collection'
      ? chain.collections.find((c) => c.id === id)
      : chain.groups.find((g) => g.id === id);
  return found?.nameVersion ?? 0;
}
