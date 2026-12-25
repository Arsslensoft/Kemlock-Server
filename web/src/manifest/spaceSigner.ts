// Who may sign a space's manifest, for `SpaceSigner` (keeper.ts).
//
// docs/crypto.md ("Using the state", Manifest) accepts a space manifest only from a signer the
// verified space chain shows as `confirmed` with `edit` on at least one collection, and checks it
// with the bundle the chain records for that signer. That is what answers here for a space with a
// chain: the state the worker verified (`deps.chain`), never the server's member list. Access is
// by grant only, so an owner or admin who holds no editing grant doesn't sign.
//
// A space with no chain has no verified state, so the server's member list is all there is, and
// what can be checked is whose keys the bundle is: the signer must be listed as `confirmed`, hold
// `edit` on a collection (as owner or admin, or by a grant, direct or through a group), and their
// keys must trace to a confirmation this browser can follow to itself or to a fingerprint a person
// compared here (`verifiedRecipient`, src/features/spaces/verify.ts). A server that invented a
// member can't pass its own manifest off that way. This account's own keys are known for certain,
// and are held to the bundle they make.
//
// A space whose chain is refused, can't be read, or waits for first contact has no signer at all.
//
// For a write signature (`former`) a member who may no longer write there also answers: one taken
// out, or one still confirmed whose edit on the item's collection is gone. What they signed while
// they could is still theirs, so `standing` says `removed` and the write counts only as what was
// accepted before (`writes.ts`).
//
// A manifest is another matter (`manifest`, the apps' rule): of those who may write no more, one who
// could write once (taken out, or left without edit) answers, and once the space key was replaced
// after that only to a browser that holds no manifest of the space yet. A key replacement under way,
// or items left under an old key, is no reason to take one: every browser behind a finished
// replacement would, and a former member holds those keys, so a server working with them could make
// such a manifest up. What such a manifest vouches for is limited, and a browser with none takes it
// only when nothing was served under a key made since (keeper.ts, `formerSince`).
import type {
  CollectionPermission,
  GrantDto,
  GroupDto,
  MemberViewDto,
  SpaceViewDto,
  SpacesApi,
} from '@/api/spaces';
import type { CryptoPort } from '@/crypto-port';
import type { ChainView } from '@/crypto/types';
import type { SpaceTrust } from '@/features/spaces/chain';
import { MemberNotVerified, verifiedRecipient } from '@/features/spaces/verify';
import { decodeB64 } from '@/lib/b64url';
import { parseBundle } from '@/sharing/bundle';
import type { PinStore } from '@/spaces/anchors';
import type { SpaceCrypto } from '@/spaces/crypto';
import type { SpaceSigner } from './keeper';

const EDIT: string[] = ['edit', 'edit-hide-passwords', 'manage'];

export function uuidText(bytes: Uint8Array): string {
  const hex = [...bytes].map((byte) => byte.toString(16).padStart(2, '0')).join('');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

/** Whether `member` may edit at least one collection: as owner or admin, or by a grant. */
export function canEditSomewhere(
  member: Pick<MemberViewDto, 'user' | 'role'>,
  view: { collections: Array<{ id: string }>; grants: GrantDto[]; groups: Array<Pick<GroupDto, 'id' | 'members'>> },
): boolean {
  if (view.collections.length === 0) return false;
  if (member.role === 'owner' || member.role === 'admin') return true;
  return editsByGrant(member.user, view);
}

/**
 * Whether a grant to the account, or to a group it is in, lets it edit a collection that exists:
 * any of them, or `collection` when one is named.
 */
function editsByGrant(
  user: string,
  view: {
    collections: Array<{ id: string }>;
    grants: Array<{ collection: string; grantee: string; permission: string | CollectionPermission }>;
    groups: Array<{ id: string; members: string[] }>;
  },
  collection?: string,
): boolean {
  return view.grants.some((grant) => {
    if (!EDIT.includes(grant.permission)) return false;
    if (collection !== undefined && grant.collection !== collection) return false;
    if (!view.collections.some((collection) => collection.id === grant.collection)) return false;
    const [kind, id] = grant.grantee.split(':');
    if (kind === 'user') return id === user;
    if (kind === 'group') return view.groups.find((group) => group.id === id)?.members.includes(user) ?? false;
    return false;
  });
}

export interface SpaceSignerDeps {
  spaces: Pick<SpacesApi, 'members' | 'get'>;
  crypto: Pick<CryptoPort, 'fingerprint' | 'ownFingerprint'>;
  /** The signed-in account's id, or null. */
  accountId: () => string | null;
  /**
   * How far a space's chain can be trusted: reads it and verifies it in the worker, as the space
   * page does (`checkSpaceChain`). `verified` carries the state the worker holds.
   */
  chain: (space: string, me: string) => Promise<SpaceTrust>;
  /** What traces a member of a space with no chain: the worker's checks and this browser's pins. */
  trace: { crypto: SpaceCrypto; pins?: PinStore | undefined };
}

/** What is asked of a signer of one item's write, beyond signing a manifest. */
interface Asked {
  former: boolean;
  /** The collection of the item: the right to edit is asked of it, not of the space. */
  collection?: string | undefined;
  /** A former signer of the space's manifest is asked for; `holdsOne` when this browser has one. */
  manifest?: { holdsOne: boolean } | undefined;
}

/** A signer's bundle and whether they may write no more: then the write counts only up to what was accepted before (`writes.ts`). */
interface Standing {
  bundle: Uint8Array;
  removed: boolean;
  /** Of a former signer of a list whose space key was replaced since: see `SpaceSigner.formerSince`. */
  since?: Record<string, number> | undefined;
}

/** The bundle the chain records for `signer`, null unless it shows them confirmed with `edit`. A write signed before the member was taken out or lost that right is still theirs (docs/crypto.md, "Signed item writes"), so for `former` they count too; whether they could edit then isn't known. */
function chained(view: ChainView, signer: string, { former, collection, manifest }: Asked): Standing | null {
  const member = view.members.find((candidate) => candidate.id === signer);
  if (!member) return null;
  let text: string | undefined;
  let removed = false;
  let since: Record<string, number> | undefined;
  if (manifest) {
    if (member.formerWriter && !(manifest.holdsOne && member.formerReplaced)) text = member.formerBundle;
    removed = true;
    if (member.formerReplaced) {
      // A collection made after the replacement is under newer keys whatever its version.
      since = Object.fromEntries(view.collections.map((c) => [c.id, member.replacedKeys?.[c.id] ?? 0]));
    }
  } else {
    if (member.status === 'confirmed') {
      text = member.bundle;
      removed = !editsByGrant(signer, view, collection);
    } else if (member.status === 'removed') {
      text = member.bundle ?? member.formerBundle;
      removed = true;
    }
    if (removed && !former) return null;
  }
  if (!text) return null;
  let bundle: Uint8Array;
  try {
    bundle = decodeB64(text);
  } catch {
    return null;
  }
  const parsed = parseBundle(bundle);
  if (!parsed || uuidText(parsed.accountId) !== signer) return null;
  return { bundle, removed, since };
}

/** The member list's view of who may sign for a space with no chain: the bundle of `signer`, or null. */
async function unchained(
  deps: SpaceSignerDeps,
  space: string,
  signer: string,
  me: string,
  { former, collection, manifest }: Asked,
): Promise<Standing | null> {
  // With no chain nothing says what was replaced since: a browser that holds a manifest takes none
  // from a former signer, and one still in the space who may write no more never signs it.
  if (manifest?.holdsOne) return null;
  const [members, view]: [MemberViewDto[], SpaceViewDto] = await Promise.all([
    deps.spaces.members(space),
    deps.spaces.get(space),
  ]);
  // A write signed before the member was taken out is still theirs, so for `former` a revoked
  // member counts too; whether they could edit then isn't known.
  const member = members.find(
    (candidate) =>
      candidate.user === signer && (candidate.state === 'confirmed' || (former && candidate.state === 'revoked')),
  );
  if (!member) return null;
  // In a space with no chain an owner or admin edits everything; anyone else by a grant.
  const edits =
    collection === undefined || member.role === 'owner' || member.role === 'admin'
      ? canEditSomewhere(member, view)
      : editsByGrant(member.user, view, collection);
  const removed = member.state === 'revoked' || !edits;
  if (removed && !former) return null;
  if (manifest && member.state !== 'revoked') return null;
  let bundle: Uint8Array;
  try {
    bundle = decodeB64(member.publicBundle);
  } catch {
    return null;
  }
  const parsed = parseBundle(bundle);
  if (!parsed || uuidText(parsed.accountId) !== signer) return null;
  // The keys must be the ones a person, or someone this browser can trace to itself, confirmed.
  try {
    await verifiedRecipient(
      { crypto: deps.trace.crypto, spaceId: space, members, me, pins: deps.trace.pins },
      // A member taken out is traced as the member they were when they signed.
      member.state === 'revoked' ? { ...member, state: 'confirmed' } : member,
    );
  } catch (error) {
    if (error instanceof MemberNotVerified) return null;
    throw error;
  }
  return { bundle, removed };
}

/** Who may sign for `space`: the bundle of `signer`, or null. */
async function lookup(
  deps: SpaceSignerDeps,
  space: string,
  signer: string,
  asked: Asked,
): Promise<Standing | null> {
  const me = deps.accountId();
  if (me === null) return null;
  const trust = await deps.chain(space, me);
  if (trust.kind === 'verified') {
    const found = await chained(trust.view, signer, asked);
    // A member a restore brought back writes as one removed, until they are removed again or kept.
    if (!found || asked.manifest || !trust.returned?.includes(signer)) return found;
    return asked.former ? { ...found, removed: true } : null;
  }
  if (trust.kind !== 'unchained') return null;
  return unchained(deps, space, signer, me, asked);
}

export function createSpaceSigner(deps: SpaceSignerDeps): SpaceSigner {
  /** What the last answer for each (space, signer) found: removed, or a member. */
  const standings = new Map<string, 'member' | 'removed'>();
  const replaced = new Map<string, Record<string, number> | undefined>();
  /** The spaces that waited for first contact when last looked up. */
  const waiting = new Set<string>();
  const traced: SpaceSignerDeps = {
    ...deps,
    chain: async (space, me) => {
      const trust = await deps.chain(space, me);
      if (trust.kind === 'first-contact') waiting.add(space);
      else waiting.delete(space);
      return trust;
    },
  };
  const answer: SpaceSigner = async (space, signer, options) => {
    const collection = options?.collection;
    const asked = { former: options?.former === true, collection, manifest: options?.manifest };
    const found = await lookup(traced, space, signer, asked);
    if (!found) return null;
    const { bundle } = found;
    if (signer === deps.accountId()) {
      // Our own keys are known for certain: the bundle must be the one they make.
      const own = await deps.crypto.ownFingerprint().catch(() => null);
      if (own === null || own !== (await deps.crypto.fingerprint(bundle))) return null;
    }
    if (options?.manifest) replaced.set(`${space}/${signer}`, found.since);
    else standings.set(`${space}/${signer}/${collection ?? ''}`, found.removed ? 'removed' : 'member');
    return bundle;
  };
  // What it answers is the verified chain's, or keys traced to a confirmation this browser can follow:
  // vouched, so the write checker may pin a bundle taken from it (`writes.ts`).
  answer.vouched = true;
  answer.unchecked = (space) => waiting.has(space);
  // Whether the member it last answered for may write there no more; a write of theirs counts
  // only up to what this browser accepted before.
  answer.standing = (space, signer, collection) => standings.get(`${space}/${signer}/${collection ?? ''}`);
  answer.formerSince = (space, signer) => replaced.get(`${space}/${signer}`);
  return answer;
}
