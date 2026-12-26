// Spaces as the page works with them: what to read, how to open names, and the sealing each
// membership change needs. No React in here, so the logic is tested with fakes.
//
// A confirmation is the one step that puts keys in someone's hands, so it only happens with a
// fingerprint the browser worked out itself from the member's bundle (src/sharing/bundle.ts),
// never one the server sent.
import type {
  CollectionDto,
  CollectionPermission,
  CustomPermission,
  GrantDto,
  GroupDto,
  MemberDto,
  MemberViewDto,
  OffboardedDto,
  ServedItemDto,
  SpaceRole,
  SpaceSummaryDto,
  SpaceViewDto,
} from '@/api/spaces';
import { isApiError } from '@/api/errors';
import { SpaceWritesHeldError } from '@/lib/errors';
import { spaceWritesHeld } from '@/spaces/holds';
import { onForget } from '@/app/forget';
import type { SpaceReportsApi } from '@/api/spaceReports';
import type { ItemDto, VaultServersDto } from '@/api/types';
import type { VaultItem } from '@/features/vault/vault';
import type {
  ChainBuilt,
  ChainChange,
  ChainHomeServer,
  ChainPoliciesChange,
  ChainReplacement,
  ChainView,
} from '@/crypto/types';
import { decodeB64, encodeB64 } from '@/lib/b64url';
import {
  type ManifestEntry,
  ciphertextHash,
  isBlank,
} from '@/manifest/format';
import type { AcceptedList } from '@/manifest/keeper';
import type { WriteVerdict } from '@/manifest/writes';
import { type Fingerprint, fingerprintBytes } from '@/sharing/bundle';
import type { AnchorStore, PinStore, RestoreStore, SignedFloor } from '@/spaces/anchors';
import type { ChainedSpaceStore } from '@/spaces/chainedSync';
import type { SpaceCrypto } from '@/spaces/crypto';
import { openSpaceKeys } from './keys';
import { resealSpaceReportMeta } from '@/features/reports/spaceReportStore';
import {
  type ChainDeps,
  type SpaceTrust,
  checkSpaceChain,
  nameVersionOf,
  openChainedKey,
  openChainedKeys,
  overlayChain,
} from './chain';
import type { BoxStore } from '@/spaces/boxstore';
import {
  KeyBoxRefused,
  type ReadOnlyNote,
  lazyContext,
  openKeyBox,
  openUnchainedKeys,
  signedInAccount,
} from './boxes';
import { MemberNotVerified, type Recipient, checkBundle, verifiedRecipient } from './verify';

export interface SpaceDeps {
  api: ChainDeps['api'];
  crypto: SpaceCrypto;
  newId?: () => string;
  /** Where this browser keeps the anchors of the chains it verified; its IndexedDB when left out. */
  anchors?: AnchorStore;
  /** Account-synced set of space IDs known to have a chain (in the personal vault `settings` item). */
  chainedSpaces?: ChainedSpaceStore;
  /** Where it keeps the members whose fingerprint a person compared here. */
  pins?: PinStore;
  /** What it keeps for restored servers (`ChainDeps`). */
  restores?: RestoreStore;
  atHome?: (spaceId: string) => Promise<boolean>;
  /** Where it keeps the key boxes it accepted, so one sealed before keys were signed is flagged once. */
  boxes?: BoxStore;
  /** The id of the account signed in here, from the session; the server's word for it is only checked against it. */
  account?: () => string | null;
  /** The time in Unix seconds, for the records this browser signs. */
  now?: () => number;
  /**
   * Told of the items of a space this browser wrote outside the vault's own writes (a key
   * replacement's), so the space's signed manifest lists them (src/manifest/keeper.ts).
   */
  wrote?: (items: ItemDto[]) => Promise<void>;
  /**
   * The last verified manifest of a space (src/manifest/keeper.ts): what an item has to match to be
   * re-written by a key replacement. Null when there is none; left out, it is none.
   */
  acceptedList?: (spaceId: string) => Promise<AcceptedList>;
  /** The signed revisions of the space this browser accepted (src/spaces/anchors.ts). */
  floorOf?: (spaceId: string) => Promise<SignedFloor>;
  /** Whether the vault holds the item aside as an older copy of one deleted for good. */
  heldOldCopy?: (id: string) => boolean;
  /**
   * The bundle `account` had at `version`, from the server's bundle history, when it is the one
   * this browser pinned while it was current (src/manifest/bundleHistory.ts); null for anything else.
   */
  pastBundle?: (account: string, version: number) => Promise<Uint8Array | null>;
  /**
   * Stores the signed manifest of what this browser wrote now, rather than a moment later; false
   * when it couldn't be, and will be tried again. Left out, nothing is waited for.
   */
  published?: () => Promise<boolean>;
  /**
   * The write signature verdict of each of `items`, in order, against the space as it is now
   * (src/manifest/writes.ts). Left out, only the manifest vouches for an item.
   */
  writeVerdicts?: (
    items: ItemDto[],
    /** Each item's collection as accepted before, where its writer must have edit too. */
    from?: Array<string | undefined>,
  ) => Promise<Array<WriteVerdict | undefined>>;
  /**
   * The space report routes: a key replacement seals the space's report data again under the new key
   * with them (docs/security-reports.md of kemlock-core, section 13.4). Left out, nothing is.
   */
  reports?: Pick<SpaceReportsApi, 'getReportMeta' | 'putReportMeta'>;
  /**
   * Where the space's vault is held, for a federated space (`GET /config?vault=`); null when it
   * isn't federated. Left out, no space has moved.
   */
  servers?: (spaceId: string) => Promise<SpaceServers | null>;
}

/** A space's vault as `/config` gives it, with the id of the server that answered. */
export type SpaceServers = VaultServersDto & { serverId: string };

/** One move of a space's home its chain hasn't named yet: what one `fence` record needs. */
export interface MissedMove {
  /** The epoch the chain has once this move is confirmed. */
  epoch: number;
  promotion: string;
  servers: ChainHomeServer[];
}

/**
 * The space's home moved and its chain doesn't say so yet (docs/crypto.md, "`fence`"): until it
 * does, nothing about its members, rights or keys can change.
 */
export type SpaceMove =
  /** This server, at `address`, is the home and this account an Owner: the moves to sign, oldest first. */
  | { kind: 'sign'; address?: string; moves: MissedMove[] }
  /**
   * An Owner has to open the space, at `address` when this server isn't its home. `you`: this
   * account is an Owner.
   */
  | { kind: 'owner'; address?: string; you?: true }
  /** This server didn't give the records a `fence` needs. */
  | { kind: 'unproven' };

/** What a space whose home moved needs, or undefined when its chain is at the home's epoch. */
export function spaceMove(chain: Pick<ChainView, 'epoch'>, held: SpaceServers, owner: boolean): SpaceMove | undefined {
  const missed = held.epoch - chain.epoch;
  if (missed <= 0) return undefined;
  const home = held.servers.find((server) => server.role === 'home');
  if (!home || home.serverId !== held.serverId) {
    return { kind: 'owner', ...(home?.address ? { address: home.address } : {}), ...(owner ? { you: true as const } : {}) };
  }
  if (!owner) return { kind: 'owner' };
  const earlier = held.earlierPromotions ?? [];
  if (!held.promotion || missed - 1 > earlier.length) return { kind: 'unproven' };
  const records = [
    ...earlier.slice(earlier.length - (missed - 1)),
    // The last move is the one that made this server the home. It may have rotated its key since.
    { promotion: held.promotion, serverId: home.serverId, identityKey: held.promotionKey ?? home.identityKey },
  ];
  const moves: MissedMove[] = [];
  for (const [index, { promotion, serverId, identityKey }] of records.entries()) {
    // The server holds no key for that home any more: nothing here could check the record.
    if (!identityKey) return { kind: 'unproven' };
    moves.push({ epoch: chain.epoch + index + 1, promotion, servers: [{ server: serverId, identityKey }] });
  }
  return { kind: 'sign', ...(home.address ? { address: home.address } : {}), moves };
}

/** A change to a space whose home moved, before an Owner's client signed the `fence`. */
export class SpaceMoved extends Error {
  readonly move: SpaceMove;

  constructor(move: SpaceMove) {
    super("the space's home moved and its chain doesn't say so yet");
    this.name = 'SpaceMoved';
    this.move = move;
  }
}

/** A `fence` that the worker wouldn't sign, or the server wouldn't take. */
export class FenceRefused extends Error {
  readonly reason: string;

  constructor(reason: string) {
    super(`the move of the space wasn't confirmed (${reason})`);
    this.name = 'FenceRefused';
    this.reason = reason;
  }
}

/** Tells the manifest keeper, when there is one, of items this browser wrote. Never throws. */
function wrote(deps: SpaceDeps, items: ItemDto[]): void {
  if (items.length > 0) void deps.wrote?.(items)?.catch(() => undefined);
}

/**
 * A change asked of a space whose chain can't be used for it: one that isn't checked (`kind` says
 * how far it got), or one whose keys this browser couldn't open, so nothing can be signed.
 */
export class SpaceNotChecked extends Error {
  readonly kind: SpaceTrust['kind'];

  constructor(kind: SpaceTrust['kind']) {
    super(`the space can't be changed here (${kind})`);
    this.name = 'SpaceNotChecked';
    this.kind = kind;
  }
}

/** The chain's rules refuse a change (docs/crypto.md, "Verification": the reason names which). */
export class ChainRefused extends Error {
  readonly reason: string;
  readonly seq: number | null;

  constructor(reason: string, seq: number | null) {
    super(`the space's chain refuses the change (${reason})`);
    this.name = 'ChainRefused';
    this.reason = reason;
    this.seq = seq;
  }
}

/**
 * A key replacement that can't be made from here, and nothing was sent: the space is too large for
 * one request (the replaced keys and every item sealed again must land together, or the items
 * stay under keys nobody can open), or items the signed manifest lists can't be opened here, or
 * the space has no manifest to say which items to re-write.
 */
export class ReplaceBlocked extends Error {
  readonly reason: 'too-large' | 'unreadable' | 'no-manifest' | 'former-signer';
  readonly count: number;

  constructor(reason: ReplaceBlocked['reason'], count = 0) {
    super(`the keys can't be replaced from the web vault (${reason})`);
    this.name = 'ReplaceBlocked';
    this.reason = reason;
    this.count = count;
  }
}

/** The person, told which items a replacement would hold, chose not to go on. Nothing was sent. */
export class ReplaceCancelled extends Error {
  constructor() {
    super("the keys weren't replaced");
    this.name = 'ReplaceCancelled';
  }
}

/** The person invited is already in the space, or already asked. */
export class AlreadyInSpace extends Error {
  constructor() {
    super('they are already in the space');
    this.name = 'AlreadyInSpace';
  }
}

/** Someone else added records to the space's chain at the same time, twice running. */
export class ChainConflict extends Error {
  constructor() {
    super('the space changed while the change was being made');
    this.name = 'ChainConflict';
  }
}

/**
 * Whether a change to this space is made as signed records (a space with a verified chain), or the
 * old way (a space with no chain). A space whose chain isn't checked is refused: nothing may be
 * sealed or signed for it. A change that makes a name or a key (`needsKeys`, the default) also
 * needs the space's keys open here; one that doesn't (an invitation, a role, a removal, a grant, a
 * confirmation) is made by an Admin who is still waiting for the space key, as the chain allows.
 */
function isChained(detail: Pick<SpaceDetail, 'trust' | 'readable' | 'moved'>, needsKeys = true): boolean {
  const trust = detail.trust;
  if (!trust || trust.kind === 'unchained') return false;
  if (trust.kind !== 'verified' || (needsKeys && !detail.readable)) {
    throw new SpaceNotChecked(trust.kind);
  }
  // The home takes no record but the `fence` until that is in ("Accepting records", A4).
  if (detail.moved) throw new SpaceMoved(detail.moved);
  return true;
}

const newId = (deps: SpaceDeps) => (deps.newId ?? (() => globalThis.crypto.randomUUID()))();

const unixNow = (deps: SpaceDeps) => (deps.now ?? (() => Math.floor(Date.now() / 1000)))();

/** What an append gave: whether any record went in, and the chain as it verifies now. */
interface Appended {
  appended: boolean;
  chain: ChainView;
}

/** What `make` hands `appendBuilt`: the worker's answer, and the items to name held beside it. */
interface Made {
  built: ChainBuilt;
  held?: string[];
}

/**
 * The most one append request may weigh: the route reads 32 MiB from a member who may replace
 * keys (routes/space_chain.rs; 8 MiB from anyone else), less a margin for what the transport adds.
 * Each re-written item carries its signature (about 4.5 KiB), so this is roughly 5,000 items of
 * ordinary size.
 */
const MAX_REQUEST_BYTES = 32 * 1024 * 1024 - 256 * 1024;

/**
 * Makes records in the worker (`make`), appends them to the space's chain, and verifies the chain
 * again, which keeps this browser's anchor and the worker's state up to date. When the head moved
 * meanwhile (409), the chain is read and verified again and `make` runs again, on the new head
 * (it reads whatever it depends on again); a second conflict is shown. Resolves with the verified
 * chain, and whether any record was appended (a `seal` with nothing to share makes none).
 *
 * A key replacement's re-written items go up with its `keys` record, in one request and so one
 * transaction: once the new version is in the chain nobody can open an item left under the old one.
 * A request over the route's limit is never sent (`ReplaceBlocked`, `too-large`).
 */
async function appendBuilt(
  deps: SpaceDeps,
  detail: Pick<SpaceDetail, 'view'>,
  make: () => Promise<Made>,
): Promise<Appended> {
  const appended = await append(deps, detail, make);
  return { appended, chain: await verifiedChain(deps, detail) };
}

async function verifiedChain(deps: SpaceDeps, detail: Pick<SpaceDetail, 'view'>): Promise<ChainView> {
  const trust = await checkSpaceChain(deps, detail.view.space.id, detail.view.me.user);
  if (trust.kind !== 'verified') throw new SpaceNotChecked(trust.kind);
  return trust.view;
}

/** `appendBuilt` without the last check: for a change after which the chain isn't this account's to read. */
async function append(
  deps: SpaceDeps,
  detail: Pick<SpaceDetail, 'view'>,
  make: () => Promise<Made>,
): Promise<boolean> {
  const spaceId = detail.view.space.id;
  const attempt = async (): Promise<boolean> => {
    const { built, held = [] } = await make();
    if (!built.ok) throw new ChainRefused(built.reason, built.seq);
    if (built.records.length === 0) return false;
    const writes = built.writes ?? [];
    const request = {
      records: built.records,
      seals: built.seals,
      names: built.names,
      ...(held.length > 0 ? { held } : {}),
      ...(writes.length > 0 ? { writes } : {}),
    };
    if (JSON.stringify(request).length > MAX_REQUEST_BYTES) throw new ReplaceBlocked('too-large');
    await deps.api.appendChain(spaceId, request);
    wrote(
      deps,
      writes.map((write) => write.item),
    );
    return true;
  };
  try {
    return await attempt();
  } catch (error) {
    if (!isApiError(error, 'space-chain-conflict')) throw error;
    await verifiedChain(deps, detail);
    try {
      return await attempt();
    } catch (again) {
      if (isApiError(again, 'space-chain-conflict')) throw new ChainConflict();
      throw again;
    }
  }
}

/** Makes the records of one change in the worker and appends them (see `appendBuilt`). */
function appendChange(
  deps: SpaceDeps,
  detail: Pick<SpaceDetail, 'view'>,
  change: ChainChange,
): Promise<Appended> {
  const spaceId = detail.view.space.id;
  return appendBuilt(deps, detail, async () => ({
    built: await deps.crypto.buildChainRecords({ spaceId, at: unixNow(deps), change }),
  }));
}

/**
 * Signs a `fence` for each move of the space's home its chain hasn't named, oldest first, so its
 * members and rights can be changed again. The worker checks each record before it signs. A move
 * another Owner or tab has confirmed meanwhile, going by the chain read before each, is passed
 * over.
 */
export async function confirmMove(deps: SpaceDeps, detail: Pick<SpaceDetail, 'view' | 'moved'>): Promise<void> {
  if (detail.moved?.kind !== 'sign') return;
  const spaceId = detail.view.space.id;
  for (const { epoch, promotion, servers } of detail.moved.moves) {
    const confirmed = async () => (await verifiedChain(deps, detail)).epoch >= epoch;
    try {
      // `confirmed` is inside, so a retry after a conflict reads the chain again.
      await appendBuilt(deps, detail, async () => ({
        built: (await confirmed())
          ? { ok: true, records: [], seals: [], names: [] }
          : await deps.crypto.buildChainRecords({
              spaceId,
              at: unixNow(deps),
              change: { action: 'fence', promotion, servers },
            }),
      }));
    } catch (error) {
      // Refused, or two conflicts in a row: it may be in all the same.
      if (await confirmed().catch(() => false)) continue;
      if (error instanceof ChainRefused) throw new FenceRefused(error.reason);
      if (isApiError(error, 'space-chain-refused')) throw new FenceRefused(String(error.problem?.['reason'] ?? ''));
      throw error;
    }
  }
}

// ---- the list ---------------------------------------------------------------------------

export interface SpaceRow {
  id: string;
  /** null while the name can't be opened (the space key isn't mine yet, or no worker support). */
  name: string | null;
  /** The email of whoever invited me, until I am confirmed and the name can be opened. */
  inviter?: string;
  role: SpaceRole;
  state: MemberDto['state'];
  keysPending: boolean;
  /** How far the space's chain can be trusted, when it has one or couldn't be checked. */
  trust?: Exclude<SpaceTrust['kind'], 'unchained'>;
  /** True when the space's keys carry no signature and await explicit confirmation here. */
  unsignedPending?: boolean;
}

/** How long the list takes a space's check for good while the server says nothing new of it. */
export const LIST_RECHECK_MS = 5 * 60_000;

type Opened = Awaited<ReturnType<typeof openSpaceName>>;

/** The spaces the list has checked, with their decrypted names: dropped on lock and sign-out. */
let listed = new WeakMap<SpaceDeps, Map<string, { said: string; at: number; opened: Opened }>>();
onForget(() => {
  listed = new WeakMap();
});

/**
 * `openSpaceName` for the list, which is read again every minute: a space that checked out is not
 * checked again for a few minutes unless the server says something else of it. Only the name and
 * the badge come from this; a space's own page checks its chain every time.
 */
async function listedName(deps: SpaceDeps, summary: SpaceSummaryDto): Promise<Opened> {
  const now = deps.now?.() ?? Date.now();
  const said = JSON.stringify(summary);
  let known = listed.get(deps);
  if (!known) listed.set(deps, (known = new Map()));
  const held = known.get(summary.space.id);
  if (held && held.said === said && now - held.at < LIST_RECHECK_MS) return held.opened;
  const opened = await openSpaceName(deps, summary);
  const good = opened.name !== null && (opened.trust.kind === 'verified' || opened.trust.kind === 'unchained');
  if (good) known.set(summary.space.id, { said, at: now, opened });
  else known.delete(summary.space.id);
  return opened;
}

async function openSpaceName(
  deps: SpaceDeps,
  summary: SpaceSummaryDto,
): Promise<{ name: string | null; trust: SpaceTrust; unsignedPending?: boolean }> {
  const spaceId = summary.space.id;
  let me: string;
  try {
    me = signedInAccount(deps, summary.member.user);
  } catch {
    // The server names someone else as me: nothing about this space is opened or shown as checked.
    return { name: null, trust: { kind: 'unverified', reason: 'account', seq: null } };
  }
  const trust = await checkSpaceChain(deps, spaceId, me);
  const sealed = summary.member.sealedSpaceKey;
  if (!sealed || trust.kind === 'unverified' || trust.kind === 'first-contact') {
    return { name: null, trust };
  }
  try {
    const servedVersion = summary.member.keyVersion ?? summary.space.keyVersion;
    let keyVersion = summary.space.keyVersion;
    if (trust.kind === 'verified') {
      // Through the chain, at the version it gives, and the name only as the chain committed it.
      await openChainedKey(deps, spaceId, trust.view, null, servedVersion, sealed);
      keyVersion = nameVersionOf(trust.view, 'space', spaceId);
    } else {
      await openKeyBox(lazyContext(deps, spaceId, me), {
        key: 'space',
        version: servedVersion,
        sealed,
        sealedBy: summary.member.sealedBy,
      });
    }
    return {
      name: await deps.crypto.openName({
        spaceId,
        keyVersion,
        kind: 'space',
        id: spaceId,
        ciphertext: decodeB64(summary.space.name),
      }),
      trust,
    };
  } catch (error) {
    if (error instanceof KeyBoxRefused && error.reason === 'unsigned-unconfirmed') {
      return { name: null, trust, unsignedPending: true };
    }
    return { name: null, trust };
  }
}

export async function loadSpaceList(deps: SpaceDeps): Promise<SpaceRow[]> {
  const summaries = await deps.api.list();
  return Promise.all(
    summaries.map(async (summary) => {
      const { name, trust, unsignedPending } = await listedName(deps, summary);
      return {
        id: summary.space.id,
        name,
        ...(summary.inviterEmail ? { inviter: summary.inviterEmail } : {}),
        role: summary.member.role,
        state: summary.member.state,
        keysPending: summary.space.keysPendingSince !== null,
        ...(trust.kind === 'unverified' || trust.kind === 'first-contact'
          ? { trust: trust.kind }
          : {}),
        ...(unsignedPending ? { unsignedPending: true } : {}),
      };
    }),
  );
}

export interface NewSpaceInput {
  name: string;
  firstCollection: string;
}

/**
 * Makes a space as a chain (docs/crypto.md, "Space chain"): the worker signs the `create` record
 * with my own key and seals the space key and the first collection's key to me, and the server
 * appends it and stores the boxes and names the record commits. Nothing the server can make up is
 * in it, so the space is mine from its first record. The chain is verified at once, which keeps
 * its anchor: this account's own key made it, so there is nothing to compare.
 */
export async function createSpace(deps: SpaceDeps, input: NewSpaceInput): Promise<SpaceViewDto> {
  const spaceId = newId(deps);
  const collectionId = newId(deps);
  const made = await deps.crypto.newChainedSpace({
    spaceId,
    collectionId,
    spaceName: input.name,
    collectionName: input.firstCollection,
    at: unixNow(deps),
  });
  await deps.api.appendChain(spaceId, {
    records: made.records,
    seals: made.seals,
    names: made.names,
  });
  const view = await deps.api.get(spaceId);
  const trust = await checkSpaceChain(deps, spaceId, view.me.user);
  if (trust.kind !== 'verified') {
    // The server took the record but what it serves back doesn't verify as this account's own.
    throw new SpaceNotChecked(trust.kind);
  }
  return view;
}

// ---- one space ----------------------------------------------------------------------------

export interface TitledCollection extends CollectionDto {
  title: string | null;
}
export interface TitledGroup extends GroupDto {
  title: string | null;
}

export interface SpaceDetail {
  view: SpaceViewDto;
  members: MemberViewDto[];
  /** null when the space key can't be opened here. */
  name: string | null;
  collections: TitledCollection[];
  groups: TitledGroup[];
  /** Whether the worker opened the space key: without it nothing can be sealed to anyone. */
  readable: boolean;
  /**
   * How far the space's chain can be trusted. For a space with a verified chain the members,
   * roles, collections, groups and grants above are the chain's; for one that is unverified or
   * waits for first contact nothing is opened and nothing is shown as checked. Left out, as it
   * is in a test that doesn't care, the space is taken as one with no chain.
   */
  trust?: SpaceTrust;
  /**
   * The confirmed members of a space with no chain whose keys this browser can't trace to a
   * confirmation it trusts (src/features/spaces/verify.ts), and, for each, the member whose
   * fingerprint a person could compare to put that right. Confirming them again does too.
   */
  unverified?: Array<{ user: string; compare?: string }>;
  /**
   * The keys of a space with no chain that were sealed before keys were signed (`space`, or
   * `collection:<id>`): this browser accepted them once, and they are replaced when the keys are or
   * when an owner confirms this account again (docs/crypto.md, "Signed key boxes").
   */
  legacyKeys?: string[];
  /**
   * The member whose fingerprint a person should compare so the keys of a space with no chain open:
   * the member who sealed one of them, or the root of the confirmations that lead to them, whom this
   * browser can't trace yet (`startPin` asks for it).
   */
  compare?: string;
  /** True when the space's keys carry no signature and await explicit confirmation here. */
  unsignedPending?: boolean;
  /**
   * True when a key of the space was sealed by a member who has since left it: the key opens to read
   * only, and an owner or admin re-seals it.
   */
  formerSealer?: boolean;
  /** Set when the space's home moved and no `fence` of its chain names the move yet. */
  moved?: SpaceMove;
}

/**
 * The person chose to open a space whose keys carry no signature as unverified and read-only
 * (boxes.ts). Opens and remembers those boxes in this browser; fails if the space now has a chain
 * or any signed box (the server cannot mix forged unsigned boxes into a signed space).
 */
export async function acceptUnsignedSpace(deps: SpaceDeps, spaceId: string): Promise<void> {
  const [served, servedMembers] = await Promise.all([deps.api.get(spaceId), deps.api.members(spaceId)]);
  const me = signedInAccount(deps, served.me.user);
  const trust = await checkSpaceChain(deps, spaceId, me);
  if (trust.kind !== 'unchained') throw new SpaceNotChecked(trust.kind);
  const ctx = {
    ...lazyContext(deps, spaceId, me),
    members: async () => servedMembers,
    access: async () => ({ grants: served.grants, groups: served.groups }),
  };
  await openUnchainedKeys(
    ctx,
    {
      me: served.me,
      spaceKeyVersion: served.space.keyVersion,
      collectionKeys: served.collectionKeys,
    },
    { acceptUnsigned: true },
  );
}

/** The person's own row, where the list of members isn't theirs to read. */
function ownRow(member: MemberDto): MemberViewDto {
  return {
    ...member,
    email: '',
    name: null,
    publicBundle: '',
    bundleSignature: '',
    userKeyVersion: 0,
    needsReconfirmation: false,
  };
}

export async function loadSpaceDetail(deps: SpaceDeps, spaceId: string): Promise<SpaceDetail> {
  // Asked at once, but the answer is only for confirmed members: an invited person is told the
  // list doesn't exist (404).
  const membersAsked = deps.api.members(spaceId);
  membersAsked.catch(() => undefined);
  const served = await deps.api.get(spaceId);
  const me = signedInAccount(deps, served.me.user);
  const trust = await checkSpaceChain(deps, spaceId, me);
  // Invited, or waiting to be confirmed: their own row and nothing else, no name and no keys. The
  // history is still checked, and first contact still comes before the invitation can be accepted.
  if (served.me.state !== 'confirmed') {
    const members = [ownRow(served.me)];
    return { view: served, members, readable: false, trust, name: null, collections: [], groups: [] };
  }
  const servedMembers = await membersAsked;
  // Unknown when it can't be read: a change then meets the home's own refusal.
  const held =
    trust.kind === 'verified' ? await deps.servers?.(spaceId).catch(() => null) : null;
  let view = served;
  let members = servedMembers;
  let readable = false;
  let legacyKeys: string[] = [];
  let compare: string | undefined;
  let unsignedPending = false;
  const readOnlyNotes: ReadOnlyNote[] = [];
  let nameVersion = (_kind: 'space' | 'collection' | 'group', _id: string) => served.space.keyVersion;
  if (trust.kind === 'verified') {
    // The space as its chain gives it; keys open at the chain's version, under its commitments.
    const chain = trust.view;
    ({ view, members } = overlayChain(served, servedMembers, chain));
    nameVersion = (kind, id) => nameVersionOf(chain, kind, id);
    try {
      await openChainedKeys(deps, spaceId, chain, served);
      readable = true;
    } catch {
      readable = false;
    }
  } else if (trust.kind === 'unchained' && served.me.sealedSpaceKey) {
    // Each key opens only after its sealer's signature is checked (boxes.ts); one sealed before keys
    // were signed awaits explicit confirmation on a fresh browser, and is flagged read-only once accepted.
    try {
      const ctx = {
        ...lazyContext(deps, spaceId, me),
        members: async () => servedMembers,
        access: async () => ({ grants: served.grants, groups: served.groups }),
      };
      legacyKeys = await openUnchainedKeys(
        ctx,
        {
          me: served.me,
          spaceKeyVersion: served.space.keyVersion,
          collectionKeys: served.collectionKeys,
        },
        {
          // Keys sealed by a member nobody compared here open to read only: comparing them is what
          // lets this browser write under the keys. Ones sealed by a member who left stay so
          // until an owner or admin re-seals them.
          onReadOnly: (note) => readOnlyNotes.push(note),
        },
      );
      readable = true;
      compare ??= readOnlyNotes.find((note) => note.member)?.member?.user;
    } catch (error) {
      readable = false;
      // A sealer nobody here has compared: what would put it right is a person comparing their
      // fingerprint, as for first contact with a chain.
      if (error instanceof KeyBoxRefused) {
        if (error.compare) compare = error.compare.user;
        if (error.reason === 'unsigned-unconfirmed') unsignedPending = true;
      }
    }
  }
  const unverified: NonNullable<SpaceDetail['unverified']> = [];
  if (trust.kind === 'unchained') {
    for (const member of members) {
      if (member.state !== 'confirmed' || member.user === view.me.user) continue;
      try {
        await recipientOf(deps, { view, members }, member);
      } catch (error) {
        if (!(error instanceof MemberNotVerified)) throw error;
        unverified.push({
          user: member.user,
          ...(error.compare ? { compare: error.compare.user } : {}),
        });
      }
    }
  }
  const moved =
    trust.kind === 'verified' && held ? spaceMove(trust.view, held, view.me.role === 'owner') : undefined;
  const { space } = view;
  const title = async (kind: 'space' | 'collection' | 'group', id: string, name: string) => {
    if (!readable) return null;
    try {
      return await deps.crypto.openName({
        spaceId,
        keyVersion: nameVersion(kind, id),
        kind,
        id,
        ciphertext: decodeB64(name),
      });
    } catch {
      return null;
    }
  };
  return {
    view,
    members,
    readable,
    trust,
    ...(legacyKeys.length > 0 ? { legacyKeys } : {}),
    ...(compare ? { compare } : {}),
    ...(unsignedPending ? { unsignedPending: true } : {}),
    ...(readOnlyNotes.some((note) => note.reason === 'former') ? { formerSealer: true } : {}),
    ...(unverified.length > 0 ? { unverified } : {}),
    ...(moved ? { moved } : {}),
    name: await title('space', space.id, space.name),
    collections: await Promise.all(
      view.collections.map(async (c) => ({ ...c, title: await title('collection', c.id, c.name) })),
    ),
    groups: await Promise.all(
      view.groups.map(async (g) => ({ ...g, title: await title('group', g.id, g.name) })),
    ),
  };
}

// ---- who reaches what ------------------------------------------------------------------------

/** The accounts that can open a collection through these grants and groups. */
export function reachedBy(
  collection: string,
  grants: GrantDto[],
  groups: Array<Pick<GroupDto, 'id' | 'members'>>,
): Set<string> {
  const reached = new Set<string>();
  for (const grant of grants) {
    if (grant.collection !== collection) continue;
    const [kind, id] = grant.grantee.split(':');
    if (kind === 'user' && id) reached.add(id);
    if (kind === 'group') {
      for (const user of groups.find((g) => g.id === id)?.members ?? []) reached.add(user);
    }
  }
  return reached;
}

/** The collections one account is granted, directly or through a group. */
export function collectionsOfMember(
  user: string,
  collections: Array<Pick<CollectionDto, 'id'>>,
  grants: GrantDto[],
  groups: Array<Pick<GroupDto, 'id' | 'members'>>,
): string[] {
  return collections
    .map((c) => c.id)
    .filter((id) => reachedBy(id, grants, groups).has(user));
}

/** What someone holding these grants could open: each collection with items in it, and how many. */
export function exposedTo(
  user: string,
  detail: Pick<SpaceDetail, 'view'>,
  items: ReadonlyArray<Pick<VaultItem, 'owner' | 'collectionId'>>,
): OffboardedDto['exposed'] {
  const { space, collections, grants, groups } = detail.view;
  return collectionsOfMember(user, collections, grants, groups).flatMap((collection) => {
    const liveItems = items.filter((i) => i.owner === `space:${space.id}` && i.collectionId === collection).length;
    return liveItems > 0 ? [{ collection, liveItems }] : [];
  });
}

export function canManageUsers(me: Pick<MemberDto, 'role' | 'custom'>): boolean {
  return me.role === 'owner' || me.role === 'admin' || me.custom.includes('manage-users');
}

export function canManageGroups(me: Pick<MemberDto, 'role' | 'custom'>): boolean {
  return me.role === 'owner' || me.role === 'admin' || me.custom.includes('manage-groups');
}

export function canCreateCollections(me: Pick<MemberDto, 'role' | 'custom'>): boolean {
  return me.role === 'owner' || me.role === 'admin' || me.custom.includes('create-collections');
}

/** A member's name or address, else the account id: an invited person's own row has neither. */
export function memberLabel(members: MemberViewDto[], user: string): string {
  const member = members.find((m) => m.user === user);
  return member?.name || member?.email || user;
}

// ---- keys for someone -----------------------------------------------------------------------

/**
 * The key a member's keys are sealed to, once checked: their bundle is theirs, at their key
 * version, and someone I can trace confirmed exactly these keys (src/features/spaces/verify.ts).
 * Throws MemberNotVerified otherwise, and nothing is sealed.
 */
const verifiedBefore = new WeakMap<MemberViewDto[], Map<string, Promise<Recipient>>>();

function recipientOf(
  deps: SpaceDeps,
  detail: Pick<SpaceDetail, 'view' | 'members'>,
  member: MemberViewDto,
): Promise<Recipient> {
  // One check per member for one loaded roster, however many collections a change touches.
  let known = verifiedBefore.get(detail.members);
  if (!known) {
    known = new Map();
    verifiedBefore.set(detail.members, known);
  }
  let checked = known.get(member.user);
  if (!checked) {
    checked = verifiedRecipient(
      {
        crypto: deps.crypto,
        spaceId: detail.view.space.id,
        members: detail.members,
        me: signedInAccount(deps, detail.view.me.user),
        pins: deps.pins,
      },
      member,
    );
    known.set(member.user, checked);
  }
  return checked;
}

/** A collection key sealed to a member, and the signature of this account over the box. */
async function collectionKeyFor(
  deps: SpaceDeps,
  spaceId: string,
  collectionId: string,
  recipient: Recipient,
): Promise<{ sealed: string; signature: string }> {
  const box = await deps.crypto.sealCollectionKeyTo({
    spaceId,
    collectionId,
    recipientKx1: recipient.kx1,
    recipientId: recipient.id,
  });
  return { sealed: encodeB64(box.sealed), signature: encodeB64(box.signature) };
}

// ---- membership ----------------------------------------------------------------------------

export interface InviteInput {
  email: string;
  role: SpaceRole;
  custom: CustomPermission[];
  grants: Array<{ collection: string; permission: CollectionPermission }>;
}

/**
 * Invites an account. For a space with a chain, the account is looked up by its email (the inviter
 * needs its id) and the invitation is an `invite` record; the server mails the invitee when the
 * record lands. `detail` says which kind of space this is: left out, the space has no chain.
 */
export async function inviteMember(
  deps: SpaceDeps,
  spaceId: string,
  input: InviteInput,
  detail?: Pick<SpaceDetail, 'view' | 'members' | 'trust' | 'readable'>,
): Promise<unknown> {
  const custom = input.role === 'custom' ? input.custom : [];
  if (detail && isChained(detail, false)) {
    const found = await deps.api.lookup(spaceId, input.email.trim());
    const there = detail.members.find((m) => m.user === found.account);
    if (there && there.state !== 'revoked') throw new AlreadyInSpace();
    // Someone who declined is still in the space's records as invited.
    if (there) await appendChange(deps, detail, { action: 'remove', member: found.account });
    return appendChange(deps, detail, {
      action: 'invite',
      member: found.account,
      role: input.role,
      custom,
      grants: input.grants,
    });
  }
  return deps.api.invite(spaceId, {
    email: input.email.trim(),
    role: input.role,
    custom,
    grants: input.grants,
  });
}

export async function confirmMember(
  deps: SpaceDeps,
  detail: SpaceDetail,
  member: MemberViewDto,
  fingerprint: Fingerprint,
): Promise<unknown> {
  if (!fingerprint.consistent) {
    throw new Error('the fingerprint worked out here differs from the worker’s');
  }
  const chained = isChained(detail, false);
  const spaceId = detail.view.space.id;
  // The bundle the person compared is the member's own at their current key version, and is what
  // the fingerprint on screen is of; a bundle that is another account's, or has since changed,
  // gets no key.
  const { bytes, parsed } = await checkBundle(deps.crypto, member);
  const shown = await fingerprintBytes(bytes);
  if (
    shown.length !== fingerprint.bytes.length ||
    shown.some((byte, i) => byte !== fingerprint.bytes[i])
  ) {
    throw new MemberNotVerified(member, 'confirmation-differs');
  }
  if (chained) {
    // A record: the worker rebuilds the statement and signs it, seals the keys it holds to the
    // member (to the bundle the chain will record) and checks the fingerprint is this bundle's.
    return appendChange(deps, detail, {
      action: 'confirm',
      member: member.user,
      bundle: member.publicBundle,
      bundleSignature: member.bundleSignature,
      fingerprint: encodeB64(fingerprint.bytes),
    });
  }
  const recipient: Recipient = { kx1: parsed.kx1, id: parsed.accountId };
  const sealedSpaceKey = await deps.crypto.sealSpaceKeyTo({
    spaceId,
    recipientKx1: recipient.kx1,
    recipientId: recipient.id,
  });
  const collectionKeys: Array<{ collection: string; sealed: string; signature: string }> = [];
  for (const collection of collectionsOfMember(
    member.user,
    detail.view.collections,
    detail.view.grants,
    detail.view.groups,
  )) {
    collectionKeys.push({
      collection,
      ...(await collectionKeyFor(deps, spaceId, collection, recipient)),
    });
  }
  // What the confirmer signs (docs/crypto.md, "Member confirmation"): that they compared this
  // fingerprint for this member of this space. The worker builds the 134 bytes, with the
  // confirmer as the unlocked account, and signs unchained confirmations under
  // `unchained-confirm` so chain-era `confirm` statements are domain-separated.
  const statement = await deps.crypto.confirmationStatement({
    space: spaceId,
    member: member.user,
    memberKeyVersion: parsed.keyVersion,
    fingerprint: fingerprint.bytes,
  });
  const signature = await deps.crypto.signStatement(statement, 'unchained-confirm');
  return deps.api.confirm(spaceId, member.user, {
    fingerprint: encodeB64(fingerprint.bytes),
    statement: encodeB64(statement),
    signature: encodeB64(signature),
    sealedSpaceKey: encodeB64(sealedSpaceKey.sealed),
    sealedSpaceKeySignature: encodeB64(sealedSpaceKey.signature),
    collectionKeys,
  });
}

/**
 * Pins a member: a person compared their fingerprint, here, with what their own app shows, and it
 * matched. Confirmations they made are then trusted in this browser, and so are they as a
 * recipient, for as long as their keys are the ones compared.
 */
export async function pinMember(
  deps: SpaceDeps,
  me: string,
  member: MemberViewDto,
  fingerprint: Fingerprint,
): Promise<void> {
  if (!fingerprint.consistent) {
    throw new Error('the fingerprint worked out here differs from the worker’s');
  }
  if (!deps.pins) throw new Error('this browser keeps no pins');
  const { bytes } = await checkBundle(deps.crypto, member);
  const shown = await fingerprintBytes(bytes);
  if (shown.length !== fingerprint.bytes.length || shown.some((byte, i) => byte !== fingerprint.bytes[i])) {
    throw new MemberNotVerified(member, 'confirmation-differs');
  }
  await deps.pins.save(me, member.user, fingerprint.text);
}

// ---- collections, groups, grants -------------------------------------------------------------
//
// A space with a chain changes by records the worker signs, checked against the chain's own rules
// (who may do what is the verifier's call, and a refusal is a `ChainRefused` with its reason). A
// space with none changes through the server's own routes, as it always did.

export async function createCollection(
  deps: SpaceDeps,
  detail: SpaceDetail,
  input: { name: string; parent?: string },
): Promise<unknown> {
  const spaceId = detail.view.space.id;
  const id = newId(deps);
  if (isChained(detail)) {
    // The maker is granted Manage, and the key is sealed to everyone the grants reach.
    return appendChange(deps, detail, {
      action: 'collection',
      collection: id,
      name: input.name,
      ...(input.parent ? { parent: input.parent } : {}),
    });
  }
  const made = await deps.crypto.newCollection({ spaceId, collectionId: id, name: input.name });
  return deps.api.createCollection(spaceId, {
    id,
    parent: input.parent ?? null,
    name: encodeB64(made.name),
    // The maker gets Manage, and the key sealed to them is all anyone else's grant adds to.
    keys: [
      {
        user: detail.view.me.user,
        sealed: encodeB64(made.sealedKey),
        signature: encodeB64(made.sealedKeySignature),
      },
    ],
  });
}

export async function renameCollection(
  deps: SpaceDeps,
  detail: SpaceDetail,
  collection: string,
  name: string,
): Promise<unknown> {
  if (isChained(detail)) {
    return appendChange(deps, detail, { action: 'rename', target: `collection:${collection}`, name });
  }
  const spaceId = detail.view.space.id;
  const sealed = await deps.crypto.sealName({
    spaceId,
    keyVersion: detail.view.space.keyVersion,
    kind: 'collection',
    id: collection,
    name,
  });
  return deps.api.editCollection(spaceId, collection, { name: encodeB64(sealed) });
}

export async function deleteCollection(
  deps: SpaceDeps,
  detail: SpaceDetail,
  collection: string,
): Promise<unknown> {
  if (isChained(detail, false)) {
    return appendChange(deps, detail, { action: 'collection-delete', collection });
  }
  await deps.api.deleteCollection(detail.view.space.id, collection);
  return true;
}

export async function createGroup(
  deps: SpaceDeps,
  detail: SpaceDetail,
  input: { name: string; members: string[] },
): Promise<unknown> {
  const spaceId = detail.view.space.id;
  const id = newId(deps);
  if (isChained(detail)) {
    return appendChange(deps, detail, {
      action: 'group',
      group: id,
      name: input.name,
      members: input.members,
    });
  }
  const sealed = await deps.crypto.sealName({
    spaceId,
    keyVersion: detail.view.space.keyVersion,
    kind: 'group',
    id,
    name: input.name,
  });
  return deps.api.createGroup(spaceId, { id, name: encodeB64(sealed), members: input.members });
}

export async function deleteGroup(
  deps: SpaceDeps,
  detail: SpaceDetail,
  group: string,
): Promise<unknown> {
  if (isChained(detail, false)) return appendChange(deps, detail, { action: 'group-delete', group });
  await deps.api.deleteGroup(detail.view.space.id, group);
  return true;
}

/** Keys for the confirmed members a change newly lets into a collection. */
async function keysForNewcomers(
  deps: SpaceDeps,
  detail: SpaceDetail,
  collection: string,
  before: Set<string>,
  after: Set<string>,
): Promise<Array<{ collection: string; user: string; sealed: string; signature: string }>> {
  const keys: Array<{ collection: string; user: string; sealed: string; signature: string }> = [];
  for (const user of after) {
    if (before.has(user)) continue;
    const member = detail.members.find((m) => m.user === user);
    if (!member || member.state !== 'confirmed') continue;
    // Checked before anything is sealed: a member whose keys can't be traced to a confirmation
    // stops the whole change, and the person is asked to confirm them again.
    const recipient = await recipientOf(deps, detail, member);
    keys.push({
      collection,
      user,
      ...(await collectionKeyFor(deps, detail.view.space.id, collection, recipient)),
    });
  }
  return keys;
}

/** Replaces a group's members, sealing the keys of its collections to those it newly adds. */
export async function setGroupMembers(
  deps: SpaceDeps,
  detail: SpaceDetail,
  group: string,
  members: string[],
): Promise<unknown> {
  const { grants, groups, collections } = detail.view;
  if (isChained(detail, false)) {
    const current = groups.find((g) => g.id === group)?.members ?? [];
    const add = members.filter((m) => !current.includes(m));
    const remove = current.filter((m) => !members.includes(m));
    if (add.length === 0 && remove.length === 0) return false;
    return appendChange(deps, detail, { action: 'group-members', group, add, remove });
  }
  const changed = groups.map((g) => (g.id === group ? { ...g, members } : g));
  const keys: Array<{ collection: string; user: string; sealed: string; signature: string }> = [];
  for (const collection of collections) {
    if (!grants.some((g) => g.collection === collection.id && g.grantee === `group:${group}`)) continue;
    keys.push(
      ...(await keysForNewcomers(
        deps,
        detail,
        collection.id,
        reachedBy(collection.id, grants, groups),
        reachedBy(collection.id, grants, changed),
      )),
    );
  }
  return deps.api.editGroup(detail.view.space.id, group, { members, keys });
}

export async function grantAccess(
  deps: SpaceDeps,
  detail: SpaceDetail,
  input: { collection: string; grantee: string; permission: CollectionPermission },
): Promise<unknown> {
  if (isChained(detail, false)) return appendChange(deps, detail, { action: 'grant', ...input });
  const { grants, groups } = detail.view;
  const after = [
    ...grants.filter((g) => !(g.collection === input.collection && g.grantee === input.grantee)),
    { ...input },
  ];
  const keys = await keysForNewcomers(
    deps,
    detail,
    input.collection,
    reachedBy(input.collection, grants, groups),
    reachedBy(input.collection, after, groups),
  );
  return deps.api.grant(detail.view.space.id, {
    ...input,
    keys: keys.map((k) => ({ user: k.user, sealed: k.sealed, signature: k.signature })),
  });
}

export async function revokeGrant(
  deps: SpaceDeps,
  detail: SpaceDetail,
  collection: string,
  grantee: string,
): Promise<unknown> {
  if (isChained(detail, false)) return appendChange(deps, detail, { action: 'ungrant', collection, grantee });
  await deps.api.revokeGrant(detail.view.space.id, collection, grantee);
  return true;
}

// ---- rules ---------------------------------------------------------------------------------

/**
 * Sets the space's rules, those given only: the worker keeps the rest as the chain has them, so a
 * record built again after another admin's change keeps theirs. Only a space with a chain has a
 * record for them, and no key of the space is needed to make it.
 */
export async function setPolicies(
  deps: SpaceDeps,
  detail: SpaceDetail,
  policies: ChainPoliciesChange,
): Promise<unknown> {
  if (!isChained(detail, false)) throw new SpaceNotChecked('unchained');
  return appendChange(deps, detail, { action: 'policies', policies });
}

// ---- roles and offboarding -----------------------------------------------------------------

export async function changeRole(
  deps: SpaceDeps,
  detail: SpaceDetail,
  user: string,
  role: SpaceRole,
  custom: CustomPermission[],
): Promise<unknown> {
  if (isChained(detail, false)) {
    return appendChange(deps, detail, {
      action: 'role',
      member: user,
      role,
      custom: role === 'custom' ? custom : [],
    });
  }
  return deps.api.changeRole(detail.view.space.id, user, role, custom);
}

/**
 * Revokes or removes a member. In a space with a chain both are the same record, `remove`: the
 * member ends up in no group and with no grant, and every key they held is marked for replacement.
 * What the chain says of the keys is the outcome, since the chain, not the server, is what marks
 * them.
 */
export async function offboardMember(
  deps: SpaceDeps,
  detail: SpaceDetail,
  user: string,
  kind: 'revoke' | 'remove',
  items: ReadonlyArray<Pick<VaultItem, 'owner' | 'collectionId'>> = [],
): Promise<OffboardedDto> {
  const spaceId = detail.view.space.id;
  // What this browser wrote is listed first: once the removal marks a key, no manifest of the space
  // can be stored until it is replaced, and an unlisted item can't be sealed again.
  await deps.published?.();
  if (isChained(detail, false)) {
    const { chain } = await appendChange(deps, detail, { action: 'remove', member: user });
    return {
      exposed: exposedTo(user, detail, items),
      keysPending: chain.space.marked || chain.collections.some((c) => c.marked),
    };
  }
  return kind === 'remove' ? deps.api.remove(spaceId, user) : deps.api.revoke(spaceId, user);
}

/**
 * Leaves the space: the removal of this account, which a confirmed member records of themselves. Declining an
 * invitation is not a record (nobody here has this account's key yet), and the server takes it as it is.
 */
export async function leaveSpace(deps: SpaceDeps, detail: SpaceDetail): Promise<true> {
  const spaceId = detail.view.space.id;
  const member = detail.view.me.user;
  await deps.published?.();
  if (detail.view.me.state === 'confirmed' && isChained(detail, false)) {
    await append(deps, detail, async () => ({
      built: await deps.crypto.buildChainRecords({ spaceId, at: unixNow(deps), change: { action: 'remove', member } }),
    }));
  } else await deps.api.remove(spaceId, member);
  return true;
}

/** Whether this account is the only owner of the space, which can't be left without one. */
export function isOnlyOwner(detail: Pick<SpaceDetail, 'view' | 'members'>): boolean {
  const { me } = detail.view;
  return (
    me.role === 'owner' &&
    !detail.members.some((m) => m.user !== me.user && m.role === 'owner' && m.state === 'confirmed' && !m.erased)
  );
}

/**
 * Shares the keys this account holds with the members who are awaiting them ("Using the state",
 * "Sealing"): a member confirmed by someone who didn't hold a key waits for the next holder to
 * open the space. Makes no record when no one awaits a key this browser holds. Says whether it did.
 */
export async function sealPending(deps: SpaceDeps, detail: SpaceDetail): Promise<boolean> {
  if (detail.trust?.kind !== 'verified' || !detail.readable) return false;
  const { appended } = await appendChange(deps, detail, { action: 'seal' });
  return appended;
}

// ---- replacing the keys a removal marked -------------------------------------------------------

/** Items a batch write takes at most. */
const BATCH_SIZE = 500;

/** Whether the verified chain of this space has keys that wait to be replaced. */
export function keysAwaitReplacement(detail: Pick<SpaceDetail, 'trust'>): boolean {
  const trust = detail.trust;
  if (trust?.kind !== 'verified') return false;
  const { space, collections } = trust.view;
  return space.marked || collections.some((c) => c.marked);
}

/** Whether a grant, directly or through a group, lets `user` edit `collection`, as the chain has it. */
function editsByChain(user: string, collection: string, chain: ChainView): boolean {
  return chain.grants.some((grant) => {
    if (grant.collection !== collection) return false;
    if (!['edit', 'edit-hide-passwords', 'manage'].includes(grant.permission)) return false;
    const [kind, id] = grant.grantee.split(':');
    if (kind === 'user') return id === user;
    if (kind === 'group') return chain.groups.find((g) => g.id === id)?.members.includes(user) ?? false;
    return false;
  });
}

/**
 * Whether this account may replace the keys that wait, from here: the space's keys are open, and it
 * can edit a collection whose key is marked, or is an owner or admin and the space key is. The
 * worker leaves any other key alone, since an account that can't seal a collection's items again
 * would leave them under a key nobody can open.
 */
export function canReplaceKeys(detail: SpaceDetail): boolean {
  const trust = detail.trust;
  if (trust?.kind !== 'verified' || !detail.readable) return false;
  const { role, user } = detail.view.me;
  if (trust.view.space.marked && (role === 'owner' || role === 'admin')) return true;
  return trust.view.collections.some((c) => c.marked && editsByChain(user, c.id, trust.view));
}

export interface ReplaceProgress {
  /** `reading` the space's items, `sealing` them again in the worker, `sending` them. */
  phase: 'reading' | 'sealing' | 'sending';
  done: number;
  /** 0 while it isn't known yet. */
  total: number;
}

export interface Replaced {
  /** Items sealed again under their new key versions. */
  rewritten: number;
  /** Items named held: not in the signed manifest, so not taken as accepted. */
  held: number;
  /** Listed items that didn't open here, named held because the person said to set them aside. */
  setAside?: number;
  /** The signed list of what was written isn't stored yet: it is tried again while the page is open. */
  unpublished?: boolean;
}

/** The live kem1 items of the space that `wanted` takes, as the server serves them. */
async function scanItems(
  deps: SpaceDeps,
  spaceId: string,
  wanted: (dto: ServedItemDto & { collectionId: string }) => boolean,
  progress: (p: ReplaceProgress) => void,
  /** Filled with each item as it was served, write signature and all. */
  served: Map<string, ServedItemDto> = new Map(),
): Promise<ChainReplacement['items']> {
  const items: ChainReplacement['items'] = [];
  let since: string | undefined;
  let seen = 0;
  for (;;) {
    const page = await deps.api.sync(since, 500);
    for (const dto of page.items) {
      seen += 1;
      if (
        dto.owner === `space:${spaceId}` &&
        !dto.deleted &&
        dto.collectionId &&
        dto.ciphertext &&
        dto.itemKey &&
        wanted({ ...dto, collectionId: dto.collectionId })
      ) {
        served.set(dto.id, dto);
        items.push({
          id: dto.id,
          collection: dto.collectionId,
          kind: dto.kind,
          revision: dto.revision,
          keyVersion: dto.keyVersion,
          ciphertext: dto.ciphertext,
          itemKey: dto.itemKey,
        });
      }
    }
    progress({ phase: 'reading', done: seen, total: 0 });
    if (!page.more) return items;
    since = page.cursor;
  }
}

/** No list at all: a space nothing was ever signed for. */
const NO_LIST: AcceptedList = { manifest: null, byFormer: false, vouched: [], deleted: {} };

/**
 * Sorts `items` into what a key replacement may seal again and what nobody here vouches for
 * (kemlock-core's rules, docs/crypto.md, "Using the state", Items). Carried is a copy this browser
 * accepted before; one the space's list names as it is served (a former writer's list only for what
 * was accepted before); and a later write that a member who may still write signed and no list
 * names yet (a page closed before it signed, say): never at or below what was listed, accepted or
 * deleted.
 */
async function vouchedOf(
  deps: SpaceDeps,
  spaceId: string,
  list: AcceptedList,
  items: ChainReplacement['items'],
  served: ReadonlyMap<string, ServedItemDto>,
): Promise<{ accepted: ChainReplacement['items']; rest: ChainReplacement['items'] }> {
  if (items.length === 0) return { accepted: [], rest: [] };
  const floor = (await deps.floorOf?.(spaceId)) ?? {};
  const entries = new Map((list.manifest?.entries ?? []).map((entry) => [entry.id, entry]));
  const vouched = new Map(list.vouched.map((entry) => [entry.id, entry]));
  const accepted: ChainReplacement['items'] = [];
  const rest: ChainReplacement['items'] = [];
  const candidates: ChainReplacement['items'] = [];
  for (const item of items) {
    const hash = await ciphertextHash(decodeB64(item.ciphertext));
    const is = (entry: ManifestEntry | undefined) =>
      entry !== undefined && !entry.deleted && entry.revision === item.revision && entry.hash === hash;
    // An older copy of an item deleted long ago is nobody's to carry, whatever names it.
    if (deps.heldOldCopy?.(item.id)) {
      rest.push(item);
      continue;
    }
    // What only remembers a collection is no floor.
    const floored = floor[item.id]?.placeOnly ? undefined : floor[item.id];
    const held =
      is(vouched.get(item.id)) ||
      (floored !== undefined &&
        !floored.deleted &&
        floored.revision === item.revision &&
        (floored.hash === undefined || floored.hash === hash));
    const entry = entries.get(item.id);
    if (held || (!list.byFormer && is(entry))) {
      accepted.push(item);
      continue;
    }
    const later =
      (list.byFormer ||
        !entry ||
        entry.revision < item.revision ||
        (isBlank(entry) && entry.revision === item.revision)) &&
      (list.deleted[item.id]?.revision ?? 0) < item.revision &&
      (!floored || floored.revision < item.revision);
    (later && served.has(item.id) ? candidates : rest).push(item);
  }
  const verdicts =
    candidates.length === 0 || !deps.writeVerdicts
      ? []
      : await deps.writeVerdicts(
          candidates.map((item) => served.get(item.id) as ServedItemDto),
          candidates.map((item) => floor[item.id]?.collection),
        );
  candidates.forEach((item, i) => (verdicts[i] === 'signed' ? accepted : rest).push(item));
  return { accepted, rest };
}

/**
 * Seals the space's report data (its critical sites) again under the space key a replacement just made, while
 * the worker still holds the old key the blob is sealed under: after a reload it holds the current key only,
 * and the blob could not be opened again. Best effort: it never fails the replacement (an admin of the space
 * may do it, the server refuses anyone else, and a blob nobody can open is reset from the report page).
 */
async function resealReportData(deps: SpaceDeps, spaceId: string): Promise<void> {
  if (!deps.reports) return;
  try {
    // Opens the new key in the worker, beside the old one, from the box the replacement sealed to this account.
    const view = await openSpaceKeys(deps, spaceId);
    await resealSpaceReportMeta({ api: deps.reports, crypto: deps.crypto }, { space: spaceId, keyVersion: view.space.keyVersion });
  } catch {
    // The settings stay under the old key; the report page offers to reset them if they can't be opened.
  }
}

/**
 * Replaces the keys that wait for it ("Removal and replacement"), all or nothing. The worker makes
 * the `keys` record and seals again every item of the replaced collections that this browser can
 * vouch for (`vouchedOf`); the rest are named held,
 * which is all the chain allows for an item nobody vouches for, after `confirmHeld` (given their
 * ids) said to go on. Both go in one request, so the new versions and the
 * items under them land together: once they are in the chain nobody can open an item left under an
 * old version. When that can't be (the request is too large, an item the manifest lists doesn't
 * open here, the space's list is refused) nothing is sent and `ReplaceBlocked` says why. An item that
 * doesn't open is named held instead when `confirmUnreadable` (given the ids) says so: otherwise one
 * such item would keep a marked key in use for good, since no write is taken under it. The items
 * and the names are read again if the head moved and the records are made again. `progress` says
 * how far it is.
 */
export async function replaceKeys(
  deps: SpaceDeps,
  detail: SpaceDetail,
  progress: (p: ReplaceProgress) => void = () => undefined,
  confirmHeld?: (ids: string[]) => Promise<boolean>,
  confirmUnreadable?: (ids: string[]) => Promise<boolean>,
): Promise<Replaced> {
  if (!isChained(detail) || !keysAwaitReplacement(detail)) return { rewritten: 0, held: 0 };
  const spaceId = detail.view.space.id;
  const spaceKeyReplaced = detail.trust?.kind === 'verified' && detail.trust.view.space.marked;
  let counts: Replaced = { rewritten: 0, held: 0 };
  /** The items the person agreed to have held: a retry after a conflict doesn't ask again. */
  const agreed = new Set<string>();
  /** As `agreed`, for the listed items that don't open. */
  const setAside = new Set<string>();
  const sent = await appendBuilt(deps, detail, async () => {
    // Everything this depends on is read now, so a retry after a conflict builds on the new state.
    const trust = await checkSpaceChain(deps, spaceId, detail.view.me.user);
    if (trust.kind !== 'verified') throw new SpaceNotChecked(trust.kind);
    // New keys would be sealed to whoever a restored server brought back, and items written.
    if (trust.returned) throw new SpaceWritesHeldError();
    const marked = new Set(trust.view.collections.filter((c) => c.marked).map((c) => c.id));
    const served = await deps.api.get(spaceId);
    const current = new Map<string, ServedItemDto>();
    const live = await scanItems(
      deps,
      spaceId,
      // Items already held stay held: they aren't live, and the replacement doesn't name them.
      (dto) => marked.has(dto.collectionId) && !dto.held,
      progress,
      current,
    );
    const list = (await deps.acceptedList?.(spaceId)) ?? NO_LIST;
    if (list.problem) {
      throw new ReplaceBlocked(list.problem === 'former-signer' ? 'former-signer' : 'no-manifest', live.length);
    }
    const { accepted, rest } = await vouchedOf(deps, spaceId, list, live, current);
    // What the server holds of each name, to be sealed again when the space key is replaced.
    const names = [
      { target: 'space', sealed: served.space.name },
      ...served.collections.map((c) => ({ target: `collection:${c.id}`, sealed: c.name })),
      ...served.groups.map((g) => ({ target: `group:${g.id}`, sealed: g.name })),
    ];
    progress({ phase: 'sealing', done: 0, total: accepted.length });
    const built = await deps.crypto.buildKeyReplacement({
      spaceId,
      at: unixNow(deps),
      replacement: { items: accepted, names },
    });
    // An item the manifest lists that this unlock can't open can't be named held: it is the
    // member's own, and held it would be lost. Only the person may say to set it aside; what is
    // named is what the worker couldn't open in this very attempt.
    const unreadable = built.ok ? (built.held ?? []) : [];
    if (unreadable.some((id) => !setAside.has(id))) {
      if (!confirmUnreadable) throw new ReplaceBlocked('unreadable', unreadable.length);
      if (!(await confirmUnreadable(unreadable))) throw new ReplaceCancelled();
      for (const id of unreadable) setAside.add(id);
    }
    // Only items of a collection the record replaces can be named held; the worker leaves a key
    // alone that it doesn't hold or can't edit, and the items of it stay as they are.
    const replaced = new Set(built.ok ? (built.rotated ?? []) : []);
    const unlisted = rest.filter((item) => replaced.has(`collection:${item.collection}`));
    counts = {
      rewritten: built.ok ? (built.writes?.length ?? 0) : 0,
      held: unlisted.length,
      ...(unreadable.length > 0 ? { setAside: unreadable.length } : {}),
    };
    if (confirmHeld && unlisted.some((item) => !agreed.has(item.id))) {
      if (!(await confirmHeld(unlisted.map((item) => item.id)))) throw new ReplaceCancelled();
      for (const item of unlisted) agreed.add(item.id);
    }
    return { built, held: [...unlisted.map((item) => item.id), ...unreadable] };
  }).catch(async (error: unknown) => {
    // The record may be in and its answer lost: the old space key goes with this unlock, so this
    // is the report settings' last chance. It does nothing where the key was not replaced.
    if (spaceKeyReplaced) await resealReportData(deps, spaceId);
    throw error;
  });
  if (!sent.appended) return { rewritten: 0, held: 0 };
  progress({ phase: 'sending', done: counts.rewritten, total: counts.rewritten });
  if (spaceKeyReplaced) await resealReportData(deps, spaceId);
  // Done only once what was written is listed: unlisted, the apps hold it back.
  if ((await deps.published?.()) === false) counts.unpublished = true;
  return counts;
}

// ---- sealing again what a replacement left under an old key ------------------------------------

/**
 * The live kem1 items of the space that are still under an older key version than their
 * collection's current one, and not held: what a replacement that stopped halfway left. (A held
 * item is a hold made on purpose, by this vault or an app, and isn't released from here.) Read from
 * the server's sync, so it is the same after a reload or on another device. A space whose keys were
 * never replaced has none, and isn't read.
 */
export async function itemsToReseal(
  deps: SpaceDeps,
  detail: Pick<SpaceDetail, 'view' | 'trust'>,
  progress: (p: ReplaceProgress) => void = () => undefined,
  served?: Map<string, ServedItemDto>,
): Promise<ChainReplacement['items']> {
  const trust = detail.trust;
  if (trust?.kind !== 'verified' || !trust.view.collections.some((c) => c.keyVersion > 1)) return [];
  const versions = new Map(trust.view.collections.map((c) => [c.id, c.keyVersion]));
  return scanItems(
    deps,
    detail.view.space.id,
    (dto) => !dto.held && dto.keyVersion < (versions.get(dto.collectionId) ?? 0),
    progress,
    served,
  );
}

export interface Resealed {
  /** Items sealed again under their collection's current key version. */
  rewritten: number;
  /** Items this browser can't seal again: not in the signed manifest, or it holds no old key. */
  stuck: number;
  /** As `Replaced.unpublished`. */
  unpublished?: boolean;
}

/**
 * Seals again the items `itemsToReseal` finds that the last verified manifest lists as they are,
 * and writes them as the next revision under the current key version, in batches. The worker does
 * it with the old key it still holds from this unlock, so it works only in the session that
 * replaced the keys: after a reload the old key is gone and these items wait for the device that
 * replaced the keys, or an app that holds it. What it can't is counted as stuck. The space's signed
 * manifest lists what was written. `progress` says how far it is.
 */
export async function resealItems(
  deps: SpaceDeps,
  detail: SpaceDetail,
  progress: (p: ReplaceProgress) => void = () => undefined,
): Promise<Resealed> {
  // Items alone are written, which a space whose home moved still takes before its `fence`.
  if (!isChained({ ...detail, moved: undefined })) return { rewritten: 0, stuck: 0 };
  const spaceId = detail.view.space.id;
  const current = new Map<string, ServedItemDto>();
  const found = await itemsToReseal(deps, detail, progress, current);
  if (found.length === 0) return { rewritten: 0, stuck: 0 };
  const list = (await deps.acceptedList?.(spaceId)) ?? NO_LIST;
  // A refused list vouches for nothing, and says nothing of what is older than it should be.
  if (list.problem) return { rewritten: 0, stuck: found.length };
  const { accepted, rest } = await vouchedOf(deps, spaceId, list, found, current);
  if (accepted.length === 0) return { rewritten: 0, stuck: rest.length };
  progress({ phase: 'sealing', done: 0, total: accepted.length });
  if (spaceWritesHeld(spaceId)) throw new SpaceWritesHeldError();
  const built = await deps.crypto.buildReseal({ spaceId, items: accepted });
  if (!built.ok) throw new ChainRefused(built.reason, built.seq);
  const writes = built.writes ?? [];
  let done = 0;
  progress({ phase: 'sending', done, total: writes.length });
  for (let at = 0; at < writes.length; at += BATCH_SIZE) {
    const batch = writes.slice(at, at + BATCH_SIZE);
    await deps.api.putBatch({
      writes: batch.map((write) => ({ expectedRevision: write.expectedRevision, item: write.item })),
    });
    wrote(
      deps,
      batch.map((write) => write.item),
    );
    done += batch.length;
    progress({ phase: 'sending', done, total: writes.length });
  }
  const unpublished = (await deps.published?.()) === false;
  return {
    rewritten: writes.length,
    stuck: (built.held ?? []).length + rest.length,
    ...(unpublished ? { unpublished } : {}),
  };
}
