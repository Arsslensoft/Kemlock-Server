// The /kem/v1/spaces routes, as crates/kemlock-api-kem/src/routes/spaces.rs writes them: camelCase,
// ids are UUIDs, times are Unix seconds, every binary value is base64url without padding. Names
// are encrypted under the space key, so the server only ever holds them as base64url ciphertext.
import type { Api } from './client';
import type { BatchRequest, BatchResponse, ItemDto } from './types';

export type SpaceRole = 'owner' | 'admin' | 'custom' | 'member';
export type MemberState = 'invited' | 'accepted' | 'confirmed' | 'revoked';
export type CustomPermission = 'manage-users' | 'manage-groups' | 'create-collections';
export type CollectionPermission =
  | 'view'
  | 'view-hide-passwords'
  | 'edit'
  | 'edit-hide-passwords'
  | 'manage';

export const ROLES: SpaceRole[] = ['owner', 'admin', 'custom', 'member'];
export const CUSTOM_PERMISSIONS: CustomPermission[] = [
  'manage-users',
  'manage-groups',
  'create-collections',
];
export const COLLECTION_PERMISSIONS: CollectionPermission[] = [
  'view',
  'view-hide-passwords',
  'edit',
  'edit-hide-passwords',
  'manage',
];

export interface SpaceDto {
  id: string;
  /** The name under the space key. */
  name: string;
  keyVersion: number;
  /** Set while the space waits for its keys to be replaced; writes are paused (423). */
  keysPendingSince: number | null;
  createdAt: number;
}

export interface ConfirmationDto {
  by: string;
  at: number;
  fingerprint: string;
  memberKeyVersion: number;
  statement: string;
  signature: string;
}

/** Who sealed a key copy, at which key version of theirs, and their sig1 signature over the box. */
export interface SealedByDto {
  account: string;
  keyVersion: number;
  signature: string;
}

export interface MemberDto {
  user: string;
  role: SpaceRole;
  custom: CustomPermission[];
  state: MemberState;
  invitedBy: string;
  invitedAt: number;
  acceptedAt: number | null;
  /** The space key sealed to this member; present only while confirmed. */
  sealedSpaceKey: string | null;
  /** Who sealed that box and their signature over it; null before keys were signed, and for a chained space. */
  sealedBy?: SealedByDto | null;
  keyVersion: number | null;
  confirmation: ConfirmationDto | null;
  revokedAt: number | null;
}

export interface MemberViewDto extends MemberDto {
  email: string;
  name: string | null;
  /** The account's public-key bundle: what the fingerprint is of. */
  publicBundle: string;
  bundleSignature: string;
  userKeyVersion: number;
  needsReconfirmation: boolean;
  /** Set by the client: the chain lists the member and the account is gone (`overlayChain`). */
  erased?: boolean;
}

export interface CollectionDto {
  id: string;
  parent: string | null;
  name: string;
  keyVersion: number;
  staleSince: number | null;
}

export interface GroupDto {
  id: string;
  name: string;
  members: string[];
}

export interface GrantDto {
  collection: string;
  /** `user:<uuid>` or `group:<uuid>`. */
  grantee: string;
  permission: CollectionPermission;
}

export interface KeyCopyDto {
  collection: string;
  keyVersion: number;
  sealed: string;
  /** Who sealed this copy and their signature over it; null before keys were signed. */
  sealedBy?: SealedByDto | null;
}

export interface SpaceSummaryDto {
  space: SpaceDto;
  member: MemberDto;
  /** The email of `member.invitedBy`, until I am confirmed: the server's word, only to show. */
  inviterEmail?: string | null;
  /** The last record of the space's chain, when it has one: another one than before says that the space changed. */
  chainHead?: ChainHeadDto | null;
}

export interface SpaceViewDto {
  space: SpaceDto;
  me: MemberDto;
  /** The email of `me.invitedBy`, until I am confirmed: the server's word, only to show. */
  inviterEmail?: string | null;
  collections: CollectionDto[];
  groups: GroupDto[];
  grants: GrantDto[];
  /** The collection keys sealed to the caller. */
  collectionKeys: KeyCopyDto[];
}

export interface OffboardedDto {
  exposed: Array<{ collection: string; liveItems: number }>;
  keysPending: boolean;
}

export interface UserKeyDto {
  user: string;
  sealed: string;
  /** The sealer's sig1 signature over the box (docs/crypto.md, "Signed key boxes"). */
  signature: string;
}
export interface CollectionKeyDto {
  collection: string;
  user: string;
  sealed: string;
  signature: string;
}

export interface CreateSpaceRequest {
  id: string;
  name: string;
  sealedSpaceKey: string;
  sealedSpaceKeySignature: string;
  collection: { id: string; name: string; sealedKey: string; sealedKeySignature: string };
}

export interface InviteRequest {
  email: string;
  role: SpaceRole;
  custom?: CustomPermission[];
  grants?: Array<{ collection: string; permission: CollectionPermission }>;
}

export interface ConfirmRequest {
  /** The 64-byte fingerprint the confirmer compared. */
  fingerprint: string;
  statement: string;
  /** The confirmer's sig1 signature over the statement. */
  signature: string;
  sealedSpaceKey: string;
  sealedSpaceKeySignature: string;
  collectionKeys: Array<{ collection: string; sealed: string; signature: string }>;
}

/** `POST .../reseal`: the current keys sealed again, each box signed by the caller. */
export interface ResealRequest {
  members: Array<{
    user: string;
    sealedSpaceKey: string;
    sealedSpaceKeySignature: string;
    collectionKeys: Array<{ collection: string; sealed: string; signature: string }>;
  }>;
}

export interface CreateCollectionRequest {
  id: string;
  parent?: string | null;
  name: string;
  grants?: Array<{ grantee: string; permission: CollectionPermission }>;
  keys?: UserKeyDto[];
}

export interface EditCollectionRequest {
  name?: string;
  parent?: string;
  moveToTop?: boolean;
}

export interface CreateGroupRequest {
  id: string;
  name: string;
  members?: string[];
}

export interface EditGroupRequest {
  name?: string;
  members?: string[];
  keys?: CollectionKeyDto[];
}

export interface GrantRequest {
  collection: string;
  grantee: string;
  permission: CollectionPermission;
  keys?: UserKeyDto[];
}

/** A signed record of a space's chain, as the server serves it (docs/crypto.md, "Wire form"). */
export interface ChainRecordDto {
  /** The record's exact bytes, base64url. */
  entry: string;
  /** The signer's sig1 signature, base64url. */
  signature: string;
  /** A rekey's second signature. */
  cosignature?: string;
}

/** What POST /chain takes: records, and the boxes and sealed names their commitments cover. */
export interface AppendChainRequest {
  records: ChainRecordDto[];
  seals: Array<{ box: string; key: string; member: string; seq: number; version: number }>;
  names: Array<{ name: string; seq: number; target: string }>;
  /** Live items a `keys` record in the request leaves held. */
  held?: string[];
  /** Items a `keys` record in the request re-writes under the collection's new key version. */
  writes?: Array<{ collection: string; expectedRevision: number; item: ItemDto }>;
}

/** An item as `GET /sync` serves it: a space's item that a key replacement left held says so. */
export type ServedItemDto = ItemDto & { held?: boolean };

/** One page of `GET /sync`. */
export interface ServedPageDto {
  items: ServedItemDto[];
  cursor: string;
  more: boolean;
}

/** The head of a chain after an append. */
export interface ChainHeadDto {
  link: string;
  seq: number;
}

/** The account an inviter may invite, by email (GET /lookup). */
export interface AccountLookupDto {
  account: string;
  bundle: string;
  bundleSignature: string;
  keyVersion: number;
}

/** The hash of a box a record committed (GET /chain/{seq}/seals). */
export interface SealHashDto {
  bundleVersion: number;
  /** "space" or "collection:<uuid>" */
  key: string;
  member: string;
  sealHash: string;
  version: number;
}

const base = (space?: string) => `/kem/v1/spaces${space ? `/${space}` : ''}`;

type Http = Pick<Api, 'request' | 'send'>;

export function createSpacesApi(http: Http) {
  return {
    list: () => http.request<SpaceSummaryDto[]>({ method: 'GET', path: base() }),
    create: (body: CreateSpaceRequest) =>
      http.request<SpaceViewDto>({ method: 'POST', path: base(), body }),
    get: (space: string) => http.request<SpaceViewDto>({ method: 'GET', path: base(space) }),
    /** The space's chain from `from` (default 0): empty for a space that has none. */
    chain: (space: string, from?: number) =>
      http.request<ChainRecordDto[]>({
        method: 'GET',
        path: `${base(space)}/chain`,
        ...(from === undefined ? {} : { query: { from } }),
      }),
    /** Appends records to a space's chain; the first one, a `create`, makes the space. */
    appendChain: (space: string, body: AppendChainRequest) =>
      http.request<ChainHeadDto>({ method: 'POST', path: `${base(space)}/chain`, body }),
    /** The account behind an email, for an `invite` record; the caller must manage users. */
    lookup: (space: string, email: string) =>
      http.request<AccountLookupDto>({
        method: 'GET',
        path: `${base(space)}/lookup`,
        query: { email },
      }),
    /** What changed since `since` (everything when left out), as `GET /kem/v1/sync` serves it. */
    sync: (since?: string, limit?: number) =>
      http.request<ServedPageDto>({
        method: 'GET',
        path: '/kem/v1/sync',
        query: { since, limit },
      }),
    /** Up to 500 item writes, all or none. */
    putBatch: (body: BatchRequest) =>
      http.request<BatchResponse>({ method: 'POST', path: '/kem/v1/items:batch', body }),
    /** The seal hashes record `seq` committed. */
    chainSeals: (space: string, seq: number) =>
      http.request<SealHashDto[]>({ method: 'GET', path: `${base(space)}/chain/${seq}/seals` }),
    members: (space: string) =>
      http.request<MemberViewDto[]>({ method: 'GET', path: `${base(space)}/members` }),
    invite: (space: string, body: InviteRequest) =>
      http.request<MemberDto>({ method: 'POST', path: `${base(space)}/members`, body }),
    /** `user` may be `me`. */
    accept: (space: string, user: string) =>
      http.request<MemberDto>({ method: 'POST', path: `${base(space)}/members/${user}/accept` }),
    confirm: (space: string, user: string, body: ConfirmRequest) =>
      http.request<MemberDto>({
        method: 'POST',
        path: `${base(space)}/members/${user}/confirm`,
        body,
      }),
    /** An owner or admin seals the current keys again, signed (docs/crypto.md, "Signed key boxes"). */
    reseal: (space: string, body: ResealRequest) =>
      http.request<{ resealed: number }>({ method: 'POST', path: `${base(space)}/reseal`, body }),
    changeRole: (space: string, user: string, role: SpaceRole, custom: CustomPermission[]) =>
      http.request<MemberDto>({
        method: 'PUT',
        path: `${base(space)}/members/${user}/role`,
        body: { role, custom },
      }),
    revoke: (space: string, user: string) =>
      http.request<OffboardedDto>({ method: 'POST', path: `${base(space)}/members/${user}/revoke` }),
    restore: (space: string, user: string) =>
      http.request<MemberDto>({ method: 'POST', path: `${base(space)}/members/${user}/restore` }),
    remove: (space: string, user: string) =>
      http.request<OffboardedDto>({ method: 'DELETE', path: `${base(space)}/members/${user}` }),
    createCollection: (space: string, body: CreateCollectionRequest) =>
      http.request<CollectionDto>({ method: 'POST', path: `${base(space)}/collections`, body }),
    editCollection: (space: string, collection: string, body: EditCollectionRequest) =>
      http.request<CollectionDto>({
        method: 'PUT',
        path: `${base(space)}/collections/${collection}`,
        body,
      }),
    deleteCollection: (space: string, collection: string) =>
      http.send({ method: 'DELETE', path: `${base(space)}/collections/${collection}` }),
    createGroup: (space: string, body: CreateGroupRequest) =>
      http.request<GroupDto>({ method: 'POST', path: `${base(space)}/groups`, body }),
    editGroup: (space: string, group: string, body: EditGroupRequest) =>
      http.request<GroupDto>({ method: 'PUT', path: `${base(space)}/groups/${group}`, body }),
    deleteGroup: (space: string, group: string) =>
      http.send({ method: 'DELETE', path: `${base(space)}/groups/${group}` }),
    grant: (space: string, body: GrantRequest) =>
      http.request<GrantDto>({ method: 'PUT', path: `${base(space)}/grants`, body }),
    revokeGrant: (space: string, collection: string, grantee: string) =>
      http.send({
        method: 'DELETE',
        path: `${base(space)}/grants/${collection}/${grantee}`,
      }),
  };
}

export type SpacesApi = ReturnType<typeof createSpacesApi>;
