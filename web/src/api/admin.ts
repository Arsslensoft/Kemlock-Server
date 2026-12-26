// The /admin/v1 client for the admin console. The shapes follow crates/kemlock-api-admin
// (routes.rs and dto.rs): camelCase, times as Unix seconds, ids as UUIDs, binaries as base64url
// without padding, RFC 9457 problems. Federation is served by crates/kemlock-api-fed/src/admin.rs,
// whose shapes are in ./federation.ts; the types under "Federation" below are what the screens
// draw, and ./federation.ts turns the answers into them.
//
// Every route needs an admin's DPoP-bound access token. Every write also needs a step-up token
// (design: "admin actions ask for a fresh passkey or password check"): `POST
// /admin/v1/step-up/totp { code }`, or the two OPAQUE messages of `step-up/password/*`, answer a
// short-lived token that goes in the `Step-Up-Token` header of the write. A write without a good
// token is answered 403 `step-up-required`; a wrong code or password, 403 `step-up-failed`.
import { isApiError } from './errors';
import type { FeatureCall } from './client';
import {
  type WireAwaiting,
  type WireConfirm,
  type WireConsistency,
  type WireHomeRecord,
  type WireKeyChange,
  type WireMismatch,
  type WireOverview,
  type WirePeerCheck,
  type WirePeerSecurity,
  type WireSelf,
  type WireShareable,
  keyMismatchOf,
  overviewOf,
  pairingOf,
  peerOf,
  peerSecurityOf,
  selfSecurityOf,
  sessionOf,
  shareableOf,
} from './federation';

/** What the admin client needs of the API client: it is `api` from src/app/services.ts. */
export interface AdminTransport {
  request<T>(call: FeatureCall): Promise<T>;
  send(call: FeatureCall): Promise<void>;
  raw(call: FeatureCall): Promise<Response>;
}

const BASE = '/admin/v1';

/** The header that carries a step-up token on a write. */
export const STEP_UP_HEADER = 'Step-Up-Token';

// ---- Who am I, and step-up -----------------------------------------------------------------

export interface AdminMe {
  userId: string;
  deviceId: string;
  /** How long a step-up token lasts, in seconds. */
  stepUpTtlSeconds: number;
}

/** OPAQUE's `CredentialRequest`, unpadded base64url. */
export interface StepUpStartRequest {
  request: string;
}

export interface StepUpStartResponse {
  /** OPAQUE's `CredentialResponse`. */
  response: string;
  /** The sealed server state; send it back unread with the last message. */
  loginState: string;
}

export interface StepUpFinishRequest {
  loginState: string;
  /** OPAQUE's `CredentialFinalization`. */
  finalization: string;
}

/** `POST /step-up/passkey/options`: what `navigator.credentials.get` needs, and the sealed challenge. */
export interface StepUpPasskeyOptions {
  /** `PublicKeyCredentialRequestOptions` as JSON, listing the admin's own passkeys. */
  options: Record<string, unknown>;
  /** Send it back unread with the answer, within two minutes, from the same device. Good once. */
  challenge: string;
}

export interface StepUpToken {
  /** Send it as the `Step-Up-Token` header on writes. */
  token: string;
  /** When it stops working, in Unix seconds. */
  expiresAt: number;
}

// ---- Overview ------------------------------------------------------------------------------

export interface AdminOverview {
  users: number;
  admins: number;
  disabledUsers: number;
  devices: number;
  spaces: number;
  liveItems: number;
  events24h: number;
  pendingInvites: number;
  openRequests: number;
  overdueRequests: number;
  mailConfigured: boolean;
}

// ---- Custom fields -------------------------------------------------------------------------

export type CustomFieldType = 'text' | 'hidden' | 'checkbox';

/**
 * The item types a field applies to: the word `all`, or kind ids such as `login` and `card`
 * (`otp` is the MFA code). A file and a passkey take no custom fields.
 */
export type CustomFieldKinds = 'all' | string[];

/** A field the admin offers, as `GET /admin/v1/custom-fields` and `GET /kem/v1/custom-fields` have it. */
export interface CustomField {
  id: string;
  name: string;
  type: CustomFieldType;
  kinds: CustomFieldKinds;
}

export interface CustomFields {
  /** Oldest first. */
  fields: CustomField[];
  /** Whether people may add fields of their own to an item. */
  allowOwn: boolean;
}

/** What an admin types for a field. Nothing about a field is ever required of the person who fills it in. */
export interface CustomFieldInput {
  name: string;
  type: CustomFieldType;
  kinds: CustomFieldKinds;
}

// ---- Users, invitations and spaces ---------------------------------------------------------

export type UserRole = 'user' | 'admin';
export interface AdminUser {
  id: string;
  email: string;
  name: string | null;
  role: UserRole;
  createdAt: number;
  /** Set while the account is disabled. */
  disabledAt: number | null;
  devices: number;
  /** Whether the account has a confirmed two-step method. */
  twoStep: boolean;
  lastSeenAt: number | null;
  /**
   * The owner deleted the account and its grace period is running: it can't sign in, and only an
   * admin cancels the deletion.
   */
  erasurePending: boolean;
  /**
   * Set for an account this server kept after another server stopped sharing it, until an admin
   * allows it: that server's address, empty where it is no longer known.
   */
  keptFrom?: string | null;
  /** That server is paired and the account has no password here: it can look after it again. */
  canReturn?: boolean;
  /**
   * A kept account that has a password here or a device that can still sign in, so allowing it
   * leaves a way in.
   */
  canAllow?: boolean;
}

/**
 * Where push stands (`GET /admin/v1/push-relay`): the Apple push and UnifiedPush the server sends
 * itself, and the optional push relay.
 */
export interface PushRelay {
  /** Whether this server has registered with the optional relay (iPhones it has no Apple key for). */
  enabled: boolean;
  /** The relay's id for this server. The key it holds is never shown. */
  installationId: string | null;
  /** The relay the server talks to, or null when no relay address is set. */
  relayUrl: string | null;
  /** Whether the server holds an Apple push key and pushes to iPhones itself. */
  apnsConfigured: boolean;
  /** Whether that Apple key pushes through Apple's sandbox (development builds of the app). */
  apnsSandbox: boolean;
  /** Always true: the server pushes to Android phones through UnifiedPush itself. */
  unifiedPush: boolean;
}

/** The address and data folder (`GET /admin/v1/server-address`): configuration, shown not edited. */
export interface ServerAddress {
  /** `KEMLOCK_DOMAIN` as the server runs with it. */
  domain: string;
  /** The address chosen at setup, when one was recorded. */
  recordedDomain: string | null;
  /** A recorded address that is not the one in use. */
  differs: boolean;
  /** `KEMLOCK_DATA_FOLDER`, which only the environment sets. */
  dataFolder: string | null;
}

export interface UsersQuery {
  search?: string;
  limit?: number;
  offset?: number;
}

export interface UsersPage {
  users: AdminUser[];
  /** Every account that matches, not only this page. */
  total: number;
}

export interface AdminInvite {
  id: string;
  email: string;
  invitedBy: string;
  createdAt: number;
  expiresAt: number;
  lastSentAt: number;
  sent: number;
  accepted: boolean;
  /** Neither accepted nor expired. */
  pending: boolean;
}

export interface InviteIssued {
  invite: AdminInvite;
  /** The link that accepts the invitation: shown only now, the server keeps no copy of its token. */
  link: string;
  /** Whether the mail went out. When it didn't, pass the link on by hand. */
  mailed: boolean;
}

export interface SpaceOwner {
  userId: string;
  email: string;
}

/** A space as the server can describe it: its name is sealed under its key, so it has none here. */
export interface AdminSpace {
  id: string;
  createdAt: number;
  members: number;
  confirmed: number;
  owners: SpaceOwner[];
  liveItems: number;
  /** Set while the space waits for its keys to be replaced. */
  keysPendingSince: number | null;
  /**
   * Only on the answer to a change of owner: true on a chained space, where the change is queued and
   * takes effect when the space's owners have signed it, not now.
   */
  ownerChangeQueued?: boolean;
}

export interface SpacesPage {
  spaces: AdminSpace[];
  total: number;
}

export interface PageQuery {
  limit?: number;
  offset?: number;
}

export interface ChangeOwnerRequest {
  /** A confirmed member of the space. */
  newOwner: string;
  /** Make the other owners admins, so the space has the one owner named here. Default true. */
  demotePrevious?: boolean;
}

// ---- Event log -----------------------------------------------------------------------------

export interface AdminEvent {
  id: string;
  at: number;
  actor: string | null;
  actorEmail: string | null;
  device: string | null;
  /** A code such as `item.put`; the console words it (features/admin/eventText.ts). */
  action: string;
  /** An item id, an address or a space: what the action was about. Never an item's contents. */
  target: string | null;
  /** The client's address cut to its /24 or /48. */
  ip: string | null;
}

export interface EventsQuery {
  actor?: string;
  /** A name, or a prefix ending in `*`. */
  action?: string;
  target?: string;
  /** Unix seconds. */
  from?: number;
  to?: number;
  limit?: number;
  cursor?: string;
}

export interface EventsPage {
  /** Newest first. */
  events: AdminEvent[];
  /** Send it as `cursor` for the next page; absent on the last one. */
  next?: string | null;
}

// ---- The account report -----------------------------------------------------------------------

/** What an account can lack: no second step and no passkey, no Recovery Kit, or a stale device. */
export type MissingKind = 'twoStep' | 'recoveryKit' | 'stale';

export const MISSING_KINDS: readonly MissingKind[] = ['twoStep', 'recoveryKit', 'stale'];

/** The stale threshold's bounds in days, and its default (the server keeps it between them). */
export const STALE_DAYS_MIN = 1;
export const STALE_DAYS_MAX = 3650;
export const STALE_DAYS_DEFAULT = 90;

export interface AccountReportQuery {
  /** An account is listed when it lacks any of these; every account when empty or absent. */
  missing?: MissingKind[];
  /** Days without activity that make a device stale (1 to 3650; the server's default is 90). */
  staleDays?: number;
  /** At most 200; the server's default is 50. */
  limit?: number;
  offset?: number;
}

/** One account, as the report knows it. Metadata only: never a vault's contents. */
export interface AccountReportRow {
  userId: string;
  email: string;
  /** Unix seconds. */
  createdAt: number;
  disabled: boolean;
  /** A confirmed second-step method. */
  twoStep: boolean;
  /** At least one passkey. */
  securityKey: boolean;
  recoveryKit: boolean;
  devices: number;
  /** Unix seconds; null for an account with no device. */
  lastDeviceActivity: number | null;
  /** Some device has had no activity for `staleDays` days. */
  staleDevice: boolean;
}

/** How many accounts lack each thing, over every account whatever the filter. */
export interface AccountReportSummary {
  accounts: number;
  missingTwoStep: number;
  missingRecoveryKit: number;
  stale: number;
}

export interface AccountReportPage {
  /** By email. */
  accounts: AccountReportRow[];
  /** Every account that matches the filter, not only this page. */
  total: number;
  summary: AccountReportSummary;
  /** The threshold the server used, after its bounds. */
  staleDays: number;
}

// ---- Server settings -----------------------------------------------------------------------

export type SettingGroup = 'smtp' | 'signups' | 'files' | 'trash' | 'retention' | 'rate-limits' | 'reports';
export type SettingKind = 'bool' | 'int' | 'text' | 'choice' | 'secret' | 'email' | 'domains';
/** Where the value in effect comes from; `env` settings can't be changed here. */
export type SettingSource = 'default' | 'saved' | 'env';

/** One setting. Values travel as text: `"true"`, `"587"`. */
export interface AdminSetting {
  key: string;
  /** The console's section; a group the console doesn't know is shown after the known ones. */
  group: string;
  kind: SettingKind;
  min?: number | null;
  max?: number | null;
  maxLength?: number | null;
  choices?: string[] | null;
  default?: string | null;
  /** The value in effect. Absent for a secret and for a text setting that is unset. */
  value?: string | null;
  /** For a secret: whether one is set. */
  secretSet: boolean;
  source: SettingSource;
  /** The environment sets it: the console can't change it. */
  readOnly: boolean;
  /** The environment variable that sets it. */
  env: string;
}

export interface SettingsResponse {
  settings: AdminSetting[];
  /** Whether the server can send mail. */
  smtpConfigured?: boolean;
  /** The email breach lookup is on and the server has no mail: an open-registration server lets anyone look up addresses. */
  breachLookupWarning?: boolean;
}

/** What `GET /admin/v1/settings` says beside the settings themselves. */
export interface SettingsNotes {
  smtpConfigured: boolean;
  breachLookupWarning: boolean;
}

/** Setting name to its new value as text, or `null` to go back to the default. All or none apply. */
export type SettingChanges = Record<string, string | null>;

// ---- Single sign-on ------------------------------------------------------------------------

export type GroupRole = 'member' | 'admin' | 'owner';

export interface GroupRule {
  /** A value of the ID token's `groups` claim, compared exactly. */
  group: string;
  space: string;
  role: GroupRole;
  /** Collection ids the rule grants. */
  collections: string[];
}

export interface SsoConfig {
  /** Whether a provider has been set up at all. */
  configured: boolean;
  enabled: boolean;
  displayName: string;
  issuer: string;
  clientId: string;
  /** Write-only: the server says whether one is stored and never returns it. */
  clientSecretSet: boolean;
  scopes: string[];
  allowUnknownEmailVerification: boolean;
  linkByEmail: boolean;
  createAccounts: boolean;
  requireVerifiedDomain: boolean;
  groupRules: GroupRule[];
  updatedAt: number | null;
  /** The redirect address to register at the provider. */
  callbackUrl: string;
}

/** What is sent to save. The server replaces everything; a left-out flag goes to its default. */
export interface SsoUpdate {
  enabled: boolean;
  displayName: string;
  issuer: string;
  clientId: string;
  /** A new client secret. Absent keeps the stored one. */
  clientSecret?: string;
  /** Remove the stored secret (a public client). Ignored when `clientSecret` is given. */
  clearClientSecret?: boolean;
  scopes: string[];
  allowUnknownEmailVerification: boolean;
  linkByEmail: boolean;
  createAccounts: boolean;
  requireVerifiedDomain: boolean;
  groupRules: GroupRule[];
}

export interface VerifiedDomain {
  domain: string;
  /** Publish this as a TXT record at the domain. */
  txtValue: string;
  createdAt: number;
  verifiedAt: number | null;
  verified: boolean;
}

// ---- Compliance requests -------------------------------------------------------------------

export type RequestKind = 'access' | 'erasure' | 'correction' | 'opt-out' | 'other';
export type RequestStatus = 'open' | 'in-progress' | 'done' | 'rejected';

export interface ComplianceRequest {
  id: string;
  kind: RequestKind;
  requester: string;
  userId: string | null;
  receivedAt: number;
  dueAt: number;
  /** Whether the deadline was extended once. */
  extended: boolean;
  status: RequestStatus;
  note: string | null;
  closedAt: number | null;
  handledBy: string | null;
  /** Open and past its due date. */
  overdue: boolean;
}

export interface LogRequestRequest {
  kind: RequestKind;
  /** Who asked, as they gave it (an email, a name). */
  requester: string;
  userId?: string;
  /** When it arrived, in Unix seconds; default now. */
  receivedAt?: number;
  /** A due date that overrides the CCPA's 45 days (15 business days for an opt-out). */
  dueAt?: number;
  note?: string;
}

export interface UpdateRequestRequest {
  status?: RequestStatus;
  note?: string;
  /** Push the due date out by another 45 days, once. */
  extend?: boolean;
}

// ---- Federation ---------------------------------------------------------------------------

export type PeerState = 'online' | 'degraded' | 'offline' | 'catching-up' | 'revoked' | 'contested' | 'refused';
export type PeerOperator = 'own' | 'other';
/** Why a server still holds a copy of a vault that is no longer copied to it. */
export type KeptCopy = 'home' | 'own-account' | 'unsynced' | 'sends' | 'other' | 'too-large' | 'paused' | 'failed';

/** A server's identity as the console shows it. `identityKey` is the `sig1` public key, base64url. */
export interface ServerView {
  serverId: string;
  name: string;
  address: string;
  database: string | null;
  country: string | null;
  operator: PeerOperator;
  operatorName: string | null;
  /** The server has no operator name of its own. */
  unnamed?: boolean;
  identityKey: string;
}

export interface Peer extends ServerView {
  state: PeerState;
  offlineSince: number | null;
  /** When the peer last answered this server (a session or a probe), Unix seconds. */
  lastSeen: number | null;
  /** How long its last answer took, in milliseconds. */
  latencyMs: number | null;
  lagSeconds: number | null;
  lagChanges: number | null;
  lastChangeAt: number | null;
  lastChangeVault: string | null;
  pinnedAt: number;
  /** Event logs: this server sends ours, and pulls theirs. Both start off. */
  sendLogs: boolean;
  pullLogs: boolean;
  /** Whether the peer sends its logs to us, for "It sends, but Pull is off here". */
  theySendLogs: boolean;
  /** The peer reads writer signatures; every server of a vault must before its writes are signed. */
  signedWrites: boolean;
  /** The peer reads the past bundles of a member account. */
  pastBundles: boolean;
  /** Items the peer gave that no key held here verifies: this server does not have them. */
  unverified: number;
  /** Set while a key mismatch against this peer is unresolved. */
  mismatch: boolean;
}

/** What a pending offer says: accepting sends it back, so a different offer is never accepted unread. */
export interface OfferTerms {
  home: string;
  epoch: number;
  replicas: string[];
}

export interface FedVault {
  id: string;
  /** Plain text the server can know: the owner's email for a personal vault, else a space's name. */
  name: string | null;
  kind: 'personal' | 'space';
  members: number | null;
  ownerEmail: string | null;
  federated: boolean;
  homeId: string;
  /** The vault's home epoch; a promotion makes it epoch + 1. */
  epoch: number;
  replicas: string[];
  /** Null while the server does not say how big a vault is. */
  sizeBytes: number | null;
  waitingChanges: number;
  waitingNote: string | null;
  /** An offer that waits. `newVault`: this server does not hold the vault yet. */
  request: { by: string; at: number; terms?: OfferTerms; newVault?: boolean } | null;
  /**
   * Another server signed a promotion that would make it this vault's home. It waits for this
   * server's admin, and the vault doesn't sync until then (absent from servers that predate it).
   */
  heldDemotion?: { newHomeId: string; epoch: number; at: number; split?: boolean } | null;
  /**
   * Every promotion that waits, one for each server that would become the home. `split`: the vault
   * has two homes and the promotion can't be accepted (absent from servers that predate it).
   */
  heldPromotions?: Array<{ newHomeId: string; epoch: number; at: number; split?: boolean }>;
  /** Nobody could sign in to the account on this server, were it the vault's home. */
  noWayIn?: boolean;
  /**
   * Servers this one stopped copying the vault to that still hold it. `kept` says why, when the
   * server answered that it keeps it.
   */
  withdrawing?: Array<{ peerId: string; kept: KeptCopy | null }>;
  /** Servers that stopped copying the vault to this one, which kept it. */
  stoppedBy?: Array<{ peerId: string; kept: KeptCopy | null }>;
  /** The home no longer shares the vault with this server, which keeps what it holds. */
  homeStoppedSharing?: boolean;
  /** At the home: the replicas that hold no copy, and what their admins said of the offer. */
  unaccepted?: Record<string, 'pending' | 'declined'>;
}

export interface ConsistencyEntry {
  at: number;
  peerId: string;
  vaults: string[];
  ok: boolean;
}

export interface FederationOverview {
  self: ServerView & { state: PeerState };
  peers: Peer[];
  vaults: FedVault[];
  consistency: ConsistencyEntry[];
  /** Pairings that ended since the server started (absent from older servers). */
  ended?: Array<{ peerId: string; name: string; byPeer: boolean; at: number }>;
}

/** What unpairing did: whether the other server could be asked, and what it says it deleted. */
export interface UnpairReport {
  asked: boolean;
  /** The server was asked and has not answered yet: it may still be deleting. */
  noAnswer?: boolean;
  peerDeleted: { vaults: number; items: number; accounts: number } | null;
  detail: string | null;
}

export interface PromoteRequest {
  /** The admin says the old home is down, not only cut off from this server. */
  homeIsDown: boolean;
}

export interface PairingCode {
  code: string;
  expiresAt: number;
}

export interface ShareableVault {
  id: string;
  name: string | null;
  /** The owner's address, or one of a space's owners'. */
  ownerEmail?: string | null;
  kind: 'personal' | 'space';
  members: number | null;
  sizeBytes: number;
}

/** A pairing in progress: the admins compare six words. `id` is the other server's id. */
export interface PairingSession {
  id: string;
  self: ServerView;
  peer: ServerView;
  shareable: ShareableVault[];
  /** The six words as the server worked them out, for when a key is missing to work them out here. */
  words?: string | null;
}

/** The code this server shows (kept by the page: the server does not repeat it), and the pairing that waits. */
export interface PairingState {
  code: PairingCode | null;
  session: PairingSession | null;
}

export type PairingAck = 'metadata' | 'no-delete' | 'cross-border';

/** What a peer run by another organisation needs the admin to give. */
export const ALL_ACKNOWLEDGEMENTS: PairingAck[] = ['metadata', 'no-delete', 'cross-border'];

export interface PairingConfirm {
  wordsMatch: boolean;
  /** Every acknowledgement a peer run by another organisation needs. */
  acknowledged: PairingAck[];
  /** Vaults (`user:<uuid>` or `space:<uuid>`) to make federated, with the new peer as replica. */
  offer: string[];
  sendLogs: boolean;
  pullLogs: boolean;
}

/** One suite in the two servers' lists: their place in the peer's list and in this server's. */
export interface SuiteChoice {
  name: string;
  /** Its place in the peer's list, from 1; null when the peer does not list it. */
  theirs: number | null;
  /** Its place in this server's list, from 1; null when it is off here. */
  ours: number | null;
  /** The suite a session between the two would use. */
  inUse: boolean;
}

/** What is known of a peer's keys and descriptor (`GET /federation/peers/{id}/security`). */
export interface PeerSecurity {
  peer: Peer;
  /** The descriptor's identity key is the pinned one and no run met another. */
  keysMatch: boolean;
  /** The descriptor's signature holds and it is inside its window. */
  signatureOk: boolean;
  lastHandshakeAt: number | null;
  /** When the descriptor shown was read from the peer. */
  fetchedAt: number | null;
  /** Why a fresh read failed, when an older copy is shown instead. */
  fetchError: string | null;
  kem: {
    algorithm: string;
    /** A KEM key's creation time is not in the descriptor: this is when this server first saw it. */
    firstSeenAt: number | null;
    nextRotationAt: number | null;
    /** SHA-256 of the key, first 8 bytes, as 4 groups of hex. */
    fingerprint: string;
  } | null;
  descriptor: {
    operator: string;
    addresses: string[];
    notBefore: number;
    notAfter: number;
  } | null;
  suites: SuiteChoice[];
}

/** This server keeps its keys sealed under `server.key`; there is no other way yet. */
export type KeyHolding = 'sealed';

export interface SuiteSetting {
  name: string;
  on: boolean;
  /** This build can run it. */
  available?: boolean;
}

export interface SelfSecurity {
  server: ServerView;
  /** First 16 bytes of SHA-256 of the identity key, as eight groups of hex. */
  identityFingerprint: string;
  validFrom: number;
  validTo: number;
  addresses: string[];
  kemMadeAt: number | null;
  kemNextRotationAt: number | null;
  keyHolding: KeyHolding;
  /** Most preferred first. */
  suites: SuiteSetting[];
}

/**
 * The addresses a peer's key rotation brought, held for this server's admin (`GET
 * /federation/address-changes`). This server keeps using the addresses it knew until the admin
 * decides.
 */
export interface AddressChange {
  peerId: string;
  operator: string;
  addresses: string[];
  suites: string[];
  /** Unix seconds the rotation was applied. */
  receivedAt: number;
}

/**
 * A key a peer's rotation brought that this server holds for its admin instead of pinning
 * (`GET /federation/rotations`): the peer, when it was held and the SHA-256 fingerprint of the new
 * key, which the admin compares with what the peer's admin reads out before accepting.
 */
export interface KeyRotation {
  peerId: string;
  /** Unix seconds the rotation was held. */
  heldAt: number;
  /** SHA-256 of the new key, as the server shows it. */
  fingerprint: string;
}

/** How a visit to one peer went (`POST /federation/check`). */
export interface PeerCheck {
  peerId: string;
  /** `reached`, `busy`, `not-paired`, `nothing-shared`, `key-mismatch` or `unreachable`. */
  reach: string;
  detail: string | null;
}

/** What comparing hash trees with one peer found (`POST /federation/consistency`). */
export interface PeerConsistency {
  peerId: string;
  reach: string;
  vaults: Array<{ vault: string; inStep: boolean | null; detail: string | null }>;
  detail: string | null;
}

/** What replacing the identity key did (`POST /federation/self/identity-rotation`). */
export interface KeyChange {
  kind: string;
  identityKey: string;
  peersTold: number;
}

export interface KeyMismatch {
  peer: Peer;
  pinnedKey: string;
  pinnedAt: number;
  offeredKey: string;
  /** When the key was first offered. */
  offeredAt: number;
  attempts: number;
  lastAttemptAt: number;
  /** The address this server dialled when it met the key. */
  fromAddress: string;
  fromHost: string;
  /** The addresses the peer is known by. */
  usualAddresses: string[];
  /** The address is `https`, so the descriptor came over a verified TLS connection. */
  tlsValid: boolean;
  /** The offered key is not signed by the pinned one: this is not a rotation. */
  signedByPinned: boolean;
  seenBefore: boolean;
  /** When an admin chose to keep blocking, and who. */
  keptBlockingAt: number | null;
  keptBlockingBy: string | null;
  /** A vault's name is ciphertext: the owner's email (an account's vault) or the id. */
  pausedVaults: Array<{
    id: string;
    ownerEmail: string | null;
    members: number | null;
    sizeBytes: number | null;
    waitingChanges: number;
  }>;
  localVaults: number;
}

// ---- The client ----------------------------------------------------------------------------

function query(values: Record<string, string | number | undefined>): FeatureCall['query'] {
  return values;
}

function withToken(token: string | undefined): Record<string, string> | undefined {
  return token ? { [STEP_UP_HEADER]: token } : undefined;
}

/** The query that names which held key rotation a route means, when the caller says. */
function fingerOf(fingerprint: string | undefined): string {
  return fingerprint ? `?fingerprint=${encodeURIComponent(fingerprint)}` : '';
}

/** The query that names which held promotion a route means, when the caller says. */
function pickOf(newHome: string | undefined): string {
  return newHome ? `?newHome=${encodeURIComponent(newHome)}` : '';
}

/**
 * The query string of the account report. `missing` is repeated (`missing=twoStep&missing=stale`),
 * which the transport's one-value-per-key query can't carry, so it goes in the path as `fingerOf`
 * does.
 */
export function accountReportPath(base: string, q: AccountReportQuery): string {
  const params = new URLSearchParams();
  for (const kind of q.missing ?? []) params.append('missing', kind);
  if (q.staleDays !== undefined) params.set('staleDays', String(q.staleDays));
  if (q.limit !== undefined) params.set('limit', String(q.limit));
  if (q.offset !== undefined) params.set('offset', String(q.offset));
  const search = params.toString();
  return search === '' ? base : `${base}?${search}`;
}

/**
 * `token` is a step-up token. Every write takes one; without it the server answers 403
 * `step-up-required`, and `useReauth().guard` (features/admin/reauth.tsx) asks for a code and
 * runs the call again with a token.
 */
export function createAdminApi(api: AdminTransport) {
  const get = <T>(path: string, q?: FeatureCall['query']) =>
    api.request<T>({ method: 'GET', path: `${BASE}${path}`, query: q });
  const post = <T>(path: string, body?: unknown, token?: string) =>
    api.request<T>({ method: 'POST', path: `${BASE}${path}`, body, headers: withToken(token) });
  const put = <T>(path: string, body: unknown, token?: string) =>
    api.request<T>({ method: 'PUT', path: `${BASE}${path}`, body, headers: withToken(token) });
  const patch = <T>(path: string, body: unknown, token?: string) =>
    api.request<T>({ method: 'PATCH', path: `${BASE}${path}`, body, headers: withToken(token) });
  const act = (
    method: 'POST' | 'PUT' | 'DELETE',
    path: string,
    body?: unknown,
    token?: string,
  ) => api.send({ method, path: `${BASE}${path}`, body, headers: withToken(token) });

  return {
    /** `GET /admin/v1/me`: the caller is an admin (anyone else gets 403). */
    me: () => get<AdminMe>('/me'),
    /** `POST /admin/v1/step-up/totp { code }`: a step-up token for a code from the authenticator app. */
    stepUpTotp: (code: string) => post<StepUpToken>('/step-up/totp', { code }),
    /** `POST /admin/v1/step-up/password/start`: the first OPAQUE message of the admin's own login, run again. */
    /** `POST /admin/v1/step-up/passkey/options`: the options for a passkey assertion over the admin's own passkeys. */
    stepUpPasskeyOptions: () => post<StepUpPasskeyOptions>('/step-up/passkey/options'),
    /** `POST /admin/v1/step-up/passkey/finish`: the browser's `PublicKeyCredential` as JSON, for a step-up token. */
    stepUpPasskeyFinish: (challenge: string, credential: unknown) =>
      post<StepUpToken>('/step-up/passkey/finish', { challenge, credential }),
    stepUpPasswordStart: (request: string) =>
      post<StepUpStartResponse>('/step-up/password/start', { request } satisfies StepUpStartRequest),
    /** `POST /admin/v1/step-up/password/finish`: the last message; a token when the password was right. */
    stepUpPasswordFinish: (loginState: string, finalization: string) =>
      post<StepUpToken>('/step-up/password/finish', {
        loginState,
        finalization,
      } satisfies StepUpFinishRequest),

    /** `GET /admin/v1/server-address` */
    serverAddress: () => get<ServerAddress>('/server-address'),
    /** `GET /admin/v1/push-relay`: 409 when this server has no relay to control. */
    pushRelay: () => get<PushRelay>('/push-relay'),
    /** `POST /admin/v1/push-relay/enable`: registers this server with the relay. */
    enablePushRelay: (token?: string) => post<PushRelay>('/push-relay/enable', undefined, token),
    /** `POST /admin/v1/push-relay/disable`: erases the installation at the relay and here. */
    disablePushRelay: (token?: string) => post<PushRelay>('/push-relay/disable', undefined, token),

    /** `GET /admin/v1/overview` */
    overview: () => get<AdminOverview>('/overview'),

    /** `GET /admin/v1/custom-fields`: the fields and whether people may add their own. */
    customFields: () => get<CustomFields>('/custom-fields'),
    /** `POST /admin/v1/custom-fields` answers 201 with the field; 409 when its name is taken. */
    addCustomField: (input: CustomFieldInput, token?: string) =>
      post<CustomField>('/custom-fields', input, token),
    /** `PUT /admin/v1/custom-fields/{id}`: changes the name, the type and the item types. */
    updateCustomField: (id: string, input: CustomFieldInput, token?: string) =>
      put<CustomField>(`/custom-fields/${id}`, input, token),
    /** `DELETE /admin/v1/custom-fields/{id}`: items that carry a value for it keep the value. */
    deleteCustomField: (id: string, token?: string) =>
      act('DELETE', `/custom-fields/${id}`, undefined, token),
    /** `PUT /admin/v1/custom-fields/allow-own { allow }`: whether people may add fields of their own. */
    allowOwnFields: (allow: boolean, token?: string) =>
      put<{ allowOwn: boolean }>('/custom-fields/allow-own', { allow }, token),

    /** `GET /admin/v1/users?search&limit&offset` */
    users: (q: UsersQuery = {}) =>
      get<UsersPage>('/users', query({ search: q.search, limit: q.limit, offset: q.offset })),
    /** `POST /admin/v1/users/{id}/sign-out`: ends every session of the account. */
    signOutEverywhere: (id: string, token?: string) =>
      act('POST', `/users/${id}/sign-out`, undefined, token),
    /** `POST /admin/v1/users/{id}/disable` and `/enable` */
    setDisabled: (id: string, disabled: boolean, token?: string) =>
      act('POST', `/users/${id}/${disabled ? 'disable' : 'enable'}`, undefined, token),
    /** `POST /admin/v1/users/{id}/allow`: a kept account may now set a password here. */
    allowUser: (id: string, token?: string) => act('POST', `/users/${id}/allow`, undefined, token),
    /** `POST /admin/v1/users/{id}/give-back`: the server it was kept from looks after it again. */
    giveBackUser: (id: string, token?: string) =>
      act('POST', `/users/${id}/give-back`, undefined, token),
    /** `POST /admin/v1/users/{id}/reset-two-step` */
    resetTwoStep: (id: string, token?: string) =>
      act('POST', `/users/${id}/reset-two-step`, undefined, token),
    /**
     * `POST /admin/v1/users/{id}/cancel-erasure`: the owner deleted the account and its grace period
     * is running; this takes it off the schedule (409 when none is pending). Its owner signs in again.
     */
    cancelErasure: (id: string, token?: string) =>
      act('POST', `/users/${id}/cancel-erasure`, undefined, token),
    /** `DELETE /admin/v1/users/{id}`: erases the account. */
    eraseUser: (id: string, token?: string) => act('DELETE', `/users/${id}`, undefined, token),

    /** `GET /admin/v1/invitations` */
    invitations: () => get<AdminInvite[]>('/invitations'),
    /** `POST /admin/v1/invitations { email }` answers 201 with the link, shown only now. */
    invite: (email: string, token?: string) => post<InviteIssued>('/invitations', { email }, token),
    /** `POST /admin/v1/invitations/{id}/resend` */
    resendInvitation: (id: string, token?: string) =>
      post<InviteIssued>(`/invitations/${id}/resend`, undefined, token),
    /** `DELETE /admin/v1/invitations/{id}` */
    revokeInvitation: (id: string, token?: string) =>
      act('DELETE', `/invitations/${id}`, undefined, token),

    /** `GET /admin/v1/spaces?limit&offset` */
    spaces: (q: PageQuery = {}) => get<SpacesPage>('/spaces', query({ limit: q.limit, offset: q.offset })),
    /** `GET /admin/v1/spaces/{id}` */
    space: (id: string) => get<AdminSpace>(`/spaces/${id}`),
    /** `PUT /admin/v1/spaces/{id}/owner { newOwner, demotePrevious }` */
    changeOwner: (spaceId: string, request: ChangeOwnerRequest, token?: string) =>
      put<AdminSpace>(`/spaces/${spaceId}/owner`, request, token),
    /** `GET /admin/v1/events?actor&action&target&from&to&limit&cursor` */
    events: (q: EventsQuery = {}) =>
      get<EventsPage>(
        '/events',
        query({
          actor: q.actor,
          action: q.action,
          target: q.target,
          from: q.from,
          to: q.to,
          limit: q.limit,
          cursor: q.cursor,
        }),
      ),
    /**
     * `GET /admin/v1/events.csv`: the same filters as CSV, at most 100,000 rows (the
     * `X-Export-Truncated` header says when it was cut short). An export is a write for the
     * step-up check, and is recorded.
     */
    eventsCsv: (q: EventsQuery = {}, token?: string) =>
      api.raw({
        method: 'GET',
        path: `${BASE}/events.csv`,
        query: query({
          actor: q.actor,
          action: q.action,
          target: q.target,
          from: q.from,
          to: q.to,
          limit: q.limit,
          cursor: q.cursor,
        }),
        headers: withToken(token),
      }),

    /**
     * `GET /admin/v1/reports/accounts?missing&staleDays&limit&offset`: who lacks a second step, a
     * Recovery Kit or a recently used device. Counts and flags only. Needs no step-up token.
     */
    accountReport: (q: AccountReportQuery = {}) => get<AccountReportPage>(accountReportPath('/reports/accounts', q)),
    /**
     * `GET /admin/v1/reports/accounts.csv`: the same accounts as CSV, at most 100,000 rows (the
     * `X-Export-Truncated` header says when it was cut short). Like the event export it takes a
     * step-up token and is recorded. `limit` and `offset` are the page's, so they are not sent.
     */
    accountReportCsv: (q: AccountReportQuery = {}, token?: string) =>
      api.raw({
        method: 'GET',
        path: `${BASE}${accountReportPath('/reports/accounts.csv', { missing: q.missing, staleDays: q.staleDays })}`,
        headers: withToken(token),
      }),

    /** `GET /admin/v1/settings` */
    settings: () => get<SettingsResponse>('/settings').then((r) => r.settings),
    /** The same answer, read for what it says beside the settings: the warnings. */
    settingsNotes: (): Promise<SettingsNotes> =>
      get<SettingsResponse>('/settings').then((r) => ({
        smtpConfigured: r.smtpConfigured === true,
        breachLookupWarning: r.breachLookupWarning === true,
      })),
    /** `PUT /admin/v1/settings { changes }` answers every setting as it is now. */
    saveSettings: (changes: SettingChanges, token?: string) =>
      put<SettingsResponse>('/settings', { changes }, token).then((r) => r.settings),

    /** `GET /admin/v1/sso` */
    sso: () => get<SsoConfig>('/sso'),
    /** `PUT /admin/v1/sso` */
    saveSso: (update: SsoUpdate, token?: string) => put<SsoConfig>('/sso', update, token),
    /** `GET /admin/v1/sso/domains` */
    ssoDomains: () => get<VerifiedDomain[]>('/sso/domains'),
    /** `POST /admin/v1/sso/domains { domain }`: claims a domain, or returns the claim that is there. */
    addSsoDomain: (domain: string, token?: string) =>
      post<VerifiedDomain>('/sso/domains', { domain }, token),
    /** `POST /admin/v1/sso/domains/{domain}/verify`: looks for the DNS record; 409 until it is there. */
    verifySsoDomain: (domain: string, token?: string) =>
      post<VerifiedDomain>(`/sso/domains/${encodeURIComponent(domain)}/verify`, undefined, token),
    /** `DELETE /admin/v1/sso/domains/{domain}` */
    removeSsoDomain: (domain: string, token?: string) =>
      act('DELETE', `/sso/domains/${encodeURIComponent(domain)}`, undefined, token),

    /** `GET /admin/v1/compliance/requests?open`: soonest due first. */
    complianceRequests: (open = true) =>
      get<{ requests: ComplianceRequest[] }>('/compliance/requests', { open: String(open) }).then(
        (r) => r.requests,
      ),
    /** `POST /admin/v1/compliance/requests`: logs a request that arrived. */
    logRequest: (request: LogRequestRequest, token?: string) =>
      post<ComplianceRequest>('/compliance/requests', request, token),
    /** `PATCH /admin/v1/compliance/requests/{id}`: answer, close, reopen or extend. */
    updateRequest: (id: string, update: UpdateRequestRequest, token?: string) =>
      patch<ComplianceRequest>(`/compliance/requests/${id}`, update, token),

    // ---- Federation: crates/kemlock-api-fed/src/admin.rs ----
    // Every write sends the step-up token it is given; the server answers 403 `step-up-required`
    // without one, and `useReauth().guard` asks for a code and tries again. It decides for itself
    // Promotion, demotion and the rotation of this server's identity need one too.

    /** `GET /admin/v1/federation`: this server, its peers, pairings, vaults and offers. */
    federation: () => get<WireOverview>('/federation').then(overviewOf),
    /** `PUT /admin/v1/federation/peers/{id}/logs { send, pull }` */
    setLogs: (peerId: string, send: boolean, pull: boolean, token?: string) =>
      act('PUT', `/federation/peers/${peerId}/logs`, { send, pull }, token),
    /** `GET /admin/v1/federation/shareable`: the vaults an admin may federate. */
    shareable: () => get<WireShareable[]>('/federation/shareable').then((all) => all.map(shareableOf)),
    /** `POST /admin/v1/federation/check`: visits every peer and checks its pinned key again. Needs a step-up token. */
    checkKeys: (token?: string) =>
      post<WirePeerCheck[]>('/federation/check', undefined, token).then((checks) =>
        checks.map((check): PeerCheck => ({ peerId: check.peer, reach: check.reach, detail: check.detail })),
      ),
    /** `POST /admin/v1/federation/consistency`: compares hash trees with every peer now. Needs a step-up token. */
    runConsistency: (token?: string) =>
      post<WireConsistency[]>('/federation/consistency', undefined, token).then((all) =>
        all.map((entry): PeerConsistency => ({ ...entry, peerId: entry.peer })),
      ),
    /**
     * `POST /admin/v1/federation/vaults/{owner}/promote` (no body): makes this server the home of a
     * vault it holds as a replica. Needs a step-up token (403 `step-up-required` without one).
     * `request.homeIsDown` is the admin's own statement; the server does not take it.
     */
    promote: (owner: string, _request: PromoteRequest, grant?: string) =>
      post<{ record: string }>(`/federation/vaults/${encodeURIComponent(owner)}/promote`, undefined, grant),
    /**
     * `POST /admin/v1/federation/vaults/{owner}/demotion` (no body): lets the server whose
     * promotion is held become the home of a vault this server is the home of. Needs a step-up
     * token (403 `step-up-required` without one).
     */
    acceptDemotion: (owner: string, grant?: string, newHome?: string) =>
      act('POST', `/federation/vaults/${encodeURIComponent(owner)}/demotion${pickOf(newHome)}`, undefined, grant),
    /**
     * `DELETE /admin/v1/federation/vaults/{owner}/demotion`: drops the held promotion without
     * applying it, at the home or at a replica that holds promotions for its admin. Needs a
     * step-up token.
     */
    refuseDemotion: (owner: string, grant?: string, newHome?: string) =>
      act('DELETE', `/federation/vaults/${encodeURIComponent(owner)}/demotion${pickOf(newHome)}`, undefined, grant),
    /**
     * `DELETE /admin/v1/federation/peers/{id}/contest`: trusts a contested peer again (a key this
     * server replaced for it said it was stolen). Needs a step-up token.
     */
    clearContest: (peerId: string, grant?: string) =>
      act('DELETE', `/federation/peers/${encodeURIComponent(peerId)}/contest`, undefined, grant),
    /**
     * `POST /admin/v1/federation/peers/{id}/unpair`: takes back what the peer holds, asks it to
     * delete and stops copying. Refused when something can't be taken back (`unpairWouldLose`),
     * unless `anyway`. Needs a step-up token.
     */
    unpairPeer: (peerId: string, grant?: string, anyway = false) =>
      post<UnpairReport>(`/federation/peers/${encodeURIComponent(peerId)}/unpair${anyway ? '?anyway=true' : ''}`, undefined, grant),
    /** `GET /admin/v1/federation/rotations`: peer key rotations held for the admin to accept or refuse. */
    rotations: () =>
      get<Array<Omit<KeyRotation, 'peerId'> & { peer: string }>>('/federation/rotations').then((all) =>
        all.map(({ peer, ...rest }): KeyRotation => ({ peerId: peer, ...rest })),
      ),
    /**
     * `POST /admin/v1/federation/peers/{id}/rotation`: pins the held key as the peer's. With the
     * `fingerprint` it is `?fingerprint=…`, and the server applies only the held key that has it (so
     * a rotation that arrived since is not applied unseen). Needs a step-up token.
     */
    acceptRotation: (peerId: string, grant?: string, fingerprint?: string) =>
      act('POST', `/federation/peers/${encodeURIComponent(peerId)}/rotation${fingerOf(fingerprint)}`, undefined, grant),
    /**
     * `DELETE /admin/v1/federation/peers/{id}/rotation`: drops the held key without pinning it, the
     * one with the `fingerprint` when given. Needs a step-up token.
     */
    refuseRotation: (peerId: string, grant?: string, fingerprint?: string) =>
      act('DELETE', `/federation/peers/${encodeURIComponent(peerId)}/rotation${fingerOf(fingerprint)}`, undefined, grant),
    /** `GET /admin/v1/federation/address-changes`: what key rotations said about where a peer lives, held for the admin. */
    addressChanges: () =>
      get<Array<Omit<AddressChange, 'peerId'> & { peer: string }>>('/federation/address-changes').then((all) =>
        all.map(({ peer, ...rest }): AddressChange => ({ peerId: peer, ...rest })),
      ),
    /**
     * `POST /admin/v1/federation/peers/{id}/address-change { addresses }`: follow the peer to its new
     * addresses, the ones shown: the server answers 409 when others have taken their place. Needs a
     * step-up token.
     */
    approveAddressChange: (peerId: string, addresses: string[], grant?: string) =>
      act('POST', `/federation/peers/${encodeURIComponent(peerId)}/address-change`, { addresses }, grant),
    /** `DELETE /admin/v1/federation/peers/{id}/address-change`: keep the addresses this server knew. Needs a step-up token. */
    refuseAddressChange: (peerId: string, grant?: string) =>
      act('DELETE', `/federation/peers/${encodeURIComponent(peerId)}/address-change`, undefined, grant),
    /** `PUT /admin/v1/federation/vaults/{owner} { policy, replicas }`: a vault's policy at its home. */
    setVaultPolicy: (
      owner: string,
      policy: 'local' | 'federated',
      replicas: string[],
      token?: string,
    ) => act('PUT', `/federation/vaults/${encodeURIComponent(owner)}`, { policy, replicas }, token),
    /** `GET /admin/v1/federation/vaults/{owner}/quarantined`: home records of an older epoch. */
    quarantined: (owner: string) =>
      get<WireHomeRecord[]>(`/federation/vaults/${encodeURIComponent(owner)}/quarantined`),

    /**
     * `POST /admin/v1/federation/offers/{owner}/accept`: copy a vault its home offered. With
     * `rehome` it is `?rehome=true`: the account is a copy from another server, and this server
     * takes over as the vault's home. The plain accept answers 409 `account-copy-from-another-server` when that is the case (see
     * `isCopyFromAnotherServer`). `terms` is the offer the admin read: the server answers 409 when the
     * stored offer is no longer that one.
     */
    federate: (owner: string, token?: string, rehome = false, terms?: OfferTerms) =>
      act('POST', `/federation/offers/${encodeURIComponent(owner)}/accept${rehome ? '?rehome=true' : ''}`, terms, token),
    /** `POST /admin/v1/federation/offers/{owner}/decline` */
    declineFederation: (owner: string, token?: string) =>
      act('POST', `/federation/offers/${encodeURIComponent(owner)}/decline`, undefined, token),

    /**
     * `GET /admin/v1/federation`, read for its pairings: the one that waits for the words, with the
     * vaults this server could offer the new peer (`GET .../shareable`).
     */
    pairing: async (): Promise<PairingState> => {
      // The page reads this every few seconds: the waiting pairings are all it needs until one waits.
      const waiting = await get<WireAwaiting[]>('/federation/pairings');
      if (waiting.length === 0) return { code: null, session: null };
      const overview = await get<WireOverview>('/federation');
      return pairingOf(overview, await get<WireShareable[]>('/federation/shareable'));
    },
    /**
     * `POST /admin/v1/federation/pairing/code`: a new one-time code (the old one stops working).
     * Needs a step-up token.
     */
    newPairingCode: (token?: string) => post<PairingCode>('/federation/pairing/code', undefined, token),
    /** `POST /admin/v1/federation/pairing { address, code }`: runs the exchange, then waits for the words. */
    connectPairing: async (address: string, code: string, grant?: string): Promise<PairingSession> => {
      const awaiting = await post<WireAwaiting>('/federation/pairing', { address, code }, grant);
      const overview = await get<WireOverview>('/federation');
      return sessionOf(awaiting, overview.server, await get<WireShareable[]>('/federation/shareable'));
    },
    /**
     * `POST /admin/v1/federation/pairings/{peer}/confirm`, then what the admin chose on the same
     * page: the log switches (`PUT .../peers/{id}/logs`) and the vaults to offer (`PUT
     * .../vaults/{owner} { policy: "federated", replicas: [peer] }`). Answers the new peer.
     */
    confirmPairing: async (id: string, confirm: PairingConfirm, grant?: string): Promise<Peer> => {
      const body: WireConfirm = { fingerprintMatches: confirm.wordsMatch };
      if (ALL_ACKNOWLEDGEMENTS.every((ack) => confirm.acknowledged.includes(ack))) {
        const me = await get<AdminMe>('/me');
        body.acknowledgement = { metadata: true, deletion: true, crossBorder: true, by: me.userId };
      }
      await act('POST', `/federation/pairings/${id}/confirm`, body, grant);
      if (confirm.sendLogs || confirm.pullLogs) {
        await act(
          'PUT',
          `/federation/peers/${id}/logs`,
          { send: confirm.sendLogs, pull: confirm.pullLogs },
          grant,
        );
      }
      for (const owner of confirm.offer) {
        await act(
          'PUT',
          `/federation/vaults/${encodeURIComponent(owner)}`,
          { policy: 'federated', replicas: [id] },
          grant,
        );
      }
      const overview = await get<WireOverview>('/federation');
      const peer = overview.peers.find((candidate) => candidate.id === id);
      if (!peer) throw new Error('the server did not list the peer it just paired with');
      return peerOf(peer, overview.server.operator);
    },
    /** `DELETE /admin/v1/federation/pairings/{peer}` */
    cancelPairing: (id: string, grant?: string) =>
      act('DELETE', `/federation/pairings/${id}`, undefined, grant),

    /** `POST /admin/v1/federation/peers/{id}/revoke`: no session is accepted from it or opened to it. */
    revokePeer: (id: string, grant?: string) =>
      act('POST', `/federation/peers/${id}/revoke`, undefined, grant),
    /** `DELETE /admin/v1/federation/peers/{id}`: forgets a peer with its cursors and switches. */
    removePeer: (id: string, grant?: string) => act('DELETE', `/federation/peers/${id}`, undefined, grant),
    /** `GET /fed/v1/descriptor`: this server's signed descriptor, public, as a file. */
    selfDescriptor: () => api.raw({ method: 'GET', path: '/fed/v1/descriptor' }),

    /** `GET /admin/v1/federation/peers/{id}/security`, with the peer as the overview lists it. */
    peerSecurity: async (id: string): Promise<PeerSecurity> => {
      const [wire, overview] = await Promise.all([
        get<WirePeerSecurity>(`/federation/peers/${id}/security`),
        get<WireOverview>('/federation'),
      ]);
      const peer = overview.peers.find((candidate) => candidate.id === id);
      if (!peer) throw new Error('the server did not list that peer');
      return peerSecurityOf(wire, peerOf(peer, overview.server.operator));
    },
    /** `GET /admin/v1/federation/peers/{id}/descriptor`: the peer's descriptor as a file. */
    peerDescriptor: (id: string) =>
      api.raw({ method: 'GET', path: `${BASE}/federation/peers/${id}/descriptor` }),
    /** `GET /admin/v1/federation/self`: this server's keys, suites and descriptor. */
    selfSecurity: () => get<WireSelf>('/federation/self').then(selfSecurityOf),
    /** `POST /admin/v1/federation/self/kem-rotation`: a new KEM key. Needs a step-up token. */
    rotateKem: (token?: string) =>
      post<WireSelf>('/federation/self/kem-rotation', undefined, token).then(selfSecurityOf),
    /**
     * `POST /admin/v1/federation/self/identity-rotation`: a new identity key, signed by the old one,
     * and every paired peer told. Needs a step-up token.
     */
    rotateIdentity: (token?: string) =>
      post<WireKeyChange>('/federation/self/identity-rotation', undefined, token).then(
        (change): KeyChange => change,
      ),
    /** `PUT /admin/v1/federation/self/suites { suites, keyHolding }`: re-signs the descriptor. Needs a step-up token. */
    saveSuites: (suites: SuiteSetting[], keyHolding: KeyHolding, token?: string) =>
      put<WireSelf>(
        '/federation/self/suites',
        { suites: suites.map(({ name, on }) => ({ name, on })), keyHolding },
        token,
      ).then(selfSecurityOf),
    /** `GET /admin/v1/federation/mismatches/{peerId}`: 404 when no mismatch is on record. */
    keyMismatch: async (peerId: string): Promise<KeyMismatch> => {
      const [wire, overview] = await Promise.all([
        get<WireMismatch>(`/federation/mismatches/${peerId}`),
        get<WireOverview>('/federation'),
      ]);
      const peer = overview.peers.find((candidate) => candidate.id === peerId);
      if (!peer) throw new Error('the server did not list that peer');
      return keyMismatchOf(wire, peerOf(peer, overview.server.operator));
    },
    /** `POST /admin/v1/federation/mismatches/{peerId}/keep-blocking`: records the choice. Needs a step-up token. */
    keepBlocking: (peerId: string, token?: string) =>
      post<WireMismatch>(`/federation/mismatches/${peerId}/keep-blocking`, undefined, token).then(
        () => undefined,
      ),
  };
}

export type AdminApi = ReturnType<typeof createAdminApi>;

/**
 * Whether the plain accept of an offer was refused because the account is a copy from another
 * server (`409`, slug `account-copy-from-another-server`): the admin may then accept and move the vault's
 * home here (`federate(owner, token, true)`).
 */
export function isCopyFromAnotherServer(error: unknown): boolean {
  return isApiError(error, 'account-copy-from-another-server') && error.status === 409;
}

/** What an unpairing was refused for: the vaults of which the other server may hold what has not arrived. */
export interface UnpairLoss {
  vaults: string[];
  /** The other server didn't answer, so nothing could be looked for. */
  unreachable: boolean;
}

export function unpairWouldLose(error: unknown): UnpairLoss | null {
  if (!isApiError(error, 'unpair-would-lose-changes')) return null;
  const vaults = error.problem?.['vaults'];
  return {
    vaults: Array.isArray(vaults) ? vaults.filter((v): v is string => typeof v === 'string') : [],
    unreachable: error.problem?.['unreachable'] === true,
  };
}
