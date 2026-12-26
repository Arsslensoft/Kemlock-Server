// The contract between the page and the crypto worker. Everything that crosses is a string, a
// number or a plain object: binary values are base64url strings in the wire form of
// docs/crypto.md, and secrets that stay in the browser (master keys, OPAQUE export keys,
// half-finished OPAQUE exchanges) are opaque handles into the worker's WebAssembly memory.

declare const handleBrand: unique symbol;

/** A number that names a secret held in WebAssembly memory. It carries no key material. */
export type Handle<Kind extends string> = number & { readonly [handleBrand]: Kind };

export type MasterKeyHandle = Handle<'master-key'>;
export type SecretKeyHandle = Handle<'secret-key'>;
export type ExportKeyHandle = Handle<'export-key'>;
export type OpaqueStateHandle = Handle<'opaque-state'>;
/** Another account's root key, opened from an emergency-access box; it never leaves the worker. */
export type EmergencyKeyHandle = Handle<'emergency-key'>;
/** A new device's one-time kx1 private key, waiting for an approval to be sealed to it. */
export type DeviceKeyHandle = Handle<'device-key'>;
/** The root key an approval carried, opened and not yet used to unlock; it never leaves the worker. */
export type ApprovedKeyHandle = Handle<'approved-key'>;

/** The account's Argon2id settings, as the server returns them (`KdfDto`). */
export interface KdfSettings {
  memoryKib: number;
  iterations: number;
  parallelism: number;
  /** base64url */
  salt: string;
}

export interface OpaqueStart {
  state: OpaqueStateHandle;
  /** base64url, for the server */
  request: string;
}

export interface OpaqueRegisterFinished {
  /** OPAQUE's `RegistrationUpload`, base64url */
  upload: string;
  exportKey: ExportKeyHandle;
}

export interface OpaqueLoginFinished {
  /** OPAQUE's `CredentialFinalization`, base64url */
  finalization: string;
  exportKey: ExportKeyHandle;
}

/** The fields the register route stores, plus the fingerprint to show the owner. */
export interface NewAccount {
  publicBundle: string;
  bundleSignature: string;
  sealedPrivateKeys: string;
  wrappedRootKey: string;
  keyVersion: number;
  /** 12 groups of 5 digits, joined by spaces */
  fingerprint: string;
}

/** A passkey's wrap of the root key, as the server stores it. */
export interface PrfWrap {
  /** base64url, 92 bytes. */
  wrappedKey: string;
  keyVersion: number;
}

/** A new Recovery Kit: the pieces to show once, and the record for the server. */
export interface MadeKit {
  kitId: string;
  /** The text of each piece, `BMCKIT1-...`; the only copy there will be. */
  pieces: string[];
  /** base64url, 92 bytes: the root key under the kit key. */
  wrappedKey: string;
  keyVersion: number;
}

/** What is wrong with a piece or the pieces entered so far (docs/crypto.md, "The Recovery Kit"). */
export type KitProblem = 'format' | 'checksum' | 'other-kit' | 'duplicate' | 'not-enough';

/** Problem code for a typed `KL1-...` 2SKD Secret Key (`sk1`). */
export type SecretKeyProblem = 'format' | 'checksum';

/** A newly generated 128-bit `sk1` Secret Key: worker handle + human-readable `KL1-...` text. */
export interface GeneratedSecretKey {
  handle: SecretKeyHandle;
  formatted: string;
}

/** A piece read from its text, or the problem with it. */
export type KitPieceRead =
  | { problem?: undefined; kitId: string; threshold: number; shares: number; index: number }
  | { problem: KitProblem };

export interface UnlockOptions {
  /** The account's key version; 1 when omitted. */
  keyVersion?: number;
  /** Also opens the kx1 and sig1 private keys (`ownFingerprint` needs them). */
  sealedPrivateKeys?: string;
  /**
   * `unlockWithRoot` only: the account's public bundle (base64url). The worker then refuses to
   * unlock unless the opened `kx1` and `sig1` private keys are the bundle's, for this account and
   * key version. A root key an approving device sent is authenticated by nothing on the new
   * device, so that path always passes it (with `sealedPrivateKeys`).
   */
  publicBundle?: string;
}

/** What identifies an item inside its ciphertext's AAD. */
export interface ItemAddress {
  /** hyphenated lower-case UUID */
  id: string;
  /** `user:<uuid>` or `space:<uuid>` */
  owner: string;
  /** 1 to 64 characters of `a-z0-9_-` */
  kind: string;
  revision: number;
}

export interface SealItemInput extends ItemAddress {
  /** The item's JSON, as text. */
  json: string;
}

export interface SealedItem {
  /** base64url `nonce ‖ ciphertext ‖ tag` */
  ciphertext: string;
  /** base64url, the item key wrapped under the owner's item-wrap key */
  itemKey: string;
  keyVersion: number;
}

export interface OpenItemInput extends ItemAddress {
  ciphertext: string;
  itemKey: string;
  /** The key version the item says it was wrapped under; the account's when omitted. */
  keyVersion?: number;
}

/** What binds a Send's seals: its id (the UUID the client chose, or the access id the link
 * carries), its kind and the link key from the link's fragment (base64url, 32 bytes). */
export interface SendAddress {
  id: string;
  /** `text` or `file` */
  kind: string;
  linkKey: string;
}

export interface SealSendInput extends SendAddress {
  /** The payload JSON a recipient opens: `{name, text}` or `{name, mime, size}`. */
  payloadJson: string;
  /** The owner's `{name, notes}`. */
  metaJson: string;
}

/** The two sealed parts the server stores of a Send's content, base64url. */
export interface SealedSend {
  payload: string;
  meta: string;
}

export interface OpenSendPartInput extends SendAddress {
  /** base64url of the sealed payload */
  sealed: string;
}

/**
 * The owner's meta opens with the account's key, not the link key: `sealedKey` only names the
 * key version it needs.
 */
export interface OpenSendMetaInput {
  id: string;
  /** `text` or `file` */
  kind: string;
  /** base64url of the Send's `sealedKey` */
  sealedKey: string;
  /** base64url of the sealed meta */
  sealed: string;
}

export interface TotpEnrolment {
  /** base32, for typing into an authenticator app */
  secret: string;
  /** an `otpauth://` URI for a QR code */
  uri: string;
}

export interface TotpOptions {
  issuer?: string;
  account?: string;
}

/** What `sealRootKey` seals under. An emergency contact's box is made by `sealEmergencyKey`, which checks the contact's bundle. */
export type RootKeyContext = 'device-approval';

/** What a space name names. */
export type NameKind = 'space' | 'collection' | 'group';

/** What a member confirmation says (docs/crypto.md, "Member confirmation"). */
export interface ConfirmationFacts {
  /** hyphenated lower-case UUID */
  space: string;
  /** hyphenated lower-case UUID */
  member: string;
  memberKeyVersion: number;
  /** The 64 fingerprint bytes the confirmer compared, base64url. */
  fingerprint: string;
}

/** Signing context for member confirmation verification. */
export type ConfirmationContext = 'confirm' | 'unchained-confirm';

/** A confirmation to check: its facts, the statement and signature, and the confirmer's bundle. */
export interface ConfirmationCheck extends ConfirmationFacts {
  /** The confirmer's public bundle, base64url. */
  confirmerBundle: string;
  statement: string;
  signature: string;
  /** Defaults to `'confirm'` when omitted. */
  context?: ConfirmationContext;
}

// ---- the space chain (docs/crypto.md, "Space chain"; crates/kemlock-wasm/src/chain.rs) -----------

/** A record of a space's chain as the server serves it: exact bytes, base64url. */
export interface ChainRecord {
  entry: string;
  signature: string;
  /** A rekey's second signature, on no other kind. */
  cosignature?: string;
}

/** What a device keeps for a space: the last record it accepted and the link of every one. */
export interface ChainAnchor {
  seq: number;
  epoch: number;
  /** base64url of each record's link, from seq 0. */
  links: string[];
  /**
   * The space's confirmed owners at `seq`, as the worker's chain view gives them (`anchorOwners`):
   * each owner's id with the SHA-256 of their bundle. The verifier lets a fence move the chain only
   * when one of them signed it. An anchor kept before this field has none, and is written again with
   * it from the first verified chain after the upgrade.
   */
  owners?: ChainAnchorOwner[];
  /** The promotions this browser holds: passed back to the verifier as it was told them. */
  promotions?: ChainAnchorPromotion[];
}

/** An owner kept with an anchor: their id (uuid text) and the base64url SHA-256 of their bundle. */
export interface ChainAnchorOwner {
  id: string;
  bundle: string;
}

/** A promotion record this browser holds: the new home's id and base64url SHA-256 of the record. */
export interface ChainAnchorPromotion {
  home: string;
  promotion: string;
}

/** A chain the verifier refused: the spec's reason ("Verification") and the record's seq. */
export interface ChainRefusal {
  ok: false;
  reason: string;
  seq: number | null;
}

export interface ChainMember {
  id: string;
  role: 'owner' | 'admin' | 'custom' | 'member';
  custom: string[];
  status: 'invited' | 'confirmed' | 'removed';
  invitedBy: string;
  /** The chain's bundle of the member, base64url; once they are confirmed. */
  bundle?: string;
  bundleVersion?: number;
  /** That bundle's fingerprint, 12 groups of 5 digits. */
  fingerprint?: string;
  confirmedBy?: string;
  confirmedSeq?: number;
  rekeySeq?: number;
  /**
   * Of a member taken out or left without edit (kept if they join again): the bundle they had,
   * whether they could edit a collection, and whether the space key was replaced since.
   */
  formerBundle?: string;
  formerWriter?: boolean;
  formerReplaced?: boolean;
  /** With `formerReplaced`: per collection, the first key version made after they could write. */
  replacedKeys?: Record<string, number>;
}

/** What the person compares on first contact. */
export interface FirstContactAsk {
  /** self: nothing to compare; compare: the fingerprint of person; pick: one of owners. */
  kind: 'self' | 'compare' | 'pick';
  person?: string;
  fingerprint?: string;
  owners: Array<{ id: string; fingerprint: string }>;
}

/** A key of a chained space and what this account holds of it. */
export interface ChainKey {
  /** "space" or "collection:<uuid>" */
  key: string;
  version: number;
  marked: boolean;
  sealSeq?: number;
  /** The commitment covers more than this account: the server's seal hash list is needed. */
  needsList: boolean;
}

/** A space's rules as its chain's `policies` record spells them (docs/crypto.md, "`policies`"). */
export interface ChainPolicies {
  accountRecovery: boolean;
  alwaysShowEmail: boolean;
  centralOwnership: boolean;
  disableExport: boolean;
  disableSend: boolean;
  duplicateMatching: boolean;
  /** `0` and `false` everywhere for no rules. */
  masterPassword: {
    enforceOnLogin: boolean;
    minComplexity: number;
    minLength: number;
    requireLower: boolean;
    requireNumbers: boolean;
    requireSpecial: boolean;
    requireUpper: boolean;
  };
  noCardItems: boolean;
  noPasskeyUse: boolean;
  noPinUnlock: boolean;
  requireSso: boolean;
  /** `none` exactly when `minutes` is `0`. */
  sessionTimeout: { action: 'none' | 'lock' | 'log-out'; minutes: number };
  singleSpace: boolean;
  twoStep: boolean;
}

/** The rules a change sets: one left out stays as it is. Account recovery is not the page's to set. */
export type ChainPoliciesChange = Partial<Omit<ChainPolicies, 'accountRecovery'>>;

/** The verified state of a space, as the worker holds it. */
export interface ChainView {
  ok: true;
  /** false for a space with no chain. */
  chained: boolean;
  head?: { seq: number; link: string };
  epoch: number;
  /** The link of every record: the anchor to keep once first contact is done. */
  links: string[];
  /** Whether first contact is done, so keys open. */
  trusted: boolean;
  firstContact?: FirstContactAsk;
  /** The space's confirmed owners at the head with the hash of their bundle: kept in the anchor (`ChainAnchor.owners`). */
  anchorOwners?: ChainAnchorOwner[];
  /** Promotions the worker reports, when it does: merged into the anchor's, never replacing them. */
  promotions?: ChainAnchorPromotion[];
  /** The seq of the fence where the chain parted from the kept anchor. */
  divergence?: number;
  members: ChainMember[];
  space: { keyVersion: number; marked: boolean; nameHash: string; nameVersion: number };
  collections: Array<{
    id: string;
    parent?: string;
    keyVersion: number;
    marked: boolean;
    nameHash: string;
    nameVersion: number;
  }>;
  groups: Array<{ id: string; members: string[]; nameHash: string; nameVersion: number }>;
  grants: Array<{ collection: string; grantee: string; permission: string }>;
  keys: ChainKey[];
  policies: ChainPolicies;
}

export type ChainVerdict = ChainView | ChainRefusal;

/** A grant of a collection to a member, in an invitation. */
export interface ChainCollectionGrant {
  collection: string;
  permission: string;
}

/** A server a space's home may have moved to: its id and its federation identity key, base64url. */
export interface ChainHomeServer {
  server: string;
  identityKey: string;
}

/**
 * One change to a chained space that the worker makes as signed records (docs/crypto.md, "Space
 * chain", "Kinds"): it builds them from the verified state it holds, signs them with the unlocked
 * account's key and checks them with the verifier before returning them.
 */
export type ChainChange =
  | {
      action: 'invite';
      member: string;
      role: ChainMember['role'];
      custom: string[];
      grants: ChainCollectionGrant[];
    }
  | {
      action: 'confirm';
      member: string;
      /** The member's bundle and its own signature, as the server registered them. */
      bundle: string;
      bundleSignature: string;
      /** The 64 fingerprint bytes the person compared. */
      fingerprint: string;
    }
  | { action: 'role'; member: string; role: ChainMember['role']; custom: string[] }
  | { action: 'remove'; member: string }
  | { action: 'grant'; collection: string; grantee: string; permission: string }
  | { action: 'ungrant'; collection: string; grantee: string }
  | {
      action: 'collection';
      collection: string;
      name: string;
      parent?: string;
      /** Granted to the maker with `manage` when left out. */
      grants?: Array<{ grantee: string; permission: string }>;
    }
  | { action: 'collection-delete'; collection: string }
  | { action: 'rename'; target: string; name: string }
  | { action: 'group'; group: string; name: string; members?: string[] }
  | { action: 'group-members'; group: string; add: string[]; remove: string[] }
  | { action: 'group-delete'; group: string }
  | { action: 'policies'; policies: ChainPoliciesChange }
  /**
   * The space's home moved and an Owner confirms it ("`fence`"): `promotion` is the signed
   * record of one move and `servers` those it may name as the new home, each with its identity
   * key. The worker signs only what it can verify.
   */
  | { action: 'fence'; promotion: string; servers: ChainHomeServer[] }
  /** Shares the keys this account holds with the members awaiting them. */
  | { action: 'seal' };

/**
 * An item a `keys` record re-writes under its collection's new key version (or a reseal writes
 * again). The worker signs it with the account's sig1 key, with the collection bound, as it signs
 * any write of a space's item.
 */
export interface ChainWrite {
  collection: string;
  /** The revision being replaced; the item is written as the next one. */
  expectedRevision: number;
  item: {
    id: string;
    owner: string;
    kind: string;
    format: 'kem1';
    revision: number;
    keyVersion: number;
    ciphertext: string;
    itemKey: string;
    deleted: false;
    collectionId: string;
    /** The signed write ("Signed item writes"): the account that wrote it, as any write of a space's item. */
    writer: string;
    /** The key version of the writer's bundle that signed. */
    writerKeyVersion: number;
    /** The writer's sig1 signature of the statement binding the item, its envelope and its collection. */
    writeSignature: string;
  };
}

/** What POST /kem/v1/spaces/{id}/chain takes: records, and the boxes and names they commit. */
export interface ChainAppend {
  ok: true;
  records: ChainRecord[];
  seals: Array<{ box: string; key: string; member: string; seq: number; version: number }>;
  names: Array<{ name: string; seq: number; target: string }>;
  /** Live items of the replaced collections this account can't re-write (key replacement). */
  held?: string[];
  /** Items of the replaced collections, sealed again under their new key versions. */
  writes?: ChainWrite[];
  /** The keys (`space`, `collection:<uuid>`) a key replacement replaces: only items of these can be held. */
  rotated?: string[];
}

/** The server's copy of what a key replacement seals again. */
export interface ChainReplacement {
  /** The live items of the space, as the server serves them. */
  items: Array<{
    id: string;
    collection: string;
    kind: string;
    revision: number;
    keyVersion: number;
    ciphertext: string;
    itemKey: string;
  }>;
  /** Every sealed name of the space (`space`, `collection:<uuid>`, `group:<uuid>`), base64url. */
  names: Array<{ target: string; sealed: string }>;
}

/** Records ready to append, or the verifier's reason for refusing the change. */
export type ChainBuilt = ChainAppend | ChainRefusal;

/** An entry of the server's seal hash list for a record (GET /chain/{seq}/seals). */
export interface SealHashEntry {
  bundleVersion: number;
  key: string;
  member: string;
  sealHash: string;
  version: number;
}

/** A new device's one-time key: the public half for the approval request (base64url, 1,600 bytes). */
export interface DeviceKey {
  handle: DeviceKeyHandle;
  publicKey: string;
}

/**
 * An item of a space's collection, to seal. Its owner is `space:<spaceId>`; the collection's newest
 * key held wraps the item key, and its version comes back as the item's `keyVersion`.
 */
export interface SealSpaceItemInput {
  spaceId: string;
  collectionId: string;
  /** hyphenated lower-case UUID */
  id: string;
  kind: string;
  revision: number;
  json: string;
}

/**
 * The fields of an item write that a signature covers (docs/crypto.md, "Signed item writes"): what
 * the server is sent, minus the signature. `ciphertext` and `itemKey` are base64url and absent on a
 * tombstone. To check a signature, `writer` and `writerKeyVersion` name who signed.
 */
export interface ItemWriteFields {
  owner: string;
  id: string;
  kind: string;
  revision: number;
  deleted: boolean;
  keyVersion: number;
  ciphertext?: string;
  itemKey?: string;
  /** The collection an item of a space is in; the signature covers it. None for a vault's item. */
  collectionId?: string;
  writer?: string;
  writerKeyVersion?: number;
}

/** What signing a write answers: the three members the server takes with the item. */
export interface ItemWriteSignature {
  writer: string;
  writerKeyVersion: number;
  /** base64url, 3,373 bytes */
  writeSignature: string;
}

/** An item of a space's collection, to open. `keyVersion` is the collection key's. */
export interface OpenSpaceItemInput {
  spaceId: string;
  collectionId: string;
  id: string;
  kind: string;
  revision: number;
  keyVersion: number;
  ciphertext: string;
  itemKey: string;
  /** See `CryptoPort`'s: false holds an item under a marked key; left out, it is taken as accepted. */
  accepted?: boolean;
}

/** A collection's name and its key sealed to its maker (base64url). */
export interface SealedCollection {
  name: string;
  sealedKey: string;
  /** The maker's sig1 signature over `sealedKey` (docs/crypto.md, "Signed key boxes"). */
  sealedKeySignature: string;
}

export interface NewSpaceInput {
  spaceId: string;
  collectionId: string;
  spaceName: string;
  collectionName: string;
}

export interface NewSpaceResult {
  name: string;
  sealedSpaceKey: string;
  /** The maker's sig1 signature over `sealedSpaceKey`. */
  sealedSpaceKeySignature: string;
  collection: SealedCollection;
}

/** A key sealed to a member and the signature of the account that sealed it (base64url). */
export interface SignedBox {
  sealed: string;
  signature: string;
}

/** What a key box signature is checked against (docs/crypto.md, "Signed key boxes"). */
export interface KeyBoxCheck {
  /** The sealer's public-key bundle; their account id and key version are its own. */
  sealerBundle: string;
  spaceId: string;
  /** The collection of a collection key's box; left out for the space key's. */
  collectionId?: string;
  /** The version of the key the box holds. */
  keyVersion: number;
  /** The account id the box is sealed to, as base64url of its 16 bytes. */
  recipientId: string;
  sealed: string;
  signature: string;
}

/** The names of a space's parts are encrypted under the space key of a key version. */
export interface NameAddress {
  spaceId: string;
  keyVersion: number;
  kind: NameKind;
  /** The id of the space, collection or group named. */
  id: string;
}

/** The space and the space key version a space's report data is sealed under. */
export interface SpaceReportAddress {
  spaceId: string;
  keyVersion: number;
}

/** What the server stores of the new keys of a rotation, and the fingerprint to show. */
export interface RotationStart {
  /** The key version the rotation installs: the account's plus one. */
  keyVersion: number;
  /** base64url */
  publicBundle: string;
  bundleSignature: string;
  sealedPrivateKeys: string;
  /** The old pair sealed under the new user key, at the old key version. */
  sealedPreviousPrivateKeys: string;
  /** 12 groups of 5 digits, joined by spaces */
  fingerprint: string;
}

/** An item sealed again under the new keys: a fresh item key, at the next revision. */
export interface ResealedItem {
  ciphertext: string;
  itemKey: string;
  /** The revision it is sealed at: the old one plus one. */
  revision: number;
  keyVersion: number;
  /** The account's signature of the write this makes, by the new keys (docs/crypto.md, "Rotating the root key"). */
  writer: string;
  writerKeyVersion: number;
  writeSignature: string;
}

/** A Send's sealed key and meta under the new keys. */
export interface ResealedSend {
  sealedKey: string;
  meta: string;
}

export interface ResealSendInput {
  id: string;
  /** `text` or `file` */
  kind: string;
  /** base64url */
  sealedKey: string;
  meta: string;
}

/** What a rotation's commit says: the new key version and fingerprint. */
export interface RotationCommit {
  keyVersion: number;
  fingerprint: string;
}

/** The root key's sealed-box contexts a rotation seals under. */
export type RotationBoxContext = 'account-recovery';

/**
 * Why an operation failed, and no more: a wrong password, a wrong key and a tampered byte all
 * look the same on purpose.
 *
 * - `invalid`: malformed input, a stale handle, or a key that did not open what it was given;
 * - `locked`: no account is unlocked;
 * - `unavailable`: the WebAssembly module or the worker could not start.
 */
export type CryptoErrorCode = 'invalid' | 'locked' | 'unavailable';

export class CryptoError extends Error {
  readonly code: CryptoErrorCode;

  constructor(code: CryptoErrorCode) {
    super(code);
    this.name = 'CryptoError';
    this.code = code;
  }
}

/** The page's view of the worker: `crypto` in index.ts. */
export interface CryptoApi {
  /** `Argon2id(password, salt, m, t, p)`. A `Uint8Array` is transferred and wiped. */
  masterKey(password: string | Uint8Array, kdf: KdfSettings): Promise<MasterKeyHandle>;
  opaqueRegisterStart(masterKey: MasterKeyHandle): Promise<OpaqueStart>;
  opaqueRegisterFinish(
    state: OpaqueStateHandle,
    masterKey: MasterKeyHandle,
    response: string,
  ): Promise<OpaqueRegisterFinished>;
  opaqueLoginStart(masterKey: MasterKeyHandle): Promise<OpaqueStart>;
  opaqueLoginFinish(
    state: OpaqueStateHandle,
    masterKey: MasterKeyHandle,
    response: string,
  ): Promise<OpaqueLoginFinished>;
  /** Makes the keys of a new account; consumes both handles. */
  newAccount(
    accountId: string,
    masterKey: MasterKeyHandle,
    exportKey: ExportKeyHandle,
  ): Promise<NewAccount>;
  /**
   * Wraps the open account's root key under a new master key and OPAQUE export key, for a change
   * of master password or sign-in address (docs/crypto.md, "Changing the master password and the
   * sign-in address"). Returns the wrap, base64url, 92 bytes. The root key, the key version and
   * the vault stay as they are. Consumes both handles on success.
   */
  rewrapRoot(masterKey: MasterKeyHandle, exportKey: ExportKeyHandle): Promise<string>;
  /**
   * Makes the keys of an account that has no password (single sign-on made it) and leaves the
   * vault open: `wrappedRootKey` is empty. Seal this device's copy of the root key next with
   * `deviceCopySeal`, since nothing else opens it here.
   */
  newSsoAccount(accountId: string): Promise<NewAccount>;
  /**
   * This browser's copy of the root key (docs/crypto.md, "The trusted-device copy of the root
   * key"): sealed in the worker under a non-extractable key that never leaves this browser. The
   * root key does not reach the page. Returns the blob (base64url) the server keeps.
   */
  deviceCopySeal(
    accountId: string,
    deviceId: string,
    keyVersion: number,
    tabId?: string,
  ): Promise<string>;
  /**
   * Opens this browser's copy into a root-key handle for `unlockWithRoot`. Refuses a copy made
   * for another account, device or key version, or by another browser.
   */
  deviceCopyOpen(
    accountId: string,
    deviceId: string,
    keyVersion: number,
    sealed: string,
    tabId?: string,
  ): Promise<ApprovedKeyHandle>;
  /** Forgets this browser's key: its copies stop opening. */
  deviceCopyReset(tabId?: string): Promise<void>;
  /**
   * With a `tabId`, the three `deviceCopy` operations above use that tab's own key instead of the
   * trusted-device key: the copy a reload of the tab opens the vault from. The key is made on the
   * first seal, is non-extractable, and goes when the tab's page has been silent for longer than a
   * reload takes (`purgeTabKeys`). `tabSeal` seals the session's tokens under the same key, bound
   * to the account and device. `data` and the result are base64url.
   */
  tabSeal(tabId: string, accountId: string, deviceId: string, data: string): Promise<string>;
  /** Opens what `tabSeal` sealed; refuses anything else, and anything once the tab's key is gone. */
  tabOpen(tabId: string, accountId: string, deviceId: string, sealed: string): Promise<string>;
  /** Opens the password wrap of the root key; consumes both handles. */
  unlock(
    accountId: string,
    wrappedRootKey: string,
    masterKey: MasterKeyHandle,
    exportKey: ExportKeyHandle,
    options?: UnlockOptions,
  ): Promise<void>;
  sealItem(input: SealItemInput): Promise<SealedItem>;
  /** Resolves with the item's JSON text. */
  openItem(input: OpenItemInput): Promise<string>;
  /**
   * An ES256 DPoP proof (RFC 9449) from a non-extractable key the worker keeps in IndexedDB.
   * `htu` may carry a query; it is dropped.
   */
  dpopProof(htm: string, htu: string, nonce?: string, accessToken?: string): Promise<string>;
  /** A TOTP enrolment: a fresh secret, or the URI for `secret` (base32) when given. */
  totpUri(secret?: string, options?: TotpOptions): Promise<TotpEnrolment>;

  // Sends (docs/crypto.md, "Sends"). The link key is the one key that leaves the worker, as
  // base64url text, because it belongs in the link's fragment.

  /** A new Send link key: 32 random bytes, base64url. */
  sendNewKey(): Promise<string>;
  /**
   * Seals a Send's payload under a key from the link key, and its meta under one from the
   * unlocked account's key (so a link holder can't open it), binding id and kind.
   */
  sealSend(input: SealSendInput): Promise<SealedSend>;
  /** A Send's payload JSON, opened with the link key. */
  openSendPayload(input: OpenSendPartInput): Promise<string>;
  /** The owner's name and notes of a Send, as JSON; needs the unlocked account. */
  openSendMeta(input: OpenSendMetaInput): Promise<string>;
  /** The `sealedKey` the server stores: the link key under the account's item-wrap key. */
  wrapSendKey(id: string, linkKey: string): Promise<string>;
  /** The link key of one of the account's own Sends, from its `sealedKey`. */
  unwrapSendKey(id: string, sealedKey: string): Promise<string>;
  /** The password proof the server checks: Argon2id bound to the Send, base64url. */
  sendProof(id: string, linkKey: string, password: string): Promise<string>;
  /** A file as the `KMA1` file a file Send stores. The bytes are transferred. */
  sealSendFile(linkKey: string, bytes: Uint8Array): Promise<Uint8Array>;
  /** The plaintext of a file Send's `KMA1` file. The bytes are transferred. */
  openSendFile(linkKey: string, file: Uint8Array): Promise<Uint8Array>;
  /** Wipes every key and handle in WebAssembly memory. The DPoP key stays. */
  lock(): Promise<void>;

  // Beyond the core contract:

  /** A public bundle's fingerprint (base64url in), as 12 groups of 5 digits. */
  fingerprint(publicBundle: string): Promise<string>;
  /** Whether the signature is the bundle's own `sig1` signature. */
  verifyBundle(publicBundle: string, bundleSignature: string): Promise<boolean>;
  /** The unlocked account's own fingerprint; needs `unlock` with `sealedPrivateKeys`. */
  ownFingerprint(): Promise<string>;
  /** The key version the account is unlocked at: authenticated by the wrap that opened it. */
  ownKeyVersion(): Promise<number>;
  /** Drops a handle that will not be used. */
  release(
    handle:
      | MasterKeyHandle
      | ExportKeyHandle
      | OpaqueStateHandle
      | EmergencyKeyHandle
      | DeviceKeyHandle
      | ApprovedKeyHandle,
  ): Promise<void>;

  // Sharing: the account's keys given to someone else. Binary values are base64url.

  /**
   * Seals the unlocked account's root key to a kx1 public key as a sealed box under
   * `device-approval`, with `aad` = account id ‖ approval request id (32 bytes); no other context
   * is sealed (an emergency contact's box is `sealEmergencyKey`).
   */
  sealRootKey(recipientKx1: string, context: RootKeyContext, aad: string): Promise<string>;
  /**
   * Seals the unlocked account's root key to an emergency contact (`emergency-access`, `aad` their
   * account id) from their public bundle: the worker checks the bundle's own signature and that it
   * names `granteeId` (a UUID) before it seals, so a key the page made up is never sealed to.
   */
  sealEmergencyKey(publicBundle: string, bundleSignature: string, granteeId: string): Promise<string>;
  /** The 134-byte confirmation statement, the unlocked account as the confirmer. */
  confirmationStatement(facts: ConfirmationFacts): Promise<string>;
  /** A sig1 signature over a confirmation statement of this account; context `confirm` only. */
  signStatement(statement: string, context: string): Promise<string>;
  /** Whether the signature is the confirmer's over exactly the statement these facts give. */
  verifyConfirmation(check: ConfirmationCheck): Promise<boolean>;
  /** Opens a root key sealed to this account for emergency access, behind a handle. */
  openEmergencyKey(sealed: string): Promise<EmergencyKeyHandle>;
  /** Opens one of the grantor's own items with an emergency key; resolves with its JSON. */
  openEmergencyItem(handle: EmergencyKeyHandle, input: OpenItemInput): Promise<string>;

  // Spaces: space and collection keys live in the worker; only boxes and ciphertexts cross.

  /** A new space: a space key and first collection key sealed to the maker, names under the key. */
  newSpace(input: NewSpaceInput): Promise<NewSpaceResult>;
  /**
   * Opens the space key sealed to me and keeps it for `spaceId` at `keyVersion`. `unsigned` makes the
   * key read-only: it then opens names and items only, and the worker seals and writes nothing under
   * it. It is for a box that carried no signature, and for one whose sealer is neither this account
   * nor a member a person compared in this browser; the page keeps which, for what it tells the person.
   */
  openSpace(input: { spaceId: string; keyVersion: number; sealed: string; unsigned?: boolean }): Promise<void>;
  /** Opens a collection key sealed to me and keeps it; `unsigned` as for `openSpace`. */
  openCollection(input: {
    spaceId: string;
    collectionId: string;
    keyVersion: number;
    sealed: string;
    unsigned?: boolean;
  }): Promise<void>;
  openName(input: NameAddress & { ciphertext: string }): Promise<string>;
  sealName(input: NameAddress & { name: string }): Promise<string>;
  /**
   * Seals the report settings of a space (docs/security-reports.md of kemlock-core, section 13.4):
   * `text` is the compact JSON, sealed as a `kem1` envelope under the `kemlock/v1/space-report` child
   * of the space key of `keyVersion`, bound to the space and that version. Resolves with the sealed
   * blob (`nonce || ciphertext || tag`, base64url). Like names, only the worker holds the key.
   */
  sealSpaceReport(input: SpaceReportAddress & { text: string }): Promise<string>;
  /** Opens what `sealSpaceReport` sealed, with the space key of the version the server names; resolves with the text. */
  openSpaceReport(input: SpaceReportAddress & { sealed: string }): Promise<string>;
  /** A new collection: its key sealed to me, and its name under the newest space key held. */
  newCollection(input: {
    spaceId: string;
    collectionId: string;
    name: string;
  }): Promise<SealedCollection>;
  /** The newest space key held, sealed to a member (bound to space, key version and member). */
  sealSpaceKeyTo(input: {
    spaceId: string;
    recipientKx1: string;
    recipientId: string;
  }): Promise<SignedBox>;
  /** The newest key held of a collection, sealed to a member (bound to space, collection, version). */
  sealCollectionKeyTo(input: {
    spaceId: string;
    collectionId: string;
    recipientKx1: string;
    recipientId: string;
  }): Promise<SignedBox>;
  /** Whether a key box signature is the sealer's over exactly this box, for this key and recipient. */
  verifyKeyBox(check: KeyBoxCheck): Promise<boolean>;
  /** Forgets the DPoP key (sign-out of this device). */
  dpopReset(): Promise<void>;

  // Device approval, the new device's side: it makes a one-time key, shows the phrase from the
  // public half, and opens the root key an approving device sealed to it.

  /** A one-time kx1 key pair for an approval request; the private half stays in the worker. */
  newDeviceKey(): Promise<DeviceKey>;
  /**
   * Opens the root key sealed to the one-time key under `device-approval`, with
   * `aad = accountId ‖ requestId`. Spends the one-time key, whether or not the box opens.
   */
  openApprovedKey(
    deviceKey: DeviceKeyHandle,
    accountId: string,
    requestId: string,
    sealed: string,
  ): Promise<ApprovedKeyHandle>;
  /**
   * Wraps the open account's root key under a passkey's PRF output and credential id
   * (docs/crypto.md, "The passkey PRF wrap of the root key"), for the server to keep.
   */
  prfWrapRoot(prfOutput: string, credentialId: string): Promise<PrfWrap>;
  /**
   * Opens a passkey's PRF wrap of the root key and keeps the root key in the worker; unlock with
   * `unlockWithRoot`. Refuses another PRF output, credential, account or key version.
   */
  prfOpenRoot(
    prfOutput: string,
    credentialId: string,
    accountId: string,
    keyVersion: number,
    wrapped: string,
  ): Promise<ApprovedKeyHandle>;
  /** Makes a 2-of-3 Recovery Kit for the open account; the root key never leaves the worker. */
  kitMake(): Promise<MadeKit>;
  /** Reads one piece however it was typed. */
  kitReadPiece(text: string): Promise<KitPieceRead>;
  /** Whether pieces are of one kit with none twice; fewer than the kit needs pass. */
  kitCheckPieces(pieces: string[]): Promise<{ problem?: KitProblem }>;
  /**
   * Opens a kit's wrap of the root key with enough pieces and keeps the root key in the worker;
   * unlock with `unlockWithRoot`. Refuses too few pieces, another kit, account or key version.
   */
  kitOpenRoot(
    pieces: string[],
    kitId: string,
    accountId: string,
    keyVersion: number,
    wrapped: string,
  ): Promise<ApprovedKeyHandle>;
  /** Opens the vault with an approved root key; consumes the handle. */
  unlockWithRoot(
    accountId: string,
    root: ApprovedKeyHandle,
    options?: UnlockOptions,
  ): Promise<void>;

  // Items of a space's collection: the item key is wrapped under the collection key.

  sealSpaceItem(input: SealSpaceItemInput): Promise<SealedItem>;
  /** Resolves with the item's JSON text. */
  openSpaceItem(input: OpenSpaceItemInput): Promise<string>;

  // The signed manifest (docs/crypto.md, "Signed manifest"): the worker signs and checks it, so the
  // page holds no signing key. Manifests and signatures are base64url.

  /**
   * A sig1 signature of the unlocked account over a manifest's exact bytes, context `manifest`.
   * Only bytes that parse as a manifest of the account's own vault or of a space are signed.
   */
  manifestSign(manifest: string): Promise<string>;
  /**
   * Whether the signature is the unlocked account's own over a manifest of its own vault. The key
   * is the account's own, never a bundle the server served, so it needs the sealed private keys
   * at unlock: without them it rejects with `locked` rather than answering false.
   */
  manifestVerifyOwn(manifest: string, signature: string): Promise<boolean>;
  /** Whether the signature is the signer's (the bundle's sig1 key) over a space's manifest. */
  manifestVerify(signerBundle: string, manifest: string, signature: string): Promise<boolean>;

  // Signed item writes (docs/crypto.md, "Signed item writes"): the worker signs a write as the
  // unlocked account and checks the signature of one, so the page holds no signing key.

  /**
   * Signs a write as the unlocked account at its key version. Only a write for the account's own
   * vault or a space is signed.
   */
  itemWriteSign(fields: ItemWriteFields): Promise<ItemWriteSignature>;
  /**
   * Whether the signature is the unlocked account's own over the write, which must name this
   * account as `writer`. The key is the account's own, never a bundle the server served: without
   * the sealed private keys it rejects with `locked` rather than answering false.
   */
  itemWriteVerifyOwn(fields: ItemWriteFields, signature: string): Promise<boolean>;
  /** Whether the signature is the signer's (the bundle's sig1 key) over the write. */
  itemWriteVerify(signerBundle: string, fields: ItemWriteFields, signature: string): Promise<boolean>;

  // The space chain: verified in the worker, which keeps the state. A space that has a chain opens
  // and seals keys only through it.

  /**
   * Verifies the chain the server served for a space against the anchor the page kept (and the
   * head this unlock already verified) and keeps its state. A chain that is refused resolves with
   * `{ok: false, reason, seq}`, not an error; the space is then "can't be checked".
   */
  verifySpaceChain(input: {
    spaceId: string;
    records: ChainRecord[];
    anchor?: ChainAnchor;
    knownChained?: boolean;
  }): Promise<ChainVerdict>;
  /**
   * A new space as a chain: the body of POST /kem/v1/spaces/{id}/chain, with a `create` record
   * signed by the unlocked account, both keys sealed to it and both names under the space key.
   * `at` is the time in Unix seconds. No key is kept: the space opens through its chain once the
   * record is appended and verified.
   */
  newChainedSpace(input: NewSpaceInput & { at: number }): Promise<ChainAppend>;
  /**
   * The records of one change to a chained space, from the verified state the worker holds for it
   * (first contact done), signed by the unlocked account. Resolves with `{ok: false, reason}` when
   * the chain's rules refuse the change, and with no records when there is nothing to do.
   */
  buildChainRecords(input: {
    spaceId: string;
    /** The time in Unix seconds. */
    at: number;
    change: ChainChange;
  }): Promise<ChainBuilt>;
  /**
   * Replaces the keys the chain marks (a removal or an ungrant marked them): a `keys` record, and
   * the items of the replaced collections sealed again under their new key versions (`writes`),
   * each signed as any write of a space's item is (`writer`, `writerKeyVersion`, `writeSignature`,
   * the collection bound), with those the account can't re-write named `held`. No records when
   * nothing can be replaced.
   */
  buildKeyReplacement(input: {
    spaceId: string;
    at: number;
    replacement: ChainReplacement;
  }): Promise<ChainBuilt>;
  /**
   * Seals again the items still under an older key version than their collection's current one
   * (a replacement that stopped halfway, or items it held), as the next revision under the
   * current version, each signed like a key replacement's. `held` names those this unlock can't
   * seal again (it no longer holds their old key, or can't edit them). No record is made.
   */
  buildReseal(input: { spaceId: string; items: ChainReplacement['items'] }): Promise<ChainBuilt>;
  /**
   * Seals a text this browser keeps for the unlocked account (base64url out), bound to `label`:
   * what sits in IndexedDB can't be read or written by anyone but this account's unlocked worker.
   */
  sealLocal(label: string, text: string): Promise<string>;
  /** Opens what `sealLocal` sealed under the same label and account; anything else is `invalid`. */
  openLocal(label: string, sealed: string): Promise<string>;
  /** The view of the chain this unlock verified, or null when it hasn't verified one. */
  spaceChainView(spaceId: string): Promise<ChainView | null>;
  /** The person compared the fingerprint first contact asked for and it matched. */
  acceptFirstContact(spaceId: string): Promise<void>;
  /**
   * Forgets the verified chain of a space and its keys, after the person accepted the shorter chain
   * of a restored server: what is read next waits for first contact again.
   */
  forgetSpaceChain(spaceId: string): Promise<void>;
  /**
   * Opens the space key ("space") or a collection key ("collection:<uuid>") of a chained space at
   * the chain's current version. servedVersion and sealed are what the server served; list is the
   * seal hash list of the record that committed the seal, when the chain says it is needed.
   */
  openChainKey(input: {
    spaceId: string;
    key: string;
    servedVersion: number;
    sealed: string;
    list?: SealHashEntry[];
  }): Promise<void>;

  // Rotating the root key (docs/crypto.md, "Rotating the root key"): a new root key and key pair
  // held in the worker, and each piece asked for in turn. Nothing but wraps and boxes leaves it.

  /** Starts a rotation of the unlocked account (opened with its private keys). */
  rotationStart(): Promise<RotationStart>;
  /** Moves an item of the account's own vault to the new keys: a fresh item key, revision + 1. */
  rotationResealItem(input: OpenItemInput): Promise<ResealedItem>;
  /** The signature of the account's own manifest under the key the pending rotation brings. */
  rotationSignManifest(manifest: string): Promise<string>;
  /** Moves a Send's sealed key and meta to the new keys. */
  rotationResealSend(input: ResealSendInput): Promise<ResealedSend>;
  /** The new root key under a fresh sign-in's master key and export key; consumes both handles. */
  rotationWrapPassword(masterKey: MasterKeyHandle, exportKey: ExportKeyHandle): Promise<string>;
  /** The new root key under a v2 (2SKD) password key, secret key and export key; consumes passwordKey and exportKey. */
  rotationWrapPasswordV2(
    passwordKey: MasterKeyHandle,
    secretKey: SecretKeyHandle,
    exportKey: ExportKeyHandle,
  ): Promise<string>;
  /** The new root key under a passkey's PRF output and credential id, at the new key version. */
  rotationPrfWrap(prfOutput: string, credentialId: string): Promise<PrfWrap>;
  /** A new Recovery Kit for the new root key. */
  rotationKitMake(): Promise<MadeKit>;
  /**
   * This browser's copy of the new root key (docs/crypto.md, "The trusted-device copy of the root
   * key"), at the new key version. The root key does not reach the page.
   */
  rotationDeviceCopySeal(
    accountId: string,
    deviceId: string,
    keyVersion: number,
    tabId?: string,
  ): Promise<string>;
  /** Seals the new root key to a kx1 public key under `account-recovery`. */
  rotationSealRootKey(
    recipientKx1: string,
    context: RotationBoxContext,
    aad: string,
  ): Promise<string>;
  /**
   * Seals the new root key to an emergency contact under `emergency-access`, verifying the
   * contact's bundle self-signature, grantee id match, and `granteeId !== accountId`.
   */
  rotationSealEmergencyKey(
    publicBundle: string,
    bundleSignature: string,
    granteeId: string,
  ): Promise<string>;
  /** Makes the new keys the account's. */
  rotationCommit(): Promise<RotationCommit>;
  /**
   * Moves a value this browser keeps for the account (`sealLocal`) to the new keys, for the same
   * label. Rejects a value that does not open under the keys in use now.
   */
  rotationResealLocal(label: string, sealed: string): Promise<string>;
  /** Forgets a rotation that was started and not committed. */
  rotationAbort(): Promise<void>;

  // Two-Secret Key Derivation (2SKD, `sk1` + `v2` wrap/OPAQUE).
  secretKeyGenerate(): Promise<GeneratedSecretKey>;
  secretKeyCheck(text: string): Promise<{ problem?: SecretKeyProblem }>;
  secretKeyImport(text: string): Promise<SecretKeyHandle>;
  derive2skdAuthSecret(
    passwordKey: MasterKeyHandle,
    secretKey: SecretKeyHandle,
    salt: string,
  ): Promise<MasterKeyHandle>;
  newAccountV2(
    accountId: string,
    passwordKey: MasterKeyHandle,
    secretKey: SecretKeyHandle,
    exportKey: ExportKeyHandle,
  ): Promise<NewAccount>;
  rewrapRootV2(
    passwordKey: MasterKeyHandle,
    secretKey: SecretKeyHandle,
    exportKey: ExportKeyHandle,
  ): Promise<string>;
  unlockV2(
    accountId: string,
    wrappedRootKey: string,
    passwordKey: MasterKeyHandle,
    secretKey: SecretKeyHandle,
    exportKey: ExportKeyHandle,
    options?: UnlockOptions,
  ): Promise<void>;
}

/** Every operation the worker answers, with its arguments and result. */
export interface Ops {
  masterKey: { args: [password: string | Uint8Array, kdf: KdfSettings]; result: MasterKeyHandle };
  secretKeyGenerate: { args: []; result: GeneratedSecretKey };
  secretKeyCheck: { args: [text: string]; result: { problem?: SecretKeyProblem } };
  secretKeyImport: { args: [text: string]; result: SecretKeyHandle };
  derive2skdAuthSecret: {
    args: [passwordKey: MasterKeyHandle, secretKey: SecretKeyHandle, salt: string];
    result: MasterKeyHandle;
  };
  newAccountV2: {
    args: [
      accountId: string,
      passwordKey: MasterKeyHandle,
      secretKey: SecretKeyHandle,
      exportKey: ExportKeyHandle,
    ];
    result: NewAccount;
  };
  rewrapRootV2: {
    args: [passwordKey: MasterKeyHandle, secretKey: SecretKeyHandle, exportKey: ExportKeyHandle];
    result: string;
  };
  unlockV2: {
    args: [
      accountId: string,
      wrappedRootKey: string,
      passwordKey: MasterKeyHandle,
      secretKey: SecretKeyHandle,
      exportKey: ExportKeyHandle,
      options?: UnlockOptions,
    ];
    result: void;
  };
  opaqueRegisterStart: { args: [masterKey: MasterKeyHandle]; result: OpaqueStart };
  opaqueRegisterFinish: {
    args: [state: OpaqueStateHandle, masterKey: MasterKeyHandle, response: string];
    result: OpaqueRegisterFinished;
  };
  opaqueLoginStart: { args: [masterKey: MasterKeyHandle]; result: OpaqueStart };
  opaqueLoginFinish: {
    args: [state: OpaqueStateHandle, masterKey: MasterKeyHandle, response: string];
    result: OpaqueLoginFinished;
  };
  newAccount: {
    args: [accountId: string, masterKey: MasterKeyHandle, exportKey: ExportKeyHandle];
    result: NewAccount;
  };
  rewrapRoot: { args: [masterKey: MasterKeyHandle, exportKey: ExportKeyHandle]; result: string };
  unlock: {
    args: [
      accountId: string,
      wrappedRootKey: string,
      masterKey: MasterKeyHandle,
      exportKey: ExportKeyHandle,
      options?: UnlockOptions,
    ];
    result: void;
  };
  sealItem: { args: [input: SealItemInput]; result: SealedItem };
  openItem: { args: [input: OpenItemInput]; result: string };
  dpopProof: {
    args: [htm: string, htu: string, nonce?: string, accessToken?: string];
    result: string;
  };
  totpUri: { args: [secret?: string, options?: TotpOptions]; result: TotpEnrolment };
  sendNewKey: { args: []; result: string };
  sealSend: { args: [input: SealSendInput]; result: SealedSend };
  openSendPayload: { args: [input: OpenSendPartInput]; result: string };
  openSendMeta: { args: [input: OpenSendMetaInput]; result: string };
  wrapSendKey: { args: [id: string, linkKey: string]; result: string };
  unwrapSendKey: { args: [id: string, sealedKey: string]; result: string };
  sendProof: { args: [id: string, linkKey: string, password: string]; result: string };
  sealSendFile: { args: [linkKey: string, bytes: Uint8Array]; result: Uint8Array };
  openSendFile: { args: [linkKey: string, file: Uint8Array]; result: Uint8Array };
  lock: { args: []; result: void };
  fingerprint: { args: [publicBundle: string]; result: string };
  verifyBundle: { args: [publicBundle: string, bundleSignature: string]; result: boolean };
  ownFingerprint: { args: []; result: string };
  ownKeyVersion: { args: []; result: number };
  release: { args: [handle: number]; result: void };
  dpopReset: { args: []; result: void };
  sealEmergencyKey: {
    args: [publicBundle: string, bundleSignature: string, granteeId: string];
    result: string;
  };
  sealRootKey: {
    args: [recipientKx1: string, context: RootKeyContext, aad: string];
    result: string;
  };
  confirmationStatement: { args: [facts: ConfirmationFacts]; result: string };
  signStatement: { args: [statement: string, context: string]; result: string };
  verifyConfirmation: { args: [check: ConfirmationCheck]; result: boolean };
  openEmergencyKey: { args: [sealed: string]; result: EmergencyKeyHandle };
  openEmergencyItem: {
    args: [handle: EmergencyKeyHandle, input: OpenItemInput];
    result: string;
  };
  newSpace: { args: [input: NewSpaceInput]; result: NewSpaceResult };
  openSpace: {
    args: [input: { spaceId: string; keyVersion: number; sealed: string; unsigned?: boolean }];
    result: void;
  };
  openCollection: {
    args: [
      input: { spaceId: string; collectionId: string; keyVersion: number; sealed: string; unsigned?: boolean },
    ];
    result: void;
  };
  openName: { args: [input: NameAddress & { ciphertext: string }]; result: string };
  sealName: { args: [input: NameAddress & { name: string }]; result: string };
  sealSpaceReport: { args: [input: SpaceReportAddress & { text: string }]; result: string };
  openSpaceReport: { args: [input: SpaceReportAddress & { sealed: string }]; result: string };
  newCollection: {
    args: [input: { spaceId: string; collectionId: string; name: string }];
    result: SealedCollection;
  };
  sealSpaceKeyTo: {
    args: [input: { spaceId: string; recipientKx1: string; recipientId: string }];
    result: SignedBox;
  };
  sealCollectionKeyTo: {
    args: [
      input: { spaceId: string; collectionId: string; recipientKx1: string; recipientId: string },
    ];
    result: SignedBox;
  };
  verifyKeyBox: { args: [check: KeyBoxCheck]; result: boolean };
  newDeviceKey: { args: []; result: DeviceKey };
  openApprovedKey: {
    args: [deviceKey: DeviceKeyHandle, accountId: string, requestId: string, sealed: string];
    result: ApprovedKeyHandle;
  };
  prfWrapRoot: { args: [prfOutput: string, credentialId: string]; result: PrfWrap };
  prfOpenRoot: {
    args: [
      prfOutput: string,
      credentialId: string,
      accountId: string,
      keyVersion: number,
      wrapped: string,
    ];
    result: ApprovedKeyHandle;
  };
  kitMake: { args: []; result: MadeKit };
  kitReadPiece: { args: [text: string]; result: KitPieceRead };
  kitCheckPieces: { args: [pieces: string[]]; result: { problem?: KitProblem } };
  kitOpenRoot: {
    args: [pieces: string[], kitId: string, accountId: string, keyVersion: number, wrapped: string];
    result: ApprovedKeyHandle;
  };
  newSsoAccount: { args: [accountId: string]; result: NewAccount };
  deviceCopySeal: {
    args: [accountId: string, deviceId: string, keyVersion: number, tabId?: string];
    result: string;
  };
  deviceCopyOpen: {
    args: [accountId: string, deviceId: string, keyVersion: number, sealed: string, tabId?: string];
    result: ApprovedKeyHandle;
  };
  deviceCopyReset: { args: [tabId?: string]; result: void };
  tabSeal: {
    args: [tabId: string, accountId: string, deviceId: string, data: string];
    result: string;
  };
  tabOpen: {
    args: [tabId: string, accountId: string, deviceId: string, sealed: string];
    result: string;
  };
  unlockWithRoot: {
    args: [accountId: string, root: ApprovedKeyHandle, options?: UnlockOptions];
    result: void;
  };
  sealSpaceItem: { args: [input: SealSpaceItemInput]; result: SealedItem };
  openSpaceItem: { args: [input: OpenSpaceItemInput]; result: string };
  manifestSign: { args: [manifest: string]; result: string };
  manifestVerifyOwn: { args: [manifest: string, signature: string]; result: boolean };
  manifestVerify: {
    args: [signerBundle: string, manifest: string, signature: string];
    result: boolean;
  };
  itemWriteSign: { args: [fields: ItemWriteFields]; result: ItemWriteSignature };
  itemWriteVerifyOwn: { args: [fields: ItemWriteFields, signature: string]; result: boolean };
  itemWriteVerify: {
    args: [signerBundle: string, fields: ItemWriteFields, signature: string];
    result: boolean;
  };
  // The space chain.
  verifySpaceChain: {
    args: [input: { spaceId: string; records: ChainRecord[]; anchor?: ChainAnchor; knownChained?: boolean }];
    result: ChainVerdict;
  };
  newChainedSpace: { args: [input: NewSpaceInput & { at: number }]; result: ChainAppend };
  buildChainRecords: {
    args: [input: { spaceId: string; at: number; change: ChainChange }];
    result: ChainBuilt;
  };
  buildKeyReplacement: {
    args: [input: { spaceId: string; at: number; replacement: ChainReplacement }];
    result: ChainBuilt;
  };
  buildReseal: {
    args: [input: { spaceId: string; items: ChainReplacement['items'] }];
    result: ChainBuilt;
  };
  sealLocal: { args: [label: string, text: string]; result: string };
  openLocal: { args: [label: string, sealed: string]; result: string };
  spaceChainView: { args: [spaceId: string]; result: ChainView | null };
  acceptFirstContact: { args: [spaceId: string]; result: void };
  forgetSpaceChain: { args: [spaceId: string]; result: void };
  openChainKey: {
    args: [
      input: {
        spaceId: string;
        key: string;
        servedVersion: number;
        sealed: string;
        list?: SealHashEntry[];
      },
    ];
    result: void;
  };
  rotationStart: { args: []; result: RotationStart };
  rotationResealItem: { args: [input: OpenItemInput]; result: ResealedItem };
  rotationSignManifest: { args: [manifest: string]; result: string };
  rotationResealSend: { args: [input: ResealSendInput]; result: ResealedSend };
  rotationWrapPassword: {
    args: [masterKey: MasterKeyHandle, exportKey: ExportKeyHandle];
    result: string;
  };
  rotationWrapPasswordV2: {
    args: [passwordKey: MasterKeyHandle, secretKey: SecretKeyHandle, exportKey: ExportKeyHandle];
    result: string;
  };
  rotationPrfWrap: { args: [prfOutput: string, credentialId: string]; result: PrfWrap };
  rotationKitMake: { args: []; result: MadeKit };
  rotationDeviceCopySeal: {
    args: [accountId: string, deviceId: string, keyVersion: number, tabId?: string];
    result: string;
  };
  rotationSealRootKey: {
    args: [recipientKx1: string, context: RotationBoxContext, aad: string];
    result: string;
  };
  rotationSealEmergencyKey: {
    args: [publicBundle: string, bundleSignature: string, granteeId: string];
    result: string;
  };
  rotationCommit: { args: []; result: RotationCommit };
  rotationResealLocal: { args: [label: string, sealed: string]; result: string };
  rotationAbort: { args: []; result: void };
}

export type OpName = keyof Ops;

export interface WorkerRequest<Op extends OpName = OpName> {
  id: number;
  op: Op;
  args: Ops[Op]['args'];
}

export type WorkerResponse =
  | { id: number; ok: true; result: unknown }
  | { id: number; ok: false; code: CryptoErrorCode };
