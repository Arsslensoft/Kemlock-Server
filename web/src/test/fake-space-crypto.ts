// Deterministic stand-ins for the sharing and space crypto: no cryptography, the same shapes and
// the same failure points (a name opens only under the id, kind and key version it was sealed
// with; a sealed key says who it is for), so the account screens' logic is tested without
// WebAssembly.
import type {
  ChainBuilt,
  ChainChange,
  ChainPolicies,
  ChainReplacement,
  ChainView,
  ChainWrite,
} from '@/crypto/types';
import { decodeB64, encodeB64, fromUtf8, utf8 } from '@/lib/b64url';
import type { SharingCrypto } from '@/sharing/crypto';
import type { SpaceCrypto } from '@/spaces/crypto';
import { writeSignatureText } from './fake-crypto';

export interface FakeSharing extends SharingCrypto {
  calls: string[];
}

export function fakeSharingCrypto(): FakeSharing {
  const calls: string[] = [];
  return {
    available: true,
    calls,
    async sealRootKey(recipientKx1, context, aad) {
      calls.push(`sealRootKey:${context}`);
      return utf8(`root>${context}>${recipientKx1.length}>${aad.length}`);
    },
    async sealEmergencyKey(bundle, _signature, granteeId) {
      calls.push('sealEmergencyKey');
      return utf8(`root>emergency-access>${granteeId}>${bundle.length}`);
    },
    async wrapForThisDevice({ keyVersion }) {
      calls.push('wrapForThisDevice');
      return utf8(`wrapped>${keyVersion}`);
    },
    async signStatement(statement, context) {
      calls.push(`sign:${context}`);
      return utf8(`sig>${context}>${fromUtf8(statement)}`);
    },
    canWrapForThisDevice: true,
  };
}

/** A space's rules as they start: every one off. */
export const NO_RULES: ChainPolicies = {
  accountRecovery: false,
  alwaysShowEmail: false,
  centralOwnership: false,
  disableExport: false,
  disableSend: false,
  duplicateMatching: false,
  masterPassword: {
    enforceOnLogin: false,
    minComplexity: 0,
    minLength: 0,
    requireLower: false,
    requireNumbers: false,
    requireSpecial: false,
    requireUpper: false,
  },
  noCardItems: false,
  noPasskeyUse: false,
  noPinUnlock: false,
  requireSso: false,
  sessionTimeout: { action: 'none', minutes: 0 },
  singleSpace: false,
  twoStep: false,
};

/** What the worker answers for a space the server serves no chain for. */
export const NO_CHAIN: ChainView = {
  ok: true,
  chained: false,
  epoch: 0,
  links: [],
  trusted: true,
  members: [],
  space: { keyVersion: 0, marked: false, nameHash: '', nameVersion: 0 },
  collections: [],
  groups: [],
  grants: [],
  keys: [],
  policies: NO_RULES,
};

export interface FakeSpaces extends SpaceCrypto {
  calls: string[];
  /**
   * What `verifySpaceChain` answers: a space with no chain unless a test sets it (a refusal, or a
   * verified view). A view that is chained is then what `spaceChainView` gives, until `lock`.
   */
  chain: ChainView | { ok: false; reason: string; seq: number | null };
  /** What `ownFingerprint` answers: set it to the fingerprint of the test's own bundle. */
  ownFingerprintText: string;
  /** The bundle of the account this fake seals as: what its key box signatures name. */
  ownBundle: Uint8Array;
  /** The key version the fake seals every key at (the real worker seals at the newest it holds). */
  keyVersion: number;
  /** The account the fake signs the items it seals again as (key version 1). */
  writer: string;
  /** What `buildChainRecords` answers instead of the default one record per change, when set. */
  built: ChainBuilt | null;
  /** The changes `buildChainRecords` was asked for, in order. */
  changes: ChainChange[];
  /** What `buildKeyReplacement` answers instead of a keys record and every item sealed again. */
  replaced: ChainBuilt | null;
  /** What `buildKeyReplacement` was given, in order. */
  replacements: ChainReplacement[];
  /** What `buildReseal` answers instead of every item sealed again. */
  resealed: ChainBuilt | null;
  /** The items `buildReseal` was given, a list for each call. */
  resealings: ChainReplacement['items'][];
}

/**
 * The signature this fake gives a key box: it names the sealer's bundle, the key and version and the
 * recipient and box, so it verifies only for exactly them (the real one is the sealer's sig1
 * signature over the same things).
 */
export function fakeBoxSignature(facts: {
  sealerBundle: Uint8Array;
  spaceId: string;
  collectionId?: string;
  keyVersion: number;
  recipientId: Uint8Array;
  sealed: Uint8Array;
}): Uint8Array {
  return utf8(
    JSON.stringify([
      'key-box',
      encodeB64(facts.sealerBundle),
      facts.spaceId,
      facts.collectionId ?? '',
      facts.keyVersion,
      encodeB64(facts.recipientId),
      encodeB64(facts.sealed),
    ]),
  );
}

function utf8Text(text: string): string {
  return encodeB64(utf8(text));
}

function nameBytes(spaceId: string, keyVersion: number, kind: string, id: string, name: string) {
  return utf8(JSON.stringify([spaceId, keyVersion, kind, id, name]));
}

/**
 * An item sealed again as the next revision under the next key version, signed as the worker signs
 * it: by `writer`, with the collection bound (the same fake signature `itemWriteSign` gives, over
 * the same fields).
 */
function rewritten(writer: string, spaceId: string, item: ChainReplacement['items'][number]): ChainWrite {
  const fields = {
    owner: `space:${spaceId}`,
    id: item.id,
    kind: item.kind,
    revision: item.revision + 1,
    deleted: false,
    keyVersion: item.keyVersion + 1,
    ciphertext: utf8Text(`again:${item.id}`),
    itemKey: utf8Text(`wrapped:${item.id}`),
    collectionId: item.collection,
  };
  return {
    collection: item.collection,
    expectedRevision: item.revision,
    item: {
      ...fields,
      format: 'kem1' as const,
      deleted: false as const,
      writer,
      writerKeyVersion: 1,
      writeSignature: encodeB64(utf8(writeSignatureText(writer, 1, fields))),
    },
  };
}

export function fakeSpaceCrypto(): FakeSpaces {
  const base = fakeSharingCrypto();
  const calls = base.calls;
  let held: ChainView | null = null;
  const fake: FakeSpaces = {
    ...base,
    ownFingerprintText: '',
    ownBundle: utf8('own-bundle'),
    keyVersion: 1,
    writer: '00000000-0000-4000-8000-0000000000a1',
    chain: NO_CHAIN,
    built: null,
    changes: [],
    replaced: null,
    replacements: [],
    resealed: null,
    resealings: [],
    async buildReseal({ spaceId, items }) {
      fake.resealings.push(items);
      calls.push('buildReseal');
      if (fake.resealed) return fake.resealed;
      return {
        ok: true,
        records: [],
        seals: [],
        names: [],
        writes: items.map((item) => rewritten(fake.writer, spaceId, item)),
      };
    },
    async buildKeyReplacement({ spaceId, replacement }) {
      fake.replacements.push(replacement);
      calls.push('buildKeyReplacement');
      if (fake.replaced) return fake.replaced;
      // A keys record, and every item given sealed again as the next revision, one version up.
      return {
        ok: true,
        records: [{ entry: utf8Text('keys-record'), signature: utf8Text('signature') }],
        seals: [],
        names: [],
        rotated: [...new Set(replacement.items.map((item) => `collection:${item.collection}`))],
        writes: replacement.items.map((item) => rewritten(fake.writer, spaceId, item)),
      };
    },
    async newChainedSpace({ spaceId, collectionId, spaceName, collectionName, at }) {
      calls.push(`newChainedSpace:${at}`);
      return {
        ok: true,
        records: [{ entry: utf8Text('create-record'), signature: utf8Text('create-signature') }],
        seals: [
          { box: utf8Text(`collection-key:${collectionId}`), key: `collection:${collectionId}`, member: 'me', seq: 0, version: 1 },
          { box: utf8Text(`space-key:${spaceId}`), key: 'space', member: 'me', seq: 0, version: 1 },
        ],
        names: [
          { name: encodeB64(nameBytes(spaceId, 1, 'collection', collectionId, collectionName)), seq: 0, target: `collection:${collectionId}` },
          { name: encodeB64(nameBytes(spaceId, 1, 'space', spaceId, spaceName)), seq: 0, target: 'space' },
        ],
      };
    },
    async buildChainRecords({ change }) {
      fake.changes.push(change);
      calls.push(`buildChainRecords:${change.action}`);
      if (fake.built) return fake.built;
      // One record for the change; a seal with nothing to share makes none.
      return {
        ok: true,
        records:
          change.action === 'seal'
            ? []
            : [{ entry: utf8Text(JSON.stringify(change)), signature: utf8Text('signature') }],
        seals: [],
        names: [],
      };
    },
    async verifySpaceChain({ spaceId, knownChained }) {
      calls.push(`verifySpaceChain:${spaceId}`);
      if (knownChained && fake.chain.ok && !fake.chain.chained) {
        held = null;
        return { ok: false, reason: 'rolled back', seq: null };
      }
      held = fake.chain.ok && fake.chain.chained ? fake.chain : null;
      return fake.chain;
    },
    async spaceChainView() {
      return held;
    },
    async sealLocal(label, text) {
      return encodeB64(utf8(JSON.stringify([label, text])));
    },
    async openLocal(label, sealed) {
      const [kept, text] = JSON.parse(fromUtf8(decodeB64(sealed))) as [string, string];
      if (kept !== label) throw new Error('invalid');
      return text;
    },
    async acceptFirstContact(spaceId) {
      calls.push(`acceptFirstContact:${spaceId}`);
      if (held) held = { ...held, trusted: true };
    },
    async forgetSpaceChain(spaceId) {
      calls.push(`forgetSpaceChain:${spaceId}`);
      held = null;
    },
    async openChainKey({ key, servedVersion }) {
      calls.push(`openChainKey:${key}:${servedVersion}`);
    },
    async newSpace({ spaceId, collectionId, spaceName, collectionName }) {
      calls.push('newSpace');
      return {
        name: nameBytes(spaceId, 1, 'space', spaceId, spaceName),
        sealedSpaceKey: utf8(`space-key:${spaceId}`),
        sealedSpaceKeySignature: utf8(`space-key-signature:${spaceId}`),
        collection: {
          name: nameBytes(spaceId, 1, 'collection', collectionId, collectionName),
          sealedKey: utf8(`collection-key:${collectionId}`),
          sealedKeySignature: utf8(`collection-key-signature:${collectionId}`),
        },
      };
    },
    async openSpace({ spaceId, unsigned }) {
      calls.push(unsigned ? `openSpace:${spaceId}:unsigned` : `openSpace:${spaceId}`);
    },
    async openCollection({ collectionId, unsigned }) {
      calls.push(unsigned ? `openCollection:${collectionId}:unsigned` : `openCollection:${collectionId}`);
    },
    async openName({ spaceId, keyVersion, kind, id, ciphertext }) {
      const [s, v, k, i, name] = JSON.parse(fromUtf8(ciphertext)) as [
        string,
        number,
        string,
        string,
        string,
      ];
      if (s !== spaceId || v !== keyVersion || k !== kind || i !== id) {
        throw new Error('the name does not open under these details');
      }
      return name;
    },
    async sealName({ spaceId, keyVersion, kind, id, name }) {
      return nameBytes(spaceId, keyVersion, kind, id, name);
    },
    // The report data opens only under the space and key version it was sealed with, as the real
    // envelope's additional data binds it; the key itself is not modelled.
    async sealSpaceReport({ spaceId, keyVersion, text }) {
      return utf8(JSON.stringify(['space-report', spaceId, keyVersion, text]));
    },
    async openSpaceReport({ spaceId, keyVersion, sealed }) {
      const [kind, s, v, text] = JSON.parse(fromUtf8(sealed)) as [string, string, number, string];
      if (kind !== 'space-report' || s !== spaceId || v !== keyVersion) {
        throw new Error('the report data does not open under these details');
      }
      return text;
    },
    async newCollection({ spaceId, collectionId, name }) {
      calls.push(`newCollection:${collectionId}`);
      return {
        name: nameBytes(spaceId, 1, 'collection', collectionId, name),
        sealedKey: utf8(`collection-key:${collectionId}`),
        sealedKeySignature: utf8(`collection-key-signature:${collectionId}`),
      };
    },
    async sealSpaceKeyTo({ spaceId, recipientId }) {
      calls.push(`sealSpaceKeyTo:${recipientId.length}`);
      const sealed = utf8(`space-key-for:${spaceId}`);
      const signature = fakeBoxSignature({
        sealerBundle: fake.ownBundle,
        spaceId,
        keyVersion: fake.keyVersion,
        recipientId,
        sealed,
      });
      return { sealed, signature };
    },
    async sealCollectionKeyTo({ spaceId, collectionId, recipientId }) {
      calls.push(`sealCollectionKeyTo:${collectionId}`);
      const sealed = utf8(`collection-key-for:${collectionId}`);
      const signature = fakeBoxSignature({
        sealerBundle: fake.ownBundle,
        spaceId,
        collectionId,
        keyVersion: fake.keyVersion,
        recipientId,
        sealed,
      });
      return { sealed, signature };
    },
    async verifyKeyBox({ signature, ...facts }) {
      calls.push(`verifyKeyBox:${facts.collectionId ?? 'space'}`);
      return fromUtf8(signature) === fromUtf8(fakeBoxSignature({ ...facts }));
    },
    async confirmationStatement({ space, member, memberKeyVersion }) {
      calls.push('confirmationStatement');
      return utf8(JSON.stringify(['confirm', space, member, memberKeyVersion]));
    },
    async verifyBundle(_bundle, signature) {
      calls.push('verifyBundle');
      return fromUtf8(signature) !== 'bad-bundle-signature';
    },
    async ownFingerprint() {
      return fake.ownFingerprintText;
    },
    async verifyConfirmation({ space, member, memberKeyVersion, statement, signature, context }) {
      calls.push('verifyConfirmation');
      const expectedContext = context ?? 'confirm';
      // Like the worker: the statement must be the one these facts give, and the signature theirs
      // under the requested signing context.
      return (
        fromUtf8(statement) === JSON.stringify(['confirm', space, member, memberKeyVersion]) &&
        fromUtf8(signature) === `sig>${expectedContext}>${fromUtf8(statement)}`
      );
    },
  };
  return fake;
}
