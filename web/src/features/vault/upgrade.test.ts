// A vault as today's released app left it: every item unsigned, and the app's signed list naming
// each one (kemlock-core cb0881ca signs it after every run that wrote). It opens whole before and
// after a signed edit on the web and a later unsigned one from the app, in the account's own vault
// and in a space, by one rule: an unsigned revision that the verified list names exactly is taken
// in (docs/crypto.md, "What each party checks"). What no list names is held.
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { ManifestDto, PutManifestBody } from '@/api/manifests';
import type { ItemDto } from '@/api/types';
import { decodeB64, encodeB64, fromUtf8, utf8 } from '@/lib/b64url';
import { ciphertextHash, decodeManifest, encodeManifest } from '@/manifest/format';
import { createManifestKeeper } from '@/manifest/keeper';
import { memoryRecordStore } from '@/manifest/records';
import { trackedApi } from '@/manifest/tracked';
import { crypto, resetFakeCrypto } from '@/test/fake-crypto';
import { type VaultDeps, VaultStore, syncVault } from './vault';

const ACCOUNT = '99999999-9999-4999-8999-999999999999';
const SPACE_ID = '33333333-3333-4333-8333-333333333333';
const COLLECTION = '44444444-4444-4444-8444-444444444444';
const A = '11111111-1111-4111-8111-111111111111';
const B = '22222222-2222-4222-8222-222222222222';

const manifestCrypto = {
  manifestSign: vi.fn(async (manifest: Uint8Array) => utf8(`sig:${ACCOUNT}:${encodeB64(manifest)}`)),
  manifestVerifyOwn: vi.fn(
    async (manifest: Uint8Array, signature: Uint8Array) =>
      fromUtf8(signature) === `sig:${ACCOUNT}:${encodeB64(manifest)}`,
  ),
  manifestVerify: vi.fn(
    async (bundle: Uint8Array, manifest: Uint8Array, signature: Uint8Array) =>
      fromUtf8(signature) === `sig:${fromUtf8(bundle)}:${encodeB64(manifest)}`,
  ),
};

beforeEach(async () => {
  resetFakeCrypto();
  await crypto.unlock(ACCOUNT, utf8(`wrapped:${ACCOUNT}`), new Uint8Array(), new Uint8Array());
});

function server(owner: string) {
  const items = new Map<string, ItemDto>();
  let list: ManifestDto | null = null;
  const manifests = {
    get: async (asked: string) => (asked === owner ? list : null),
    put: async (asked: string, body: PutManifestBody): Promise<ManifestDto> => {
      const counter = decodeManifest(decodeB64(body.manifest))?.counter ?? 0;
      list = { owner: asked, counter, ...body, signer: ACCOUNT, storedAt: '' };
      return list;
    },
  };

  /** The app writes without a signature. */
  async function write(id: string, revision: number, name: string): Promise<ItemDto> {
    const json = JSON.stringify({ id, name });
    const space = owner.startsWith('space:');
    const sealed = space
      ? await crypto.sealSpaceItem!({ spaceId: SPACE_ID, collectionId: COLLECTION, id, kind: 'login', revision, json })
      : await crypto.sealItem({ id, owner, kind: 'login', revision, json });
    const dto: ItemDto = {
      id,
      owner,
      kind: 'login',
      format: 'kem1',
      revision,
      keyVersion: sealed.keyVersion,
      ciphertext: encodeB64(sealed.ciphertext),
      itemKey: encodeB64(sealed.itemKey),
      deleted: false,
      ...(space ? { collectionId: COLLECTION } : {}),
    };
    items.set(id, dto);
    return dto;
  }

  /** The app signs the list of all it holds, above the counter it finds. */
  async function appSigns(): Promise<void> {
    const entries = await Promise.all(
      [...items.values()].map(async (dto) => ({
        id: dto.id,
        revision: dto.revision,
        hash: await ciphertextHash(decodeB64(dto.ciphertext ?? '')),
        deleted: false,
      })),
    );
    const bytes = encodeManifest({ owner, counter: (list?.counter ?? 0) + 1, entries });
    await manifests.put(owner, {
      manifest: encodeB64(bytes),
      signature: encodeB64(await manifestCrypto.manifestSign(bytes)),
    });
  }

  /** A browser that holds nothing yet. */
  function browser() {
    const store = new VaultStore();
    const keeper = createManifestKeeper({
      api: manifests,
      crypto: manifestCrypto,
      records: memoryRecordStore(),
      accountId: () => ACCOUNT,
      spaceSigner: async () => utf8(ACCOUNT),
      schedule: () => () => undefined,
    });
    const deps: VaultDeps = {
      api: {
        putItem: vi.fn(),
        putBatch: vi.fn(),
        sync: async () => ({
          notModified: false,
          page: { items: [...items.values()], cursor: 'c', more: false },
        }),
      },
      crypto,
      writes: { beginSync: () => undefined, verdict: async (dto) => (dto.writeSignature ? 'signed' : 'unsigned') },
      acceptedManifest: (asked) => keeper.acceptedManifest(asked),
      served: (dto, opened, verdict) => keeper.served(dto, opened, verdict),
      rejected: (dto, verdict) => keeper.rejected(dto, verdict),
      taken: (dto) => keeper.taken(dto),
    };
    const sync = async () => {
      await syncVault(deps, store);
      keeper.markComplete();
      await keeper.verify(true);
    };
    const names = () => [...store.items.values()].map((item) => item.data?.['name']).sort();
    return { store, keeper, sync, names };
  }

  return { items, write, appSigns, browser };
}

describe.each([
  ['the account’s own vault', `user:${ACCOUNT}`],
  ['a space', `space:${SPACE_ID}`],
])('a vault written by the released app: %s', (_label, owner) => {
  it('opens whole before and after a signed edit on the web and an unsigned one from the app', async () => {
    const at = server(owner);
    await at.write(A, 1, 'a1');
    await at.write(B, 1, 'b1');
    await at.appSigns();

    const web = at.browser();
    await web.sync();
    expect(web.names()).toEqual(['a1', 'b1']);
    expect(web.keeper.getWarning().items).toEqual([]);

    // The web edits one: a signed write, then the web's own list.
    const edited = { ...(await at.write(A, 2, 'a2')), writer: ACCOUNT, writerKeyVersion: 1, writeSignature: 'c2ln' };
    at.items.set(A, edited);
    await web.keeper.wrote([edited]);
    await web.keeper.flush();
    await web.sync();
    expect(web.names()).toEqual(['a2', 'b1']);
    const second = at.browser();
    await second.sync();
    expect(second.names()).toEqual(['a2', 'b1']);
    expect(second.keeper.getWarning().items).toEqual([]);

    // The app edits the other, unsigned, and signs its list.
    await at.write(B, 2, 'b2');
    await at.appSigns();
    await web.sync();
    expect(web.names()).toEqual(['a2', 'b2']);
    const third = at.browser();
    await third.sync();
    expect(third.names()).toEqual(['a2', 'b2']);
    expect(third.keeper.getWarning().items).toEqual([]);

    // What a server makes up, no list names: it is held, and what was held before stays.
    await at.write(B, 3, 'forged');
    await web.sync();
    expect(web.names()).toEqual(['a2', 'b2']);
    const fourth = at.browser();
    await fourth.sync();
    expect(fourth.names()).not.toContain('forged');
  });
});

describe('a vault no list was ever signed for', () => {
  it('holds nothing when the tab closes between the first signed write and its list', async () => {
    const at = server(`user:${ACCOUNT}`);
    const first = await at.write(A, 1, 'a1');
    await at.write(B, 1, 'b1');
    const web = at.browser();
    await web.sync();
    expect(web.names()).toEqual(['a1', 'b1']);

    const edited = { ...(await at.write(A, 2, 'a2')), writer: ACCOUNT, writerKeyVersion: 1, writeSignature: 'c2ln' };
    at.items.set(A, first);
    const writes = trackedApi(
      {
        sync: vi.fn(),
        putBatch: vi.fn(),
        putItem: async (item) => {
          at.items.set(item.id, item);
          return { item, etag: '"2"' };
        },
      },
      web.keeper,
    );
    await writes.putItem(edited, { ifMatch: 1 });
    // The tab closes here: the list of the write itself is never signed (no timer runs).

    const next = at.browser();
    await next.sync();
    expect(next.names()).toEqual(['a2', 'b1']);
    expect(next.keeper.getWarning().items).toEqual([]);
  });
});
