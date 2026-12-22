// @vitest-environment node
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { PutResult } from '@/api/client';
import type { ItemDto } from '@/api/types';
import { SETTINGS_KIND, readSettings, settingsItemId } from '@/features/reports/settings';
import { encodeB64 } from '@/lib/b64url';
import { checkSpaceChain } from '@/features/spaces/chain';
import { ME, SPACE, THEO, fakeSpacesApi } from '@/features/spaces/fixtures';
import { type VaultDeps, VaultStore, saveItem, syncVault } from '@/features/vault/vault';
import { crypto, resetFakeCrypto } from '@/test/fake-crypto';
import { NO_CHAIN, fakeSpaceCrypto } from '@/test/fake-space-crypto';
import { memoryAnchorStore } from './anchors';
import { createVaultChainedSpaceStore } from './chainedSync';

const SPACE_2 = '10000000-0000-4000-8000-000000000002';
const OWNER = `user:${ME}`;

/** Shared in-memory server holding sealed personal vault items across browsers. */
function fakeVaultServer() {
  const rows = new Map<string, ItemDto>();
  const api: VaultDeps['api'] = {
    async putItem(dto, precondition): Promise<PutResult> {
      const held = rows.get(dto.id);
      if ('ifNoneMatch' in precondition && held) {
        throw new Error('conflict: item exists');
      }
      if ('ifMatch' in precondition && held?.revision !== precondition.ifMatch) {
        throw new Error('conflict: stale revision');
      }
      rows.set(dto.id, dto);
      return { item: dto, etag: null };
    },
    async putBatch(request) {
      for (const write of request.writes) rows.set(write.item.id, write.item);
      return request.writes.map((w) => w.item);
    },
    async sync() {
      return {
        notModified: false,
        page: { items: [...rows.values()], cursor: `c${rows.size}`, more: false },
      };
    },
  };
  return { rows, api };
}

function browserVault(server: ReturnType<typeof fakeVaultServer>) {
  const store = new VaultStore();
  let personalSynced = false;
  const deps: VaultDeps = {
    api: server.api,
    crypto,
    onPersonalSynced: () => {
      personalSynced = true;
    },
  };
  const chainedSpaces = createVaultChainedSpaceStore({
    async ensureSynced(force = false) {
      if (!force && personalSynced) return;
      await syncVault(deps, store);
    },
    getItem: (id) => store.items.get(id),
    save: (input) => saveItem(deps, store, input),
  });
  return { store, deps, chainedSpaces };
}

beforeEach(async () => {
  resetFakeCrypto();
  await crypto.unlock(ME, new TextEncoder().encode(`wrapped:${ME}`), new Uint8Array(), new Uint8Array());
});

describe('synced chained-space ids in the personal vault settings item', () => {
  it('refuses /chain: [] on a fresh browser after syncing the account sealed chained-space set', async () => {
    const server = fakeVaultServer();

    // Browser A sees SPACE as a chained space and persists its ID into the sealed `settings` item.
    const browserA = browserVault(server);
    await browserA.chainedSpaces.remember(ME, SPACE);
    const id = await settingsItemId(ME);
    expect(server.rows.get(id)).toMatchObject({ id, owner: OWNER, kind: SETTINGS_KIND, revision: 1 });

    // Browser B is completely fresh: empty IndexedDB (`anchors` has no anchor and no `seen` mark)
    // and empty in-memory vault store. A malicious server serves `/chain: []` (chain stripping).
    const browserB = browserVault(server);
    const freshAnchors = memoryAnchorStore();
    const spacesApi = fakeSpacesApi();
    spacesApi.chain.mockResolvedValue([]);
    const spaceCrypto = fakeSpaceCrypto();
    spaceCrypto.chain = NO_CHAIN;
    const verifySpy = vi.spyOn(spaceCrypto, 'verifySpaceChain');

    const trust = await checkSpaceChain(
      { api: spacesApi, crypto: spaceCrypto, anchors: freshAnchors, chainedSpaces: browserB.chainedSpaces },
      SPACE,
      ME,
    );
    expect(trust).toEqual({ kind: 'unverified', reason: 'rolled back', seq: null });
    expect(verifySpy).toHaveBeenCalledWith({ spaceId: SPACE, records: [], knownChained: true });
    // The local `seen` mark was populated from the synced set too.
    expect(await freshAnchors.seen(ME, SPACE)).toBe(true);

    // A genuinely unchained space not in the synced set is still read as unchained.
    expect(
      await checkSpaceChain(
        { api: spacesApi, crypto: spaceCrypto, anchors: freshAnchors, chainedSpaces: browserB.chainedSpaces },
        THEO,
        ME,
      ),
    ).toEqual({ kind: 'unchained' });
  });

  it('opens an older settings item without chainedSpaces cleanly and preserves its fields when adding chained spaces', async () => {
    const server = fakeVaultServer();
    const browserA = browserVault(server);
    const id = await settingsItemId(ME);

    // Pre-existing settings item written by an older client before `chainedSpaces` existed.
    await saveItem(browserA.deps, browserA.store, {
      id,
      kind: SETTINGS_KIND,
      owner: OWNER,
      fields: {
        id,
        leakCheck: { value: true, changedAt: 100 },
        listRefresh: { value: false, changedAt: 0 },
        oldPasswordDays: { value: 90, changedAt: 100 },
        futureField: { keep: 'me' },
      },
    });

    // Fresh browser reads it cleanly as empty chainedSpaces, then adds two chained spaces in parallel.
    const browserB = browserVault(server);
    expect([...(await browserB.chainedSpaces.load(ME))]).toEqual([]);
    await Promise.all([
      browserB.chainedSpaces.remember(ME, SPACE),
      browserB.chainedSpaces.remember(ME, SPACE_2),
    ]);

    const updated = readSettings(browserB.store.items.get(id)?.data, id);
    expect(updated.chainedSpaces).toEqual([SPACE, SPACE_2]);
    expect(updated.leakCheck).toEqual({ value: true, changedAt: 100, extra: {} });
    expect(updated.oldPasswordDays).toEqual({ value: 90, changedAt: 100, extra: {} });
    expect(updated.extra['futureField']).toEqual({ keep: 'me' });
  });

  it('retries and merges on a concurrent write conflict instead of losing another device chained space', async () => {
    const server = fakeVaultServer();
    const browserA = browserVault(server);
    const browserB = browserVault(server);

    // Both browsers sync initially (empty settings).
    await browserA.chainedSpaces.load(ME);
    await browserB.chainedSpaces.load(ME);

    // Browser A writes SPACE (revision 1); Browser B still holds nothing and tries to write SPACE_2.
    await browserA.chainedSpaces.remember(ME, SPACE);
    await browserB.chainedSpaces.remember(ME, SPACE_2);

    const browserC = browserVault(server);
    expect([...(await browserC.chainedSpaces.load(ME))].sort()).toEqual([SPACE, SPACE_2]);
  });

  it('fails closed when the synced settings item exists but cannot be opened', async () => {
    const id = await settingsItemId(ME);
    const unreadable = createVaultChainedSpaceStore({
      ensureSynced: async () => undefined,
      getItem: (requested) =>
        requested === id
          ? { id, owner: OWNER, kind: SETTINGS_KIND, revision: 1, keyVersion: 1, data: null, sizes: { ciphertext: 0, itemKey: 0 } }
          : undefined,
      save: vi.fn(),
    });
    await expect(unreadable.load(ME)).rejects.toThrow('could not be opened');
    await expect(unreadable.remember(ME, SPACE)).rejects.toThrow('could not be opened');
  });

  it('syncs personal items before space items so settings chainedSpaces are loaded before space keys open', async () => {
    const server = fakeVaultServer();
    const seed = browserVault(server);
    await seed.chainedSpaces.remember(ME, SPACE);

    // Put a space item on page 1 and the personal `settings` item on page 2.
    const settingsId = await settingsItemId(ME);
    const settingsDto = server.rows.get(settingsId) as ItemDto;
    const spaceItem = await crypto.sealSpaceItem({
      spaceId: SPACE,
      collectionId: '30000000-0000-4000-8000-000000000001',
      id: '40000000-0000-4000-8000-000000000001',
      kind: 'login',
      revision: 1,
      json: JSON.stringify({ id: '40000000-0000-4000-8000-000000000001', name: 'Secret' }),
    });
    const spaceDto: ItemDto = {
      id: '40000000-0000-4000-8000-000000000001',
      owner: `space:${SPACE}`,
      collectionId: '30000000-0000-4000-8000-000000000001',
      kind: 'login',
      format: 'kem1',
      revision: 1,
      keyVersion: spaceItem.keyVersion,
      ciphertext: encodeB64(spaceItem.ciphertext),
      itemKey: encodeB64(spaceItem.itemKey),
      deleted: false,
    };

    const pages = [
      { notModified: false as const, page: { items: [spaceDto], cursor: 'p1', more: true } },
      { notModified: false as const, page: { items: [settingsDto], cursor: 'p2', more: false } },
    ];
    const freshStore = new VaultStore();
    let sawSettingsBeforeSpaceKeys = false;
    const gatedCrypto: VaultDeps['crypto'] = {
      ...crypto,
      openSpaceItem: async () => {
        throw new Error('no key');
      },
    };
    await syncVault(
      {
        api: {
          putItem: vi.fn(),
          putBatch: vi.fn(),
          sync: async () => pages.shift() ?? { notModified: true, cursor: 'p2' },
        },
        crypto: gatedCrypto,
        ensureSpaceKeys: async () => {
          const loaded = freshStore.items.get(settingsId);
          sawSettingsBeforeSpaceKeys =
            loaded !== undefined && readSettings(loaded.data, settingsId).chainedSpaces.includes(SPACE);
          throw new Error('chain stripped');
        },
      },
      freshStore,
    );
    expect(sawSettingsBeforeSpaceKeys).toBe(true);
  });
});
