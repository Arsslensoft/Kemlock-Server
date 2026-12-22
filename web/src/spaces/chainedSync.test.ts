// @vitest-environment node
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { PutResult, SyncResult } from '@/api/client';
import { ApiError } from '@/api/errors';
import type { ItemDto } from '@/api/types';
import { SETTINGS_KIND, readSettings, settingsItemId } from '@/features/reports/settings';
import { encodeB64 } from '@/lib/b64url';
import { checkSpaceChain } from '@/features/spaces/chain';
import { ME, SPACE, THEO, fakeSpacesApi } from '@/features/spaces/fixtures';
import { type VaultDeps, VaultStore, saveItem, syncVault } from '@/features/vault/vault';
import { crypto, resetFakeCrypto } from '@/test/fake-crypto';
import { NO_CHAIN, fakeSpaceCrypto } from '@/test/fake-space-crypto';
import { memoryAnchorStore } from './anchors';
import { createVaultChainedSpaceStore, createVaultSyncCoordinator } from './chainedSync';

const SPACE_2 = '10000000-0000-4000-8000-000000000002';
const OWNER = `user:${ME}`;

const refusal = (status: number, slug: string) =>
  new ApiError(status, { type: `urn:kemlock:problem:${slug}`, title: slug, status });

/** Shared in-memory server holding sealed personal vault items across browsers. */
function fakeVaultServer() {
  const rows = new Map<string, ItemDto>();
  const api: VaultDeps['api'] = {
    async putItem(dto, precondition): Promise<PutResult> {
      const held = rows.get(dto.id);
      if ('ifNoneMatch' in precondition && held) {
        throw refusal(412, 'precondition-failed');
      }
      if ('ifMatch' in precondition && held?.revision !== precondition.ifMatch) {
        throw refusal(409, 'stale-revision');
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

function browserVault(
  server: ReturnType<typeof fakeVaultServer>,
  over: Partial<VaultDeps> = {},
) {
  const store = new VaultStore();
  const baseDeps: VaultDeps = {
    api: server.api,
    crypto,
    ...over,
  };
  const coordinator = createVaultSyncCoordinator({
    isUnlocked: () => true,
    sync: ({ onReset, onPersonalSynced }) =>
      syncVault({ ...baseDeps, onReset, onPersonalSynced }, store),
  });
  const chainedSpaces = createVaultChainedSpaceStore({
    ensureSynced: (force) => coordinator.ensureSynced(force),
    getItem: (id) => store.items.get(id),
    save: (input) => saveItem(baseDeps, store, input),
  });
  return { store, deps: baseDeps, coordinator, chainedSpaces };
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

  it('does not try a write again that failed for another reason than a conflict', async () => {
    const save = vi.fn(async () => {
      throw refusal(503, 'unavailable');
    });
    const ensureSynced = vi.fn(async () => undefined);
    const store = createVaultChainedSpaceStore({ ensureSynced, getItem: () => undefined, save });
    await expect(store.remember(ME, SPACE)).rejects.toThrow();
    expect(save).toHaveBeenCalledTimes(1);
    expect(ensureSynced).not.toHaveBeenCalledWith(true);
  });

  it('fails closed when the synced settings item exists but cannot be opened or has an unexpected kind/owner', async () => {
    const id = await settingsItemId(ME);
    for (const bad of [
      { id, owner: OWNER, kind: SETTINGS_KIND, revision: 1, keyVersion: 1, data: null, sizes: { ciphertext: 0, itemKey: 0 } },
      // `data === null` must fail closed even when the item carries another kind.
      { id, owner: OWNER, kind: 'login', revision: 1, keyVersion: 1, data: null, sizes: { ciphertext: 0, itemKey: 0 } },
      // Unexpected kind at settingsItemId(account).
      { id, owner: OWNER, kind: 'login', revision: 1, keyVersion: 1, data: { id }, sizes: { ciphertext: 0, itemKey: 0 } },
      // Unexpected owner at settingsItemId(account).
      { id, owner: `space:${SPACE}`, kind: SETTINGS_KIND, revision: 1, keyVersion: 1, data: { id }, sizes: { ciphertext: 0, itemKey: 0 } },
    ]) {
      const store = createVaultChainedSpaceStore({
        ensureSynced: async () => undefined,
        getItem: (requested) => (requested === id ? bad : undefined),
        save: vi.fn(),
      });
      await expect(store.load(ME)).rejects.toThrow();
      await expect(store.remember(ME, SPACE)).rejects.toThrow();
    }
  });

  it('does not AB-BA deadlock when remember() runs concurrently with syncVault() deferred space opening', async () => {
    const server = fakeVaultServer();
    const spaceItem = await crypto.sealSpaceItem({
      spaceId: SPACE_2,
      collectionId: '30000000-0000-4000-8000-000000000001',
      id: '40000000-0000-4000-8000-000000000002',
      kind: 'login',
      revision: 1,
      json: JSON.stringify({ id: '40000000-0000-4000-8000-000000000002', name: 'Space secret' }),
    });
    const spaceDto: ItemDto = {
      id: '40000000-0000-4000-8000-000000000002',
      owner: `space:${SPACE_2}`,
      collectionId: '30000000-0000-4000-8000-000000000001',
      kind: 'login',
      format: 'kem1',
      revision: 1,
      keyVersion: spaceItem.keyVersion,
      ciphertext: encodeB64(spaceItem.ciphertext),
      itemKey: encodeB64(spaceItem.itemKey),
      deleted: false,
    };
    server.rows.set(spaceDto.id, spaceDto);

    // Pause the initial sync fetch so `remember(ME, SPACE)` starts while `inFlightSync` is active.
    let releaseSync!: () => void;
    const syncPaused = new Promise<void>((resolve) => {
      releaseSync = resolve;
    });
    const gatedApi: VaultDeps['api'] = {
      ...server.api,
      async sync(since, limit): Promise<SyncResult> {
        await syncPaused;
        return server.api.sync(since, limit);
      },
    };

    let chainedSpacesRef!: ReturnType<typeof createVaultChainedSpaceStore>;
    const gatedCrypto: VaultDeps['crypto'] = {
      ...crypto,
      openSpaceItem: async () => {
        throw new Error('no key');
      },
    };
    const browser = browserVault(server, {
      api: gatedApi,
      crypto: gatedCrypto,
      // Triggered from `deferredSpace` inside `inFlightSync`: also calls `remember(ME, SPACE_2)`.
      ensureSpaceKeys: async (spaceId) => {
        await chainedSpacesRef.remember(ME, spaceId);
        throw new Error('done');
      },
    });
    chainedSpacesRef = browser.chainedSpaces;

    const syncPromise = browser.coordinator.runSync();
    const externalRemember = browser.chainedSpaces.remember(ME, SPACE);
    releaseSync();

    // Both the external `remember`, the in-sync `deferredSpace` `remember`, and `syncVault` finish.
    await Promise.all([syncPromise, externalRemember]);

    const fresh = browserVault(server);
    expect([...(await fresh.chainedSpaces.load(ME))].sort()).toEqual([SPACE, SPACE_2]);
  });

  it('does not self-deadlock when remember() hits a write conflict inside syncVault() ensureSpaceKeys', async () => {
    const server = fakeVaultServer();
    const spaceItem = await crypto.sealSpaceItem({
      spaceId: SPACE_2,
      collectionId: '30000000-0000-4000-8000-000000000001',
      id: '40000000-0000-4000-8000-000000000003',
      kind: 'login',
      revision: 1,
      json: JSON.stringify({ id: '40000000-0000-4000-8000-000000000003', name: 'Space secret' }),
    });
    const spaceDto: ItemDto = {
      id: '40000000-0000-4000-8000-000000000003',
      owner: `space:${SPACE_2}`,
      collectionId: '30000000-0000-4000-8000-000000000001',
      kind: 'login',
      format: 'kem1',
      revision: 1,
      keyVersion: spaceItem.keyVersion,
      ciphertext: encodeB64(spaceItem.ciphertext),
      itemKey: encodeB64(spaceItem.itemKey),
      deleted: false,
    };
    server.rows.set(spaceDto.id, spaceDto);

    // Every `putItem` fails with a conflict while `inFlightSync` is running.
    const conflictingApi: VaultDeps['api'] = {
      ...server.api,
      putItem: vi.fn(async () => {
        throw refusal(409, 'stale-revision');
      }),
    };
    let chainedSpacesRef!: ReturnType<typeof createVaultChainedSpaceStore>;
    let caughtError: unknown;
    const gatedCrypto: VaultDeps['crypto'] = {
      ...crypto,
      openSpaceItem: async () => {
        throw new Error('no key');
      },
    };
    const browser = browserVault(server, {
      api: conflictingApi,
      crypto: gatedCrypto,
      ensureSpaceKeys: async (spaceId) => {
        try {
          await chainedSpacesRef.remember(ME, spaceId);
        } catch (error) {
          caughtError = error;
        }
        throw new Error('no key');
      },
    });
    chainedSpacesRef = browser.chainedSpaces;

    // Must settle instead of hanging forever waiting on `inFlightSync` from inside `inFlightSync`.
    await browser.coordinator.runSync();
    expect(caughtError).toBeInstanceOf(Error);
    expect((caughtError as Error).message).toBe('vault sync already in flight');
  });

  it('resets personal-sync readiness on 410 full-sync-required so a wiped store never fails open', async () => {
    const server = fakeVaultServer();
    const seed = browserVault(server);
    await seed.chainedSpaces.remember(ME, SPACE);

    // Subcase A: initial sync loads `settings`, then delta sync hits 410 (`store.reset()`) and the
    // follow-up full sync fails. `chainedSpaces.load(ME)` must fail closed instead of reading the
    // wiped store as an empty set.
    let mode: 'ok' | '410-then-fail' | 'fail' = 'ok';
    const flakyApi: VaultDeps['api'] = {
      ...server.api,
      async sync(since, limit): Promise<SyncResult> {
        if (mode === '410-then-fail' && since !== undefined) {
          mode = 'fail';
          throw new ApiError(410, {
            type: 'urn:kemlock:problem:full-sync-required',
            title: 'Full sync required',
            status: 410,
          });
        }
        if (mode === 'fail') throw new Error('network down');
        return server.api.sync(since, limit);
      },
    };
    const browser = browserVault(server, { api: flakyApi });
    await browser.coordinator.runSync();
    expect([...(await browser.chainedSpaces.load(ME))]).toEqual([SPACE]);

    mode = '410-then-fail';
    await expect(browser.coordinator.runSync()).rejects.toThrow('network down');
    expect(browser.store.items.size).toBe(0);

    // Server now serves `/chain: []` while personal sync is still failing: must fail closed.
    const spacesApi = fakeSpacesApi();
    spacesApi.chain.mockResolvedValue([]);
    const spaceCrypto = fakeSpaceCrypto();
    spaceCrypto.chain = NO_CHAIN;
    expect(
      await checkSpaceChain(
        { api: spacesApi, crypto: spaceCrypto, anchors: memoryAnchorStore(), chainedSpaces: browser.chainedSpaces },
        SPACE,
        ME,
      ),
    ).toEqual({ kind: 'unverified', reason: 'unreachable', seq: null });

    // Subcase B: once the server recovers and a concurrent `load(ME)` runs after `store.reset()`
    // during a 410 retry, it waits for the full re-sync and still detects SPACE as chained.
    mode = 'ok';
    let releaseRetry!: () => void;
    const retryPaused = new Promise<void>((resolve) => {
      releaseRetry = resolve;
    });
    let hit410 = false;
    let notifyResetSeen!: () => void;
    const resetSeen = new Promise<void>((resolve) => {
      notifyResetSeen = resolve;
    });
    const slow410Api: VaultDeps['api'] = {
      ...server.api,
      async sync(since, limit): Promise<SyncResult> {
        if (!hit410 && since !== undefined) {
          hit410 = true;
          throw new ApiError(410, {
            type: 'urn:kemlock:problem:full-sync-required',
            title: 'Full sync required',
            status: 410,
          });
        }
        if (hit410 && since === undefined) {
          notifyResetSeen();
          await retryPaused;
        }
        return server.api.sync(since, limit);
      },
    };
    const browserB = browserVault(server, { api: slow410Api });
    await browserB.coordinator.runSync();
    const resyncPromise = browserB.coordinator.runSync();
    await resetSeen;
    // Store has been wiped by 410, retry has not returned yet: `load(ME)` must wait, not return empty.
    const concurrentLoad = browserB.chainedSpaces.load(ME);
    releaseRetry();
    await resyncPromise;
    expect([...(await concurrentLoad)]).toEqual([SPACE]);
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
