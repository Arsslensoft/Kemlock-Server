import { createPlacementApi } from '@/api/placement';
import { api, session } from '@/app/services';
import { createSpaceReportsApi } from '@/api/spaceReports';
import { vaultStore } from '@/features/vault/vault';
import { createSpacesApi } from '@/api/spaces';
import { defaultStores } from '@/spaces/anchors';
import { defaultBoxStore } from '@/spaces/boxstore';
import type { ChainedSpaceStore } from '@/spaces/chainedSync';
import { sharingChainReads } from '@/spaces/chainReads';
import { spaceCrypto } from '@/spaces/crypto';
import type { ItemDto } from '@/api/types';
import type { AcceptedList } from '@/manifest/keeper';
import type { WriteVerdict } from '@/manifest/writes';
import type { SpaceDeps } from './model';

/** The real clients, for the screens' thin wrappers. Tests build their own `SpaceDeps`. */
// The chains' anchors and the pinned members live in this browser's IndexedDB, in a database of
// their own, each value sealed by the worker under the account's key.
const stores = defaultStores(spaceCrypto);

export const floorStore = stores.floors;
export const bundlePinStore = stores.bundles;

/**
 * Where the manifest keeper (src/manifest/instance.ts, which needs these deps) plugs in, so the
 * items a key replacement writes reach the signed manifest without the two files importing each
 * other.
 */
export const manifestHooks: {
  wrote?: (items: ItemDto[]) => Promise<void>;
  list?: (spaceId: string) => Promise<AcceptedList>;
  published?: () => Promise<boolean>;
  writeVerdicts?: (items: ItemDto[], from?: Array<string | undefined>) => Promise<Array<WriteVerdict | undefined>>;
  pastBundle?: (account: string, version: number) => Promise<Uint8Array | null>;
} = {};

/**
 * Where the vault sync layer (`features/vault/hooks.ts`) plugs in the synced chained-space ID
 * store so `spaceDeps` does not import `features/vault/hooks.ts`.
 */
export const vaultHooks: {
  chainedSpaces?: ChainedSpaceStore;
} = {};

export const spaceDeps: SpaceDeps = {
  api: sharingChainReads(createSpacesApi(api)),
  crypto: spaceCrypto,
  // Whether the space's home moved, and the signed records of the moves.
  servers: async (spaceId) => {
    const vault = `space:${spaceId}`;
    const config = await api.vaultConfig(vault);
    const held = config.vaults?.find((candidate) => candidate.vault === vault);
    return held ? { ...held, serverId: config.serverId } : null;
  },
  // A key replacement seals the space's critical sites again under the new key with these.
  reports: createSpaceReportsApi(api),
  anchors: stores.anchors,
  restores: stores.restores,
  // This server is the space's home unless the account's placement says another one is.
  atHome: async (spaceId) => {
    const placement = await createPlacementApi(api).placement();
    const vault = placement?.vaults.find((candidate) => candidate.id === spaceId);
    return !vault || vault.servers.some((server) => server.inUse && server.role === 'home');
  },
  chainedSpaces: {
    load: (account) =>
      vaultHooks.chainedSpaces
        ? vaultHooks.chainedSpaces.load(account)
        : Promise.reject(new Error('chained space sync not ready')),
    remember: (account, spaceId) =>
      vaultHooks.chainedSpaces
        ? vaultHooks.chainedSpaces.remember(account, spaceId)
        : Promise.reject(new Error('chained space sync not ready')),
  },
  pins: stores.pins,
  // The key boxes it accepted, which is how a box sealed before keys were signed is flagged once.
  boxes: defaultBoxStore(spaceCrypto),
  // The account signed in here: what this browser keeps is keyed by it, not by what the server says.
  account: () => session.getState().userId,
  wrote: (items) => manifestHooks.wrote?.(items) ?? Promise.resolve(),
  acceptedList: (spaceId) =>
    manifestHooks.list?.(spaceId) ?? Promise.resolve({ manifest: null, byFormer: false, vouched: [], deleted: {} }),
  heldOldCopy: (id) => vaultStore.held.get(id)?.oldCopy === true,
  floorOf: async (spaceId) => {
    const account = session.getState().userId;
    return account ? floorStore.load(account, `space:${spaceId}`) : {};
  },
  pastBundle: (account, version) => manifestHooks.pastBundle?.(account, version) ?? Promise.resolve(null),
  published: () => manifestHooks.published?.() ?? Promise.resolve(true),
  writeVerdicts: (items, from) =>
    manifestHooks.writeVerdicts?.(items, from) ?? Promise.resolve(items.map(() => undefined)),
};

/** Whether the server offers single sign-on to this email, which its sign-in page asks too. */
export const offersSso = async (email: string): Promise<boolean> => !!(await api.methodsInfo(email)).sso;

export { spacesKey } from './refresh';
