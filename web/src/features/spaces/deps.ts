import { api, session } from '@/app/services';
import { createSpaceReportsApi } from '@/api/spaceReports';
import { createSpacesApi } from '@/api/spaces';
import { defaultStores } from '@/spaces/anchors';
import { defaultBoxStore } from '@/spaces/boxstore';
import type { ChainedSpaceStore } from '@/spaces/chainedSync';
import { spaceCrypto } from '@/spaces/crypto';
import type { ItemDto } from '@/api/types';
import type { Manifest } from '@/manifest/format';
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
  accepted?: (spaceId: string) => Promise<Manifest | null>;
  published?: () => Promise<boolean>;
  writeVerdicts?: (items: ItemDto[]) => Promise<Array<WriteVerdict | undefined>>;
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
  api: createSpacesApi(api),
  crypto: spaceCrypto,
  // A key replacement seals the space's critical sites again under the new key with these.
  reports: createSpaceReportsApi(api),
  anchors: stores.anchors,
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
  acceptedManifest: (spaceId) => manifestHooks.accepted?.(spaceId) ?? Promise.resolve(null),
  pastBundle: (account, version) => manifestHooks.pastBundle?.(account, version) ?? Promise.resolve(null),
  published: () => manifestHooks.published?.() ?? Promise.resolve(true),
  writeVerdicts: (items) => manifestHooks.writeVerdicts?.(items) ?? Promise.resolve(items.map(() => undefined)),
};

export { spacesKey } from './refresh';
