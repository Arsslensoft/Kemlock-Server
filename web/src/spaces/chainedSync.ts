// Synced set of space IDs this account knows to have a space chain.
//
// Local IndexedDB `seen` marks (`anchors.ts`) only protect a browser that has already seen a
// space's chain. A fresh browser, private window, or cleared profile has no local `seen` mark, so a
// malicious server serving `/chain: []` could strip the chain and downgrade the space to unchained
// mode.
//
// Storing the grow-only set of chained space IDs inside the account's own sealed, write-signed
// personal-vault `settings` item (`features/reports/settings.ts`, hidden kind `settings`) carries
// that memory to every fresh browser of the account without introducing an unknown item kind that
// older clients would display in the vault list.
import { isApiError } from '@/api/errors';
import {
  SETTINGS_KIND,
  addChainedSpaces,
  readSettings,
  settingsBody,
  settingsItemId,
} from '@/features/reports/settings';
import type { SaveInput, VaultItem } from '@/features/vault/vault';

/**
 * Synced record of which space IDs this account has seen with a chain.
 */
export interface ChainedSpaceStore {
  /** Returns the synced set of space IDs known to be chained for `account`. */
  load(account: string): Promise<ReadonlySet<string>>;
  /** Records `spaceId` in the synced set for `account` (idempotent). */
  remember(account: string, spaceId: string): Promise<void>;
}

/** In-memory `ChainedSpaceStore`, for tests. */
export function memoryChainedSpaceStore(initial?: Record<string, readonly string[]>): ChainedSpaceStore {
  const byAccount = new Map<string, Set<string>>();
  for (const [account, spaces] of Object.entries(initial ?? {})) {
    byAccount.set(account, new Set(spaces));
  }
  return {
    async load(account) {
      return new Set(byAccount.get(account) ?? []);
    },
    async remember(account, spaceId) {
      let set = byAccount.get(account);
      if (!set) {
        set = new Set();
        byAccount.set(account, set);
      }
      set.add(spaceId);
    },
  };
}

interface SyncGate {
  promise: Promise<void>;
  resolve: () => void;
  reject: (error: unknown) => void;
  settled: boolean;
}

function createGate(): SyncGate {
  let resolve!: () => void;
  let reject!: (error: unknown) => void;
  const promise = new Promise<void>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  // Avoid unhandled rejections when a sync fails before any caller awaits the gate.
  promise.catch(() => undefined);
  return { promise, resolve, reject, settled: false };
}

export interface VaultSyncCallbacks {
  onReset: () => void;
  onPersonalSynced: () => void;
}

export interface VaultSyncCoordinatorDeps {
  isUnlocked: () => boolean;
  sync: (callbacks: VaultSyncCallbacks) => Promise<VaultItem[]>;
  onAfterSync?: () => void;
}

/**
 * Coordinates full vault syncs with `ChainedSpaceStore.ensureSynced`:
 * - Tracks personal-items readiness with a separate gate resolved in `onPersonalSynced` (or
 *   rejected if `sync` fails before reaching it), so `ensureSynced(false)` never waits on
 *   `deferredSpace` and cannot AB-BA deadlock with `remember()` calls triggered from space opening.
 * - Clears readiness immediately on `onReset` (`410 full-sync-required`) and `reset()` (lock /
 *   sign-out), so an empty wiped store never reads as "no chained spaces".
 * - Fails fast on `ensureSynced(true)` while a sync is already in flight so a write conflict inside
 *   `deferredSpace` cannot self-deadlock awaiting its own sync.
 */
export function createVaultSyncCoordinator(deps: VaultSyncCoordinatorDeps) {
  let generation = 0;
  let personalSynced = false;
  let inFlightSync: Promise<VaultItem[]> | undefined;
  let personalReady: SyncGate | undefined;

  function startSync(): { sync: Promise<VaultItem[]>; gate: SyncGate } {
    if (!deps.isUnlocked()) throw new Error('the vault is locked');
    if (inFlightSync && personalReady) {
      return { sync: inFlightSync, gate: personalReady };
    }
    const gen = generation;
    const gate = createGate();
    personalReady = gate;
    const callbacks: VaultSyncCallbacks = {
      onReset: () => {
        if (generation !== gen) return;
        personalSynced = false;
      },
      onPersonalSynced: () => {
        if (generation !== gen || !deps.isUnlocked()) return;
        personalSynced = true;
        if (!gate.settled) {
          gate.settled = true;
          gate.resolve();
        }
      },
    };
    const running = deps
      .sync(callbacks)
      .then(
        (items) => {
          if (!gate.settled) {
            gate.settled = true;
            gate.reject(new Error('the vault is locked'));
          }
          if (generation === gen && deps.isUnlocked()) {
            deps.onAfterSync?.();
          }
          return items;
        },
        (error: unknown) => {
          if (!gate.settled) {
            gate.settled = true;
            gate.reject(error);
          }
          throw error;
        },
      )
      .finally(() => {
        if (inFlightSync === running) inFlightSync = undefined;
        if (personalReady === gate) personalReady = undefined;
      });
    inFlightSync = running;
    return { sync: running, gate };
  }

  return {
    /** Runs or joins a full vault sync. */
    async runSync(): Promise<VaultItem[]> {
      const { sync } = startSync();
      return sync;
    },

    /**
     * Ensures personal vault items have been synced, awaiting only the personal-items phase
     * (`onPersonalSynced`) and never `deferredSpace`. When `force` is true (retry after a write
     * conflict), fails fast if a sync is already in flight to avoid self-deadlock.
     */
    async ensureSynced(force = false): Promise<void> {
      if (!force && personalSynced) return;
      if (force && inFlightSync) {
        throw new Error('vault sync already in flight');
      }
      const { sync, gate } = startSync();
      // Keep the background full sync from surfacing an unhandled rejection if `deferredSpace`
      // fails after personal items completed.
      sync.catch(() => undefined);
      await gate.promise;
      if (!personalSynced) throw new Error('personal vault not synced');
    },

    /** Clears readiness and rejects any pending personal-sync waiters on lock or sign-out. */
    reset(): void {
      generation += 1;
      personalSynced = false;
      if (personalReady && !personalReady.settled) {
        personalReady.settled = true;
        personalReady.reject(new Error('the vault is locked'));
      }
      personalReady = undefined;
      inFlightSync = undefined;
    },
  };
}

export interface VaultChainedSpaceDeps {
  /**
   * Ensures the account's personal vault items (including `settings`) have been synced into the
   * store. When `force` is true (after a 409 conflict on write), fetches latest changes again.
   */
  ensureSynced: (force?: boolean) => Promise<void>;
  /** Looks up an item by id in the in-memory vault store. */
  getItem: (id: string) => VaultItem | undefined;
  /** Seals, signs, and writes the updated `settings` item. */
  save: (input: SaveInput) => Promise<VaultItem>;
}

/**
 * Validates an item stored at `settingsItemId(account)`. Fails closed if the item could not be
 * opened (`data === null`) or carries an unexpected `kind` or `owner`.
 */
function checkedSettingsItem(account: string, item: VaultItem | undefined): VaultItem | undefined {
  if (item === undefined) return undefined;
  if (item.data === null) {
    throw new Error('the synced settings item could not be opened');
  }
  if (item.kind !== SETTINGS_KIND || item.owner !== `user:${account}`) {
    throw new Error('the synced settings item has an unexpected kind or owner');
  }
  return item;
}

/**
 * Persists and reads the account's chained space IDs in its synced, sealed `settings` item.
 *
 * - `load` fails closed (throws) when the `settings` item exists on the server but could not be
 *   opened or has an unexpected `kind`/`owner`, so a damaged or tampered item never silently reads
 *   as "no chained spaces".
 * - `remember` calls `ensureSynced` outside the write queue so concurrent `syncVault` deferred
 *   space checks and conflict retries never deadlock on `writeTail`.
 */
export function createVaultChainedSpaceStore(deps: VaultChainedSpaceDeps): ChainedSpaceStore {
  let writeTail = Promise.resolve();

  function enqueue<T>(work: () => Promise<T>): Promise<T> {
    const run = writeTail.then(work, work);
    writeTail = run.then(
      () => undefined,
      () => undefined,
    );
    return run;
  }

  return {
    async load(account: string): Promise<ReadonlySet<string>> {
      await deps.ensureSynced(false);
      const id = await settingsItemId(account);
      const item = checkedSettingsItem(account, deps.getItem(id));
      if (!item) return new Set();
      return new Set(readSettings(item.data, id).chainedSpaces);
    },

    async remember(account: string, spaceId: string): Promise<void> {
      await deps.ensureSynced(false);
      const id = await settingsItemId(account);
      for (let attempt = 0; attempt < 2; attempt += 1) {
        let retryError: unknown;
        const done = await enqueue(async (): Promise<boolean> => {
          const existing = checkedSettingsItem(account, deps.getItem(id));
          const current = readSettings(existing?.data, id);
          if (current.chainedSpaces.includes(spaceId)) return true;
          const next = addChainedSpaces(current, [spaceId]);
          try {
            await deps.save({
              id,
              existing,
              kind: SETTINGS_KIND,
              owner: `user:${account}`,
              fields: settingsBody(next),
            });
            return true;
          } catch (error) {
            retryError = error;
            return false;
          }
        });
        if (done) return;
        // Only a write another device got in ahead of is worth another try.
        const conflict = isApiError(retryError) && (retryError.status === 409 || retryError.status === 412);
        if (!conflict || attempt >= 1) throw retryError;
        await deps.ensureSynced(true);
      }
    },
  };
}
