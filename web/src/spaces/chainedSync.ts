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
 * Persists and reads the account's chained space IDs in its synced, sealed `settings` item.
 *
 * - `load` fails closed (throws) when the `settings` item exists on the server but could not be
 *   opened, so a damaged or tampered item never silently reads as "no chained spaces".
 * - `remember` serializes writes so concurrent `loadSpaceList` chain checks do not race each other
 *   on the same `settings` revision, and retries once after re-syncing on conflict.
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
      const item = deps.getItem(id);
      if (!item || item.kind !== SETTINGS_KIND) return new Set();
      if (item.data === null) {
        throw new Error('the synced settings item could not be opened');
      }
      return new Set(readSettings(item.data, id).chainedSpaces);
    },

    remember(account: string, spaceId: string): Promise<void> {
      return enqueue(async () => {
        await deps.ensureSynced(false);
        const id = await settingsItemId(account);
        for (let attempt = 0; attempt < 2; attempt += 1) {
          const existing = deps.getItem(id);
          if (existing && existing.kind === SETTINGS_KIND && existing.data === null) {
            throw new Error('the synced settings item could not be opened');
          }
          const current = readSettings(existing?.data, id);
          if (current.chainedSpaces.includes(spaceId)) return;
          const next = addChainedSpaces(current, [spaceId]);
          try {
            await deps.save({
              id,
              existing: existing?.kind === SETTINGS_KIND ? existing : undefined,
              kind: SETTINGS_KIND,
              owner: `user:${account}`,
              fields: settingsBody(next),
            });
            return;
          } catch (error) {
            if (attempt >= 1) throw error;
            await deps.ensureSynced(true);
          }
        }
      });
    },
  };
}
