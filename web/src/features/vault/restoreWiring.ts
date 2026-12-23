// What a restore (restore.ts) is run against: the page's vault, its sync, the manifest keeper and
// the spaces' chains. Kept apart from the React hooks, so it is tested as it is wired.
import type { SpaceTrust } from '@/features/spaces/chain';
import type { ManifestKeeper } from '@/manifest/keeper';
import type { RestoreEnv } from './restore';
import type { OutboxStore } from './restoreOutbox';
import type { VaultDeps, VaultStore } from './vault';

export interface RestoreParts {
  account: string;
  deps: VaultDeps;
  store: VaultStore;
  outbox: OutboxStore;
  keeper: Pick<ManifestKeeper, 'acceptServed' | 'forgetDeletions' | 'reset' | 'acceptedList' | 'settled' | 'republish'>;
  sync: { reset(): void; runSync(): Promise<unknown> };
  /** Drops the space keys opened so far: the restored server's are read afresh. */
  forgetKeys(): void;
  chain(space: string, me: string): Promise<SpaceTrust>;
}

export function createRestoreEnv(parts: RestoreParts): RestoreEnv {
  const { account, deps, store, outbox, keeper, sync } = parts;
  return {
    account,
    deps,
    store,
    outbox,
    accept: (owner) => keeper.acceptServed(owner),
    forget: (owner, ids) => keeper.forgetDeletions(owner, ids),
    async list(owner) {
      const accepted = await keeper.acceptedList(owner);
      return accepted.problem ? null : accepted.vouched;
    },
    async publish(owner) {
      await keeper.settled();
      await keeper.republish(owner);
    },
    async ready(owner) {
      if (!owner.startsWith('space:')) return true;
      // The history first: nothing of a space is taken as the base on a chain nobody checked.
      const trust = await parts.chain(owner.slice('space:'.length), account);
      return trust.kind === 'unchained' || (trust.kind === 'verified' && !trust.returned?.length);
    },
    async readAgain(owners) {
      sync.reset();
      store.reset();
      for (const owner of owners) store.restoring.add(owner);
      parts.forgetKeys();
      keeper.reset();
      try {
        await sync.runSync();
      } finally {
        store.restoring.clear();
      }
    },
  };
}

/**
 * What the keeper says of an owner to what was put by (restore.ts `dropConfirmed`). `ready` is the
 * restore's own: nothing of a space is offered or let go of on a history nobody checked.
 */
export function confirmedBy(
  keeper: Pick<ManifestKeeper, 'listed' | 'clean' | 'deletionsSeen'>,
  ready: RestoreEnv['ready'],
) {
  const checked = async (owner: string) => ready(owner).catch(() => false);
  return {
    listed: async (owner: string): Promise<boolean> => keeper.listed(owner) && (await checked(owner)),
    clean: async (owner: string): Promise<boolean> => keeper.clean(owner),
    deletions: (owner: string) => keeper.deletionsSeen(owner),
  };
}
