// React Query wiring for the vault: the synced list, and the writes that keep it current.
import { queryOptions, useMutation, useQuery } from '@tanstack/react-query';
import { useCallback, useMemo, useSyncExternalStore } from 'react';
import { api, queryClient, session } from '@/app/services';
import { vaultCrypto } from '@/crypto-port';
import { floorStore, spaceDeps, vaultHooks } from '@/features/spaces/deps';
import { createVaultChainedSpaceStore, createVaultSyncCoordinator } from '@/spaces/chainedSync';
import { type SpaceAccess, loadSpaceAccess } from '@/features/spaces/access';
import { spaceAccessKey } from '@/features/spaces/refresh';
import { isOpenedUnsigned, openedReadOnlyReason } from '@/features/spaces/boxes';
import { createSpaceKeyLoader } from '@/features/spaces/keys';
import { duplicatesViewStore } from '@/features/duplicates/viewState';
import { isListed, isPasswordHidden } from '@/features/reports/hidden';
import { requestsAfterSave, requestsAfterSync } from '@/features/reports/requestsAfterSave';
import { manifestKeeper, spaceHeld, writeChecker } from '@/manifest/instance';
import { checkSpaceChain } from '@/features/spaces/chain';
import { onForget } from '@/app/forget';
import { repairImportedItems, vaultAsSigned, withoutRepairs } from '@/import/repairImported';
import { createOwnerSigningApi } from '@/api/ownerSigning';
import { signedApi } from '@/api/signedWrites';
import { trackedApi } from '@/manifest/tracked';
import { forgetKeyFacts } from './keyFacts';
import { findShownItem, isHiddenKind } from './kinds';
import { type KindCounts, countByKind } from './listFilters';
import { vaultFilterStore } from './vaultFilter';
import { canWriteItem } from './writeAccess';
import { type AdminFieldDef, type CustomFieldDefinitions, NO_DEFINITIONS, createCustomFieldsApi } from '@/api/customFields';
import { createItemFilesApi } from '@/api/itemFiles';
import { inBatches, writeBytes } from '@/import/batches';
import { saveBatch } from './batch';
import { linkInputs, unlinkInputs } from './links';
import { type MoveTarget, moveItem } from './move';
import {
  type UnsignedDeletion,
  confirmDeletion,
  findOldCopies,
  findDeletions,
  findHeld,
  findUnlisted,
  keepDeleted,
  keepOldCopy,
  keepHeld,
  keepUnlisted,
} from './repair';
import {
  type RestoreEnv,
  type RestoreResult,
  deleteAgain,
  discardKept,
  discardOffered,
  dropConfirmed,
  dropOld,
  keepBroughtBack,
  putBy,
  restore,
  restoreOffered,
  saveAsCopies,
  sendKept,
  sendOffered,
  sendOld,
  unsentOf,
} from './restore';
import { createOutboxStore } from './restoreOutbox';
import { confirmedBy, createRestoreEnv } from './restoreWiring';
import {
  type ItemData,
  type SaveInput,
  type VaultDeps,
  type VaultItem,
  deleteForGood,
  emptyTrash,
  isTrashed,
  newestOf,
  restoreItem,
  saveItem,
  syncVault,
  trashItem,
  vaultStore,
} from './vault';

// Items of a space open once the worker holds the space's keys: the loader opens them on demand.
const spaceKeys = createSpaceKeyLoader(spaceDeps);
// Every write this browser makes is signed by the account (docs/crypto.md, "Signed item writes"),
// and the signature of every item the server serves is checked before the item is taken in. The API
// the vault reads and writes through is also watched by the manifest keeper (src/manifest): what
// the server serves is checked against the signed manifest, and this browser's writes are signed in.
const ownerSigning = createOwnerSigningApi(api);
// Anything that writes to the vault uses these, the import too: a write made through the bare API
// is unsigned and unlisted, and is refused after the next sync.
export const deps: VaultDeps = {
  api: trackedApi(signedApi(api, vaultCrypto), manifestKeeper),
  crypto: vaultCrypto,
  ensureSpaceKeys: spaceKeys.ensure,
  reloadSpaceKeys: spaceKeys.reload,
  spaceKeysSync: spaceKeys.newSync,
  memberSpaces: async () =>
    new Set(
      (await spaceDeps.api.list()).filter((summary) => summary.member.state === 'confirmed').map((summary) => summary.space.id),
    ),
  isUnsignedKey: (spaceId, collectionId) =>
    spaceKeys.isUnsignedKey(spaceId, collectionId) || isOpenedUnsigned(spaceId, collectionId),
  readOnlyKey: (spaceId, collectionId) => {
    const reason = openedReadOnlyReason(spaceId, collectionId);
    return reason === 'untrusted' || reason === 'former' ? reason : undefined;
  },
  chainCollection: async (spaceId, collectionId) => {
    // The state the worker verified, which checking a write's signer has just brought up to date.
    const view = await spaceDeps.crypto.spaceChainView(spaceId);
    if (!view?.chained) return undefined;
    const found = view.collections.find((collection) => collection.id === collectionId);
    return found && { keyVersion: found.keyVersion, marked: found.marked || view.space.marked };
  },
  writes: writeChecker,
  spaceHeld,
  // Before the page lets go of what it holds (410), it is sealed into this browser.
  putBy: (items) => {
    manifestKeeper.forgetResults();
    return putByHere(items);
  },
  // What may be taken in unsigned, what a member taken out of a space could still sign, and what
  // opens under a marked key, is held to the last manifest this browser accepted.
  acceptedManifest: (owner) => manifestKeeper.acceptedManifest(owner),
  // What this browser has seen signed is kept across reloads, sealed by the worker.
  floors: {
    load: async (owner) => {
      const account = session.getState().userId;
      return account ? floorStore.load(account, owner) : {};
    },
    save: async (owner, floor) => {
      const account = session.getState().userId;
      if (account) await floorStore.save(account, owner, floor);
    },
  },
  served: (dto, opened, verdict) => manifestKeeper.served(dto, opened, verdict),
  rejected: (dto, verdict) => manifestKeeper.rejected(dto, verdict),
  taken: (dto) => manifestKeeper.taken(dto),
  deletionsSeen: (owner) => manifestKeeper.deletionsSeen(owner),
  signedOnly: (owner) => ownerSigning.required(owner),
};

/** The files of items on this server: what a move or a copy sends again under another item, and what a download reads. */
export const itemFiles = createItemFilesApi(api);

const customFieldsApi = createCustomFieldsApi(api);

export const customFieldsKey = ['custom-fields'] as const;

/**
 * What the admin set up for custom fields, as it is now (`GET /kem/v1/custom-fields`): the fields
 * and whether people may add their own. Until it arrives, or when it can't be read (a server with
 * no such route), there are no admin fields and people may add their own.
 */
export function useCustomFieldDefinitions(): CustomFieldDefinitions {
  const query = useQuery({
    queryKey: customFieldsKey,
    queryFn: () => customFieldsApi.list(),
    staleTime: 60_000,
    retry: false,
  });
  return query.data ?? NO_DEFINITIONS;
}

/**
 * The fields the admin offers, as they are now: an item holds the name and type a field had when it
 * was saved, and the page shows the admin's current ones.
 */
export function useAdminFields(): AdminFieldDef[] {
  return useCustomFieldDefinitions().fields;
}

export const vaultKey = ['vault'] as const;

function publish(): void {
  // A write that ends after a lock or sign-out must not bring back the list those removed.
  if (vaultStore.items.size === 0 && queryClient.getQueryData(vaultKey) === undefined) return;
  queryClient.setQueryData(vaultKey, vaultStore.snapshot());
}

// What a restore still has to send, sealed in this browser so it outlives the tab.
const outbox = createOutboxStore(typeof indexedDB === 'undefined' ? undefined : indexedDB, spaceDeps.crypto);
export const keptKey = ['vault-restore'] as const;

// Coordinates full vault syncs with `vaultHooks.chainedSpaces` without deadlocking `deferredSpace`
// against `remember()` or failing open across `410 full-sync-required` resets.
const syncCoordinator = createVaultSyncCoordinator({
  isUnlocked: () => session.getState().status === 'unlocked',
  sync: ({ onReset, onPersonalSynced }) =>
    syncVault(
      {
        ...deps,
        onReset,
        onPersonalSynced: () => {
          // The first time, the person's own items are shown without waiting for the spaces'.
          if (queryClient.getQueryData(vaultKey) === undefined && vaultStore.items.size > 0) publish();
          onPersonalSynced();
        },
      },
      vaultStore,
    ),
  onAfterSync: () => {
    publish();
    // The open change-password requests of the spaces are read again after every sync.
    requestsAfterSync();
    // The ledger now holds all the server serves: check it against the manifests, without waiting.
    manifestKeeper.markComplete();
    void manifestKeeper.verify().then(settleKept).catch(() => undefined);
    // Items an earlier import wrote under names nothing reads are written again, once.
    const account = session.getState().userId;
    if (account) {
      const owner = `user:${account}`;
      // While a restore still has items to send, a rewrite would set the server's copy against them.
      outbox
        .load(account)
        .then((kept) =>
          kept?.items.some((entry) => entry.owner === owner)
            ? false
            : repairImportedItems(deps, vaultStore, owner, () => vaultAsSigned(manifestKeeper, owner)),
        )
        .then(
          (changed) => {
            if (changed) publish();
          },
          // Tried again after the next sync.
          () => undefined,
        );
    }
  },
});

export const vaultQuery = queryOptions({
  queryKey: vaultKey,
  // Locking clears this query while the page is still mounted, so it asks again at once. With the
  // keys gone no item would open, and the unreadable ones would stay in the store at their
  // revision: the sync after the next unlock finds nothing new and never opens them.
  queryFn: () => syncCoordinator.runSync(),
  staleTime: 15_000,
  refetchInterval: 30_000,
});

// Synced chained-space IDs ride in the account's own sealed `settings` item, so a fresh browser
// refuses `/chain: []` for any space previously seen chained on another device or browser.
vaultHooks.chainedSpaces = createVaultChainedSpaceStore({
  ensureSynced: (force) => syncCoordinator.ensureSynced(force),
  getItem: (id) => vaultStore.items.get(id),
  async save(input) {
    const saved = await saveItem(deps, vaultStore, input);
    publish();
    return saved;
  },
});

function restoreEnv(): RestoreEnv {
  const account = session.getState().userId;
  if (!account) throw new Error('the vault is locked');
  return createRestoreEnv({
    account,
    deps,
    store: vaultStore,
    outbox,
    keeper: manifestKeeper,
    sync: syncCoordinator,
    forgetKeys: () => spaceKeys.forget(),
    chain: (space, me) => checkSpaceChain(spaceDeps, space, me),
  });
}

async function putByHere(items: VaultItem[]): Promise<boolean> {
  const account = session.getState().userId;
  return account ? putBy({ account, outbox }, items) : true;
}

/**
 * Seals into this browser what the page holds, before a step a restore can't take back. False when
 * only this page holds it then.
 */
export function putHeldBy(): Promise<boolean> {
  return putByHere(newestOf([...vaultStore.beforeFullSync.values(), ...vaultStore.items.values()]));
}

/** The store epoch whose full read the lists were last checked against for what is put by. */
let checkedEpoch = -1;

/** Lets go of what was put by and the server is seen to have, of owners no restore was said of. */
async function settleKept(): Promise<void> {
  const account = session.getState().userId;
  if (!account || vaultStore.restoring.size > 0) return;
  const kept = await outbox.load(account);
  if (!kept?.items.some((entry) => !(entry.owner in kept.accepted))) {
    restoreOffered.set([]);
    return;
  }
  if (checkedEpoch !== vaultStore.epoch) {
    checkedEpoch = vaultStore.epoch;
    await manifestKeeper.verify(true);
  }
  const { ready, list } = restoreEnv();
  await dropConfirmed({ account, outbox, store: vaultStore, list, ...confirmedBy(manifestKeeper, ready) });
}

/** Sends what was put by, then has the signed lists made anew. */
async function thenRepublish(owners: string[], send: () => Promise<RestoreResult>): Promise<RestoreResult> {
  try {
    const result = await send();
    publish();
    await manifestKeeper.settled();
    // A space left alone keeps its list as it is, and so does an owner whose deletions still wait
    // for an answer: signed now, its list would vouch for them as live.
    const asked = new Set(result.left.filter((entry) => entry.deleted && entry.ask).map((entry) => entry.owner));
    for (const owner of owners) {
      if (!result.waiting?.includes(owner) && !asked.has(owner)) await manifestKeeper.republish(owner);
    }
    void manifestKeeper.verify(true);
    return result;
  } finally {
    void queryClient.invalidateQueries({ queryKey: keptKey });
  }
}

/**
 * The person said the server was restored from a backup. What it serves for these owners is taken
 * as the base, everything is read again, what this page held that is newer is written back, and the
 * signed lists are made anew (restore.ts).
 */
export function acceptRestored(owners: string[], options: { unstored?: boolean } = {}): Promise<RestoreResult> {
  // Nothing rewrites the served copies before what this page holds that is newer has gone back.
  return withoutRepairs(() => thenRepublish(owners, () => restore(restoreEnv(), owners, options)));
}

/** What a restore has still to send from this browser, read now. */
export async function unsentRestore(): Promise<ReadonlyArray<{ owner: string }>> {
  const account = session.getState().userId;
  return account ? ((await outbox.load(account))?.items ?? []) : [];
}

/** What a restore has still to send, and what the person can do about it. */
export function useKept() {
  const vault = useQuery(vaultQuery);
  const query = useQuery({
    queryKey: keptKey,
    queryFn: async () => {
      const account = session.getState().userId;
      return account ? await outbox.load(account) : null;
    },
    enabled: vault.data !== undefined,
    retry: false,
  });
  const owners = Object.keys(query.data?.accepted ?? {});
  const retry = useMutation({
    mutationFn: () => withoutRepairs(() => thenRepublish(owners, () => sendKept(restoreEnv()))),
  });
  const remove = useMutation({
    mutationFn: () => withoutRepairs(() => thenRepublish(owners, () => deleteAgain(restoreEnv()))),
  });
  // Once the deletions are answered without being made, the lists held back for them are signed.
  const answered = (answer: () => Promise<void>) => () =>
    thenRepublish(owners, async () => {
      await answer();
      return { sent: 0, left: [], deletedAgain: [] };
    });
  const leave = useMutation({ mutationFn: answered(() => keepBroughtBack(restoreEnv())) });
  const sendAsked = useMutation({
    mutationFn: () => withoutRepairs(() => thenRepublish(owners, () => sendOld(restoreEnv()))),
  });
  const dropAsked = useMutation({
    mutationFn: () => dropOld(restoreEnv()),
    onSettled: () => queryClient.invalidateQueries({ queryKey: keptKey }),
  });
  const copy = useMutation({
    mutationFn: () => saveAsCopies(restoreEnv()),
    onSettled: () => {
      publish();
      void queryClient.invalidateQueries({ queryKey: keptKey });
    },
  });
  const discard = useMutation({ mutationFn: answered(() => discardKept(restoreEnv())) });
  const held = useSyncExternalStore(restoreOffered.subscribe, restoreOffered.get, restoreOffered.get);
  const offered = held.filter((entry) => !(entry.owner in (query.data?.accepted ?? {})));
  // The copies offered, and no more: accepting what the server serves is the dialog's.
  const settled = () => {
    publish();
    void queryClient.invalidateQueries({ queryKey: keptKey });
  };
  const send = useMutation({
    mutationFn: () => sendOffered(restoreEnv(), offered),
    onSettled: settled,
  });
  const copyOffered = useMutation({
    mutationFn: () => saveAsCopies(restoreEnv(), offered),
    onSettled: settled,
  });
  const drop = useMutation({
    mutationFn: () => discardOffered(restoreEnv(), offered),
    onSettled: () => queryClient.invalidateQueries({ queryKey: keptKey }),
  });
  const aside = useQuery({
    queryKey: [...keptKey, 'aside'],
    queryFn: async () => {
      const account = session.getState().userId;
      return account ? await outbox.aside(account) : 0;
    },
    enabled: vault.data !== undefined,
    retry: false,
  });
  const dropAside = useMutation({
    mutationFn: async () => {
      const account = session.getState().userId;
      if (account) await outbox.dropAside(account);
    },
    onSettled: () => queryClient.invalidateQueries({ queryKey: keptKey }),
  });
  // `all`: what is put by of every owner, the undecided included.
  const all = query.data?.items ?? [];
  return {
    items: unsentOf(query.data ?? null),
    aside: aside.data ?? 0,
    dropAside,
    all,
    offered,
    retry,
    copy,
    discard,
    remove,
    leave,
    send,
    copyOffered,
    drop,
    sendAsked,
    dropAsked,
  };
}

/** Forgets the opened items (on lock and sign-out). */
export function clearVault(): void {
  syncCoordinator.reset();
  vaultStore.reset();
  manifestKeeper.reset();
  spaceKeys.forget();
  forgetKeyFacts();
  // What the person had narrowed the lists to is theirs, not the next person's at this browser.
  vaultFilterStore.reset();
  duplicatesViewStore.reset();
  queryClient.removeQueries({ queryKey: spaceAccessKey });
  queryClient.removeQueries({ queryKey: unlistedKey });
  queryClient.removeQueries({ queryKey: keptKey });
  queryClient.removeQueries({ queryKey: vaultKey });
}
onForget(clearVault);
// What was offered holds the items' content.
onForget(() => restoreOffered.set([]));

export function useVault() {
  const query = useQuery(vaultQuery);
  const all = query.data;
  return useMemo(() => {
    // The report settings item is the account's own data: never listed, counted or linked to.
    const items = (all ?? []).filter((item) => !isHiddenKind(item.kind));
    return {
      /**
       * The items of the hidden kind `settings` (features/reports/settings.ts). The account's own is
       * the one whose id is `settingsItemId(account)`: another one (a member's, an older write) is
       * not it, so the caller picks by id.
       */
      settingsItems: (all ?? []).filter((item) => item.kind === 'settings'),
      /** Every item that was opened, in the Trash or not: what a link is resolved against. */
      all: items,
      active: items.filter((item) => !isTrashed(item)),
      trashed: items.filter(isTrashed),
      isLoading: query.isPending,
      /** Whether the vault was read once, so that nothing in it means it is empty. */
      isKnown: all !== undefined,
      error: query.error,
      refetch: query.refetch,
    };
  }, [all, query.isPending, query.error, query.refetch]);
}

export interface SidebarCounts extends KindCounts {
  /** Items in the Trash. */
  trashed: number;
  /** False until the vault was read once: the numbers are not known, not nought. */
  isKnown: boolean;
}

/**
 * The numbers the sidebar shows: every item, how many of each kind (by stored kind id: `login`,
 * `otp`, `backup-codes`…; a kind with none is absent, so read `byKind[kind] ?? 0`) and how many
 * are in the Trash. Items in the Trash count in neither the total nor a kind.
 */
export function useKindCounts(): SidebarCounts {
  const { active, trashed, isKnown } = useListedVault();
  return useMemo(
    () => ({ ...countByKind(active), trashed: trashed.length, isKnown }),
    [active, trashed, isKnown],
  );
}

/** How soon a read of the spaces that didn't get through is tried again. */
const ACCESS_AGAIN_MS = 15_000;

/** What the person may do in every space (features/spaces/access.ts), read once for all that asks. */
const accessQuery = {
  queryKey: spaceAccessKey,
  queryFn: () => loadSpaceAccess(spaceDeps, queryClient.getQueryData<SpaceAccess>(spaceAccessKey)),
  staleTime: 60_000,
  refetchInterval: ({ state }: { state: { data: SpaceAccess | undefined; status: string } }) =>
    state.status === 'error' || state.data?.partial === true ? ACCESS_AGAIN_MS : false,
} as const;
const writableOf = (access: SpaceAccess) => access.writable;
const shownOf = (access: SpaceAccess) => access.shown;
const heldOf = (access: SpaceAccess) => access.held;

/** The collections of the account's spaces that a new item may be saved to. */
export function useWritableCollections() {
  return useQuery({ ...accessQuery, select: writableOf });
}

/**
 * Whether this person may change an item: always one of the account's own vault, and one of a
 * space when they may edit its collection. While the collections load the answer is yes, and the
 * server has the last word (writeAccess.ts).
 */
export function useCanWrite(): (item: VaultItem) => boolean {
  const collections = useWritableCollections();
  return useMemo(() => (item) => canWriteItem(item, collections.data), [collections.data]);
}

/** The collections of the account's spaces whose passwords this person may read. */
export function useShownCollections() {
  return useQuery({ ...accessQuery, select: shownOf });
}

/** The items to list: `useVault`'s without those of a space's collections not shared with this person (`isListed`). */
export function useListedVault() {
  const vault = useVault();
  const { data: held } = useQuery({ ...accessQuery, select: heldOf });
  return useMemo(() => {
    const listed = (item: VaultItem) => isListed(item, held);
    return { ...vault, active: vault.active.filter(listed), trashed: vault.trashed.filter(listed) };
  }, [vault, held]);
}

/**
 * Whether a space hides an item's secrets from this person: the password of a login, and the hidden
 * custom fields of any item (features/reports/hidden.ts). It fails closed: yes for every item of a space
 * until the spaces have been read. The person holds the key all the same, so this guards against
 * a look over the shoulder and careless copying, not against them.
 */
export function useHidesSecrets(): (item: VaultItem) => boolean {
  const { data } = useShownCollections();
  return useCallback((item) => isPasswordHidden(item, data), [data]);
}

export function useVaultItem(id: string | undefined): {
  item: VaultItem | undefined;
  isLoading: boolean;
} {
  const query = useQuery(vaultQuery);
  // The account's settings item is not an item to open: its address finds nothing.
  const item = useMemo(() => findShownItem(query.data, id), [query.data, id]);
  return { item, isLoading: query.isPending };
}

/** A stale write means another app changed the item first: reload, then let the person retry. */
async function afterFailure(): Promise<void> {
  await queryClient.invalidateQueries({ queryKey: vaultKey });
}

/**
 * Reads the vault again, after a write whose answer was lost. Twice: the first may join a sync
 * that began before the write. False when the server can't be read.
 */
export async function readBack(): Promise<boolean> {
  try {
    await syncCoordinator.runSync();
    await syncCoordinator.runSync();
    publish();
    return true;
  } catch {
    return false;
  }
}

export function useVaultActions() {
  const save = useMutation({
    mutationFn: (input: SaveInput) => saveItem(deps, vaultStore, input),
    onSuccess: (saved, input) => {
      publish();
      // A new password for a login of a space answers the request to change it.
      requestsAfterSave(saved, input.existing);
    },
    onError: afterFailure,
  });
  const trash = useMutation({
    mutationFn: (item: VaultItem) => trashItem(deps, vaultStore, item),
    onSuccess: publish,
    onError: afterFailure,
  });
  const restore = useMutation({
    mutationFn: (item: VaultItem) => restoreItem(deps, vaultStore, item),
    onSuccess: publish,
    onError: afterFailure,
  });
  const remove = useMutation({
    mutationFn: (item: VaultItem) => deleteForGood(deps, vaultStore, item),
    onSuccess: publish,
    onError: afterFailure,
  });
  const empty = useMutation({
    mutationFn: (items: VaultItem[]) => emptyTrash(deps, vaultStore, items),
    onSuccess: publish,
    onError: afterFailure,
  });
  // Links are two-way: both items are written in one batch, so a link is on both or on neither.
  const link = useMutation({
    mutationFn: async ({ a, b, linked }: { a: VaultItem; b: VaultItem; linked: boolean }) => {
      const inputs = linked ? linkInputs(a, b) : unlinkInputs(a, b);
      if (inputs.length > 0) await saveBatch(deps, vaultStore, inputs);
    },
    onSuccess: publish,
    onError: afterFailure,
  });
  const move = useMutation({
    mutationFn: ({
      item,
      target,
      linked,
      writable,
      keyHidden,
    }: {
      item: VaultItem;
      target: MoveTarget;
      linked: VaultItem[];
      writable: boolean;
      /** A passkey of a space whose key this person's grants hide: it can't leave the space. */
      keyHidden?: boolean;
    }) => moveItem(deps, vaultStore, item, target, { linked, writable, keyHidden, files: itemFiles, refresh: readBack }),
    onSuccess: publish,
    onError: afterFailure,
  });
  // Several items in one batch, all or none (a dismissal on every member of a reuse group).
  const saveMany = useMutation({
    mutationFn: async (inputs: SaveInput[]) => {
      // All or none while they fit one request; a longer list goes in several.
      const size = (input: SaveInput) => writeBytes({ ...input.existing?.data, ...input.fields });
      for (const batch of inBatches(inputs.map((input) => [input]), size)) await saveBatch(deps, vaultStore, batch);
    },
    onSuccess: publish,
    onError: afterFailure,
  });
  return { save, saveMany, trash, restore, remove, empty, link, move, readBack };
}

export const unlistedKey = ['vault-unlisted'] as const;

/**
 * The items the apps can't see because nothing signed names them, and the write that keeps them
 * (repair.ts). Looked for again after each sync.
 */
export function useUnlisted() {
  const vault = useQuery(vaultQuery);
  const query = useQuery({
    queryKey: [...unlistedKey, vault.dataUpdatedAt],
    queryFn: () =>
      findUnlisted(
        { ...deps, repairable: (owner, items) => manifestKeeper.repairable(owner, items) },
        vaultStore,
      ),
    enabled: vault.data !== undefined,
    placeholderData: (previous: VaultItem[] | undefined) => previous,
    retry: false,
  });
  const keep = useMutation({
    mutationFn: (items: VaultItem[]) => keepUnlisted(deps, vaultStore, items),
    onSuccess: publish,
    onError: afterFailure,
  });
  return { items: query.data ?? [], keep };
}

/** The deletions that came without a signature, and the person's say over each. */
export function useUnsignedDeletions() {
  const vault = useQuery(vaultQuery);
  const items = useMemo(() => (vault.data === undefined ? [] : findDeletions(vaultStore)), [vault.data, vault.dataUpdatedAt]);
  const keep = useMutation({
    mutationFn: (deletion: UnsignedDeletion) => keepDeleted(deps, vaultStore, deletion),
    onSuccess: publish,
    onError: afterFailure,
  });
  const remove = useMutation({
    mutationFn: (deletion: UnsignedDeletion) => confirmDeletion(deps, vaultStore, deletion),
    onSuccess: publish,
    onError: afterFailure,
  });
  return { items, keep, remove };
}

/** The items held back by a space's server or keys, and the person's say over each. */
export function useHeldItems() {
  const vault = useQuery(vaultQuery);
  const items = useMemo(() => (vault.data === undefined ? [] : findHeld(vaultStore)), [vault.data, vault.dataUpdatedAt]);
  const keep = useMutation({
    mutationFn: (held: UnsignedDeletion) => keepHeld(deps, vaultStore, held),
    onSuccess: publish,
    onError: afterFailure,
  });
  const remove = useMutation({
    mutationFn: (held: UnsignedDeletion) => confirmDeletion(deps, vaultStore, held),
    onSuccess: publish,
    onError: afterFailure,
  });
  return { items, keep, remove };
}

/** The older copies of deleted items that came back, and the person's say over each. */
export function useOldCopies() {
  const vault = useQuery(vaultQuery);
  const query = useQuery({
    queryKey: ['vault-old-copies', vault.dataUpdatedAt],
    queryFn: () => findOldCopies(deps, vaultStore),
    enabled: vault.data !== undefined,
    placeholderData: (previous: UnsignedDeletion[] | undefined) => previous,
    retry: false,
  });
  const keep = useMutation({
    mutationFn: (copy: UnsignedDeletion) => keepOldCopy(deps, vaultStore, copy),
    onSuccess: publish,
    onError: afterFailure,
  });
  const remove = useMutation({
    mutationFn: (copy: UnsignedDeletion) => confirmDeletion(deps, vaultStore, copy),
    onSuccess: publish,
    onError: afterFailure,
  });
  return { items: query.data ?? [], keep, remove };
}

/** Stable text fields for a form: only strings the form owns. */
export function fieldsOf(data: ItemData | null | undefined, keys: string[]): Record<string, string> {
  const out: Record<string, string> = {};
  for (const key of keys) {
    const value = data?.[key];
    out[key] = typeof value === 'string' ? value : '';
  }
  return out;
}

export const useRefreshVault = () =>
  useCallback(() => queryClient.invalidateQueries({ queryKey: vaultKey }), []);
