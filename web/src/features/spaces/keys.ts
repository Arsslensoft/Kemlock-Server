// What writing an item into a space needs: the space key and the collection keys sealed to this
// account, opened in the worker, and the list of collections this account may write to. No React in
// here, so it is tested with fakes.
//
// An item of a space is sealed under the key of its collection (docs/crypto.md leaves the key
// wrap's choice open; see crates/kemlock-wasm/src/spaces.rs), so a member who holds a collection
// holds exactly its items. The server decides who may write (edit on the collection); this list
// only keeps the form from offering what is certain to be refused.
import type { CollectionPermission, GroupDto, SpaceViewDto } from '@/api/spaces';
import { decodeB64 } from '@/lib/b64url';
import { spaceWritesHeld } from '@/spaces/holds';
import { lazyContext, openUnchainedKeys, openedReadOnlyReason, signedInAccount } from './boxes';
import { checkSpaceChain, openChainedKeys, overlayChain } from './chain';
import type { SpaceDeps } from './model';

const EDIT: CollectionPermission[] = ['edit', 'edit-hide-passwords', 'manage'];

/**
 * Opens the space key and every collection key sealed to this account, and returns the space.
 * A space with a chain opens them through it (at the chain's version, under its commitments) and
 * comes back as the chain gives it; one whose chain isn't verified, or waits for first contact,
 * opens nothing and throws.
 */
export async function openSpaceKeys(deps: SpaceDeps, spaceId: string): Promise<SpaceViewDto> {
  return (await openSpaceKeysRead(deps, spaceId)).view;
}

/**
 * As `openSpaceKeys`, and says which keys were opened from boxes with no signature (`space`, or
 * `collection:<id>`): those are read-only, the worker seals and writes nothing under them.
 */
export async function openSpaceKeysRead(
  deps: SpaceDeps,
  spaceId: string,
): Promise<{ view: SpaceViewDto; readOnly: string[] }> {
  const view = await deps.api.get(spaceId);
  const me = signedInAccount(deps, view.me.user);
  const trust = await checkSpaceChain(deps, spaceId, me);
  if (trust.kind === 'unverified' || trust.kind === 'first-contact') {
    throw new Error("the space can't be checked");
  }
  if (trust.kind === 'verified') {
    const opened = await openChainedKeys(deps, spaceId, trust.view, view);
    const chained = overlayChain(view, [], trust.view).view;
    return {
      view: { ...chained, collectionKeys: view.collectionKeys.filter((c) => opened.has(c.collection)) },
      readOnly: [],
    };
  }
  // Every key opens only after the member who sealed it is checked and has signed it (boxes.ts). The
  // roster is read from the server only when a box has to be checked.
  const readOnly = await openUnchainedKeys(
    {
      ...lazyContext(deps, spaceId, me),
      access: async () => ({ grants: view.grants, groups: view.groups }),
    },
    { me: view.me, spaceKeyVersion: view.space.keyVersion, collectionKeys: view.collectionKeys },
  );
  return { view, readOnly };
}

/**
 * A loader for `VaultDeps.ensureSpaceKeys`: opens a space's keys once while they are held, and
 * asks for them at most once in a sync, however many items don't open (`newSync` begins one):
 * a failure is remembered until then, and `reload` reads keys opened by an earlier sync again,
 * since they may have been replaced or granted since. `forget` drops the memory when the vault
 * locks, because the worker forgets the keys then.
 */
export function createSpaceKeyLoader(deps: SpaceDeps) {
  const loaded = new Map<string, Promise<void>>();
  const unsignedKeys = new Map<string, Set<string>>();
  /** The spaces asked for since the sync began, and those whose keys did not open. */
  const asked = new Set<string>();
  const failed = new Set<string>();
  const open = (spaceId: string): Promise<void> => {
    const pending = openSpaceKeysRead(deps, spaceId).then(({ readOnly }) => {
      if (readOnly.length > 0) unsignedKeys.set(spaceId, new Set(readOnly));
      else unsignedKeys.delete(spaceId);
    });
    asked.add(spaceId);
    pending.catch(() => failed.add(spaceId));
    loaded.set(spaceId, pending);
    return pending;
  };
  return {
    ensure(spaceId: string): Promise<void> {
      return loaded.get(spaceId) ?? open(spaceId);
    },
    reload(spaceId: string): Promise<void> {
      const pending = loaded.get(spaceId);
      return pending && asked.has(spaceId) ? pending : open(spaceId);
    },
    newSync(): void {
      for (const spaceId of failed) loaded.delete(spaceId);
      failed.clear();
      asked.clear();
    },
    isUnsignedKey(spaceId: string, collectionId?: string): boolean {
      const keys = unsignedKeys.get(spaceId);
      if (!keys || keys.size === 0) return false;
      return keys.has('space') || (collectionId !== undefined && keys.has(`collection:${collectionId}`));
    },
    forget(): void {
      loaded.clear();
      unsignedKeys.clear();
      asked.clear();
      failed.clear();
    },
  };
}

export interface WritableCollection {
  spaceId: string;
  spaceName: string;
  collectionId: string;
  collectionName: string;
  /**
   * Whether this account's grants of the collection hide passwords from it (`collectionHidesPasswords`).
   * Unknown reads as hidden, where it matters (a passkey's private key never leaves the space for it).
   */
  hidesPasswords?: boolean;
}

const HIDES: CollectionPermission[] = ['view-hide-passwords', 'edit-hide-passwords'];

/**
 * Whether `user`'s grants of `collection`, direct and through a group, hide passwords from them. It fails
 * closed, as the apps' rule does: with no grant at all the passwords count as hidden, and they are shown
 * only when some grant of the collection doesn't hide them (the more permissive grant wins).
 */
export function collectionHidesPasswords(
  view: Pick<SpaceViewDto, 'me' | 'grants'>,
  groups: Array<Pick<GroupDto, 'id' | 'members'>>,
  collection: string,
): boolean {
  const { user } = view.me;
  const mine = view.grants.filter((grant) => {
    if (grant.collection !== collection) return false;
    const [kind, id] = grant.grantee.split(':');
    if (kind === 'user') return id === user;
    if (kind === 'group') return groups.find((g) => g.id === id)?.members.includes(user) ?? false;
    return false;
  });
  return mine.every((grant) => HIDES.includes(grant.permission));
}

/** Whether a grant, directly or through a group, lets `user` edit `collection`. */
export function canEditCollection(
  view: Pick<SpaceViewDto, 'me' | 'grants'>,
  groups: Array<Pick<GroupDto, 'id' | 'members'>>,
  collection: string,
): boolean {
  const { role, user } = view.me;
  if (role === 'owner' || role === 'admin') return true;
  return view.grants.some((grant) => {
    if (grant.collection !== collection || !EDIT.includes(grant.permission)) return false;
    const [kind, id] = grant.grantee.split(':');
    if (kind === 'user') return id === user;
    if (kind === 'group') return groups.find((g) => g.id === id)?.members.includes(user) ?? false;
    return false;
  });
}

/**
 * The collections of the spaces this account belongs to that it holds a key for and may edit, with
 * their names opened. A space whose keys do not open is left out, not an error.
 */
export async function loadWritableCollections(deps: SpaceDeps): Promise<WritableCollection[]> {
  const summaries = await deps.api.list();
  const out: WritableCollection[] = [];
  for (const summary of summaries) {
    if (summary.member.state !== 'confirmed' || !summary.member.sealedSpaceKey) continue;
    const spaceId = summary.space.id;
    try {
      const { view, readOnly } = await openSpaceKeysRead(deps, spaceId);
      // Nothing is written while a restored server's brought-back member is in the space.
      if (spaceWritesHeld(spaceId)) continue;
      // A read-only space key (unsigned, untrusted sealer, or former member) offers nothing for writing.
      if (readOnly.includes('space') || openedReadOnlyReason(spaceId) !== undefined) continue;
      const held = new Set(view.collectionKeys.map((copy) => copy.collection));
      const name = (kind: 'space' | 'collection', id: string, sealed: string) =>
        deps.crypto.openName({
          spaceId,
          keyVersion: view.space.keyVersion,
          kind,
          id,
          ciphertext: decodeB64(sealed),
        });
      const spaceName = await name('space', spaceId, view.space.name);
      for (const collection of view.collections) {
        if (!held.has(collection.id) || !canEditCollection(view, view.groups, collection.id)) continue;
        // A key opened read-only (unsigned, untrusted sealer, or former member) is not offered for writing.
        if (
          readOnly.includes(`collection:${collection.id}`) ||
          openedReadOnlyReason(spaceId, collection.id) !== undefined
        ) {
          continue;
        }
        out.push({
          spaceId,
          spaceName,
          collectionId: collection.id,
          collectionName: await name('collection', collection.id, collection.name),
          hidesPasswords: collectionHidesPasswords(view, view.groups, collection.id),
        });
      }
    } catch {
      // This space's keys did not open here: it offers nothing, and the others still do.
    }
  }
  return out;
}
