// Passwords a space rule hides from this person (docs/security-reports.md, section 1): a collection
// granted `view-hide-passwords` or `edit-hide-passwords`. The reports never see such a password: they
// get `password: null` for it, so it is neither compared for reuse nor sent to Pwned Passwords.
import type { GroupDto, SpaceViewDto } from '@/api/spaces';
import type { SpaceDeps } from '@/features/spaces/model';
import { type VaultItem, spaceOf } from '@/features/vault/vault';

const HIDING = ['view-hide-passwords', 'edit-hide-passwords'];

/**
 * Whether the person's access to `collection` hides passwords: they hold grants on it, directly or
 * through a group, and every one of them hides (docs/crypto.md, "Access"). Grants decide and the role
 * never exempts: an Owner or Admin whose only grants of a collection hide passwords has them hidden, as
 * in the app and core, and one with no grant of it has nothing hidden.
 */
export function hidesPasswords(
  view: Pick<SpaceViewDto, 'me' | 'grants'>,
  groups: ReadonlyArray<Pick<GroupDto, 'id' | 'members'>>,
  collection: string,
): boolean {
  const { user } = view.me;
  const mine = view.grants.filter((grant) => {
    if (grant.collection !== collection) return false;
    const [kind, id] = grant.grantee.split(':');
    if (kind === 'user') return id === user;
    if (kind === 'group') return groups.find((group) => group.id === id)?.members.includes(user) ?? false;
    return false;
  });
  return mine.length > 0 && mine.every((grant) => HIDING.includes(grant.permission));
}

/** `spaceId:collectionId` of every collection of the person's spaces whose passwords are hidden from them. */
export async function loadHiddenCollections(deps: Pick<SpaceDeps, 'api'>): Promise<Set<string>> {
  const hidden = new Set<string>();
  for (const summary of await deps.api.list()) {
    if (summary.member.state !== 'confirmed') continue;
    const view = await deps.api.get(summary.space.id);
    for (const collection of view.collections) {
      if (hidesPasswords(view, view.groups, collection.id)) hidden.add(`${summary.space.id}:${collection.id}`);
    }
  }
  return hidden;
}

/**
 * Whether an item's password is hidden from this person. An item of a space is taken as hidden until
 * the answer is known (`hidden` undefined), so no password is read before then.
 */
export function isPasswordHidden(item: Pick<VaultItem, 'owner' | 'collectionId'>, hidden: ReadonlySet<string> | undefined): boolean {
  const space = spaceOf(item.owner);
  if (space === null) return false;
  if (hidden === undefined) return true;
  return hidden.has(`${space}:${item.collectionId ?? ''}`);
}
