// Passwords a space rule hides from this person (docs/security-reports.md of kemlock-core, sections 1 and
// 13.1): a collection granted `view-hide-passwords` or `edit-hide-passwords`, or one the person holds no
// grant of. The rule fails closed, like the apps'. The reports never see such a password: they get
// `password: null` for it, so it is neither compared for reuse nor sent to Pwned Passwords. The rest of the
// vault neither shows nor copies it, nor the item's hidden custom fields, and keeps the item in its space.
import type { GroupDto, SpaceViewDto } from '@/api/spaces';
import type { SpaceDeps } from '@/features/spaces/model';
import { type VaultItem, spaceOf } from '@/features/vault/vault';
import { hidesPasswordsFrom } from './spaceAccess';

/**
 * The `spaceId:collectionId` of every collection of a space whose passwords the person may read, and
 * `spaceId:` (an empty collection) when the rule for an item whose collection is unknown shows them. The
 * rule is `hidesPasswordsFrom`: it fails closed, grants decide and the role never exempts. Anything not in
 * the set is hidden, so a collection the space does not have is too.
 */
export function shownCollections(
  space: string,
  view: Pick<SpaceViewDto, 'me' | 'grants' | 'collections'>,
  groups: ReadonlyArray<Pick<GroupDto, 'id' | 'members'>>,
): Set<string> {
  const shown = new Set<string>();
  for (const collection of view.collections) {
    if (!hidesPasswordsFrom(view, groups, collection.id)) shown.add(`${space}:${collection.id}`);
  }
  if (!hidesPasswordsFrom(view, groups, undefined)) shown.add(`${space}:`);
  return shown;
}

/** The collections of the person's spaces whose passwords they may read (`shownCollections`), over every confirmed space. */
export async function loadShownCollections(deps: Pick<SpaceDeps, 'api'>): Promise<Set<string>> {
  const shown = new Set<string>();
  for (const summary of await deps.api.list()) {
    if (summary.member.state !== 'confirmed') continue;
    const view = await deps.api.get(summary.space.id);
    for (const key of shownCollections(summary.space.id, view, view.groups)) shown.add(key);
  }
  return shown;
}

/**
 * Whether an item's password is hidden from this person. An item of a space is taken as hidden until the
 * answer is known (`shown` undefined), and stays hidden unless its collection is one whose passwords the
 * person may read, so no password is read before then, or on a gap.
 */
export function isPasswordHidden(item: Pick<VaultItem, 'owner' | 'collectionId'>, shown: ReadonlySet<string> | undefined): boolean {
  const space = spaceOf(item.owner);
  if (space === null) return false;
  if (shown === undefined) return true;
  return !shown.has(`${space}:${item.collectionId ?? ''}`);
}
