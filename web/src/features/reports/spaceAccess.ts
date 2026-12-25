// Who may run a space's report, and over which items (docs/security-reports.md of kemlock-core,
// section 13.1). The server has no manager role: a manager is a confirmed Owner or Admin of the space,
// or, for the items of one collection, a confirmed member whose grants of it (direct and by group,
// combined) give `manage`. The server enforces the same rule when it takes a change-password request;
// the client applies it to decide what to show.
//
// Items whose password the person's grants hide stay in the report with their password hidden: the
// password checks skip them and the site checks still apply. The rule fails closed, as the apps' `hides`
// does, and the role never exempts (`hidesPasswordsFrom`).
import type { CollectionPermission, GroupDto, SpaceViewDto } from '@/api/spaces';

/** What a space's data gives of the person: their role and state, the grants and the groups. */
export type SpaceAccessView = Pick<SpaceViewDto, 'me' | 'grants'>;
type Groups = ReadonlyArray<Pick<GroupDto, 'id' | 'members'>>;

const HIDING: readonly CollectionPermission[] = ['view-hide-passwords', 'edit-hide-passwords'];

/** The permissions the person holds of `collection`, direct and by group; none for no grant at all. */
function held(view: SpaceAccessView, groups: Groups, collection: string): CollectionPermission[] {
  const { user } = view.me;
  return view.grants.flatMap((grant) => {
    if (grant.collection !== collection) return [];
    const [kind, id] = grant.grantee.split(':');
    if (kind === 'user' && id === user) return [grant.permission];
    if (kind === 'group' && groups.find((group) => group.id === id)?.members.includes(user)) return [grant.permission];
    return [];
  });
}

/** Whether the person holds any grant of `collection`, direct or by group: its key is then sealed to them. */
export function holdsCollection(view: SpaceAccessView, groups: Groups, collection: string): boolean {
  return held(view, groups, collection).length > 0;
}

/** Whether the person is a confirmed Owner or Admin of the space: they manage every collection's items. */
export function isSpaceAdmin(view: Pick<SpaceViewDto, 'me'>): boolean {
  return view.me.state === 'confirmed' && (view.me.role === 'owner' || view.me.role === 'admin');
}

/**
 * Whether the person manages the items of `collection`: a space Owner or Admin, or a confirmed member with
 * `manage` on it. An undefined collection (an item whose collection is not known here) is managed only by
 * an Owner or Admin.
 */
export function canManageCollection(view: SpaceAccessView, groups: Groups, collection: string | undefined): boolean {
  if (isSpaceAdmin(view)) return true;
  if (collection === undefined || view.me.state !== 'confirmed') return false;
  return held(view, groups, collection).includes('manage');
}

/** Whether the person runs a space report at all: they manage the space, or at least one collection of it. */
export function canRunSpaceReport(view: SpaceAccessView & Pick<SpaceViewDto, 'collections'>, groups: Groups): boolean {
  if (isSpaceAdmin(view)) return true;
  return view.collections.some((collection) => canManageCollection(view, groups, collection.id));
}

/**
 * Whether the passwords of an item in `collection` are hidden from the person. It fails closed, as the apps'
 * `HiddenPasswords.hides` and core do (section 13.1), and the role never exempts: an Owner or Admin is hidden
 * from like anyone.
 *
 * - For a known `collection`: hidden when the person holds no grant of it (no access, or a collection that is
 *   not in the space), or when every grant they hold of it hides passwords (grants combine, direct and by
 *   group). Shown when some grant does not hide them.
 * - For an unknown one (`undefined` or empty: its collection has not loaded, or a gap in the space's data):
 *   hidden when the person holds no collection at all, or every collection they hold hides passwords. Shown
 *   only when some collection they hold lets them read passwords. `view.collections` are the collections the
 *   space has; without them the person holds none.
 */
export function hidesPasswordsFrom(
  view: SpaceAccessView & { collections?: ReadonlyArray<{ id: string }> },
  groups: Groups,
  collection: string | undefined,
): boolean {
  const hides = (grants: CollectionPermission[]) => grants.length === 0 || grants.every((permission) => HIDING.includes(permission));
  if (collection !== undefined && collection !== '') return hides(held(view, groups, collection));
  const mine = (view.collections ?? []).map((each) => held(view, groups, each.id)).filter((grants) => grants.length > 0);
  return mine.length === 0 || mine.every((grants) => hides(grants));
}

/** What a person's space report covers. */
export interface SpaceReportScope {
  /** The items the person manages. */
  itemIds: Set<string>;
  /** Among them, those whose password the person's grants hide. */
  hiddenPasswordIds: Set<string>;
}

/**
 * The items of `items` that the person manages, and among them those whose password is hidden from them
 * (`hidesPasswordsFrom`). An item whose collection is not known is covered for an Owner or Admin and left out
 * for anyone else.
 */
export function spaceReportScope(
  view: SpaceAccessView & Pick<SpaceViewDto, 'collections'>,
  groups: Groups,
  items: ReadonlyArray<{ id: string; collectionId?: string | undefined }>,
): SpaceReportScope {
  const itemIds = new Set<string>();
  const hiddenPasswordIds = new Set<string>();
  for (const item of items) {
    if (!canManageCollection(view, groups, item.collectionId)) continue;
    itemIds.add(item.id);
    if (hidesPasswordsFrom(view, groups, item.collectionId)) hiddenPasswordIds.add(item.id);
  }
  return { itemIds, hiddenPasswordIds };
}
