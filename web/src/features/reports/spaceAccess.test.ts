import { describe, expect, it } from 'vitest';
import type { CollectionPermission, GrantDto, GroupDto, MemberDto, SpaceRole, SpaceViewDto } from '@/api/spaces';
import { canManageCollection, canRunSpaceReport, hidesPasswordsFrom, isSpaceAdmin, spaceReportScope } from './spaceAccess';

const ME = '00000000-0000-4000-8000-00000000000a';
const OTHER = '00000000-0000-4000-8000-00000000000b';
const TEAM = '00000000-0000-4000-8000-0000000000c1';
const [BANK, MAIL, ARCHIVE] = ['coll-bank', 'coll-mail', 'coll-archive'];

function me(role: SpaceRole, state: MemberDto['state'] = 'confirmed'): MemberDto {
  return {
    user: ME,
    role,
    custom: [],
    state,
    invitedBy: OTHER,
    invitedAt: 0,
    acceptedAt: 0,
    sealedSpaceKey: null,
    keyVersion: 1,
    confirmation: null,
    revokedAt: null,
  };
}

const grant = (collection: string, permission: CollectionPermission, grantee = `user:${ME}`): GrantDto => ({ collection, grantee, permission });

function view(role: SpaceRole, grants: GrantDto[] = [], state: MemberDto['state'] = 'confirmed'): Pick<SpaceViewDto, 'me' | 'grants' | 'collections'> {
  return {
    me: me(role, state),
    grants,
    collections: [BANK, MAIL, ARCHIVE].map((id) => ({ id, parent: null, name: id, keyVersion: 1, staleSince: null })),
  };
}

const groups: GroupDto[] = [{ id: TEAM, name: 'Team', members: [ME] }];

describe('who manages a space', () => {
  it('is a confirmed Owner or Admin, whatever grants they hold', () => {
    expect(isSpaceAdmin(view('owner'))).toBe(true);
    expect(isSpaceAdmin(view('admin', [grant(BANK, 'view')]))).toBe(true);
  });

  it('is not a Member, a Custom member, or an Admin who is only invited', () => {
    expect(isSpaceAdmin(view('member', [grant(BANK, 'manage')]))).toBe(false);
    expect(isSpaceAdmin(view('custom'))).toBe(false);
    expect(isSpaceAdmin(view('admin', [], 'invited'))).toBe(false);
    expect(isSpaceAdmin(view('owner', [], 'accepted'))).toBe(false);
  });
});

describe('who manages a collection', () => {
  it('is an Owner or Admin for every collection, and for an item whose collection is not known', () => {
    for (const role of ['owner', 'admin'] as const) {
      expect(canManageCollection(view(role), groups, BANK)).toBe(true);
      expect(canManageCollection(view(role), groups, undefined)).toBe(true);
    }
  });

  it('is a member with manage on it, directly or through a group, and no other collection', () => {
    expect(canManageCollection(view('member', [grant(BANK, 'manage')]), groups, BANK)).toBe(true);
    expect(canManageCollection(view('member', [grant(BANK, 'manage')]), groups, MAIL)).toBe(false);
    expect(canManageCollection(view('custom', [grant(MAIL, 'manage', `group:${TEAM}`)]), groups, MAIL)).toBe(true);
  });

  it('is not a member with view, edit or a hide-passwords grant, or no grant at all', () => {
    for (const permission of ['view', 'view-hide-passwords', 'edit', 'edit-hide-passwords'] as const) {
      expect(canManageCollection(view('member', [grant(BANK, permission)]), groups, BANK), permission).toBe(false);
    }
    expect(canManageCollection(view('member'), groups, BANK)).toBe(false);
  });

  it('does not count another member\'s grant, a group the person is not in, or an item of an unknown collection', () => {
    const grants = [grant(BANK, 'manage', `user:${OTHER}`), grant(MAIL, 'manage', 'group:someone-elses')];
    expect(canManageCollection(view('member', grants), groups, BANK)).toBe(false);
    expect(canManageCollection(view('member', grants), groups, MAIL)).toBe(false);
    expect(canManageCollection(view('member', [grant(BANK, 'manage')]), groups, undefined)).toBe(false);
  });

  it('is nobody who is not confirmed, even with the grant', () => {
    expect(canManageCollection(view('member', [grant(BANK, 'manage')], 'accepted'), groups, BANK)).toBe(false);
  });

  it('combines the grants: manage by one of them is enough', () => {
    const grants = [grant(BANK, 'view'), grant(BANK, 'manage', `group:${TEAM}`)];
    expect(canManageCollection(view('member', grants), groups, BANK)).toBe(true);
  });
});

describe('who runs a space report', () => {
  it('is a manager of the space or of at least one collection', () => {
    expect(canRunSpaceReport(view('owner'), groups)).toBe(true);
    expect(canRunSpaceReport(view('member', [grant(ARCHIVE, 'manage')]), groups)).toBe(true);
    expect(canRunSpaceReport(view('member', [grant(ARCHIVE, 'edit')]), groups)).toBe(false);
    expect(canRunSpaceReport(view('member'), groups)).toBe(false);
  });
});

describe('hidden passwords', () => {
  it('is a collection the person has access to and every grant they hold of hides them', () => {
    expect(hidesPasswordsFrom(view('member', [grant(BANK, 'view-hide-passwords')]), groups, BANK)).toBe(true);
    expect(hidesPasswordsFrom(view('member', [grant(BANK, 'edit-hide-passwords'), grant(BANK, 'view-hide-passwords', `group:${TEAM}`)]), groups, BANK)).toBe(true);
    // One grant that shows them is enough to see them.
    expect(hidesPasswordsFrom(view('member', [grant(BANK, 'view-hide-passwords'), grant(BANK, 'view', `group:${TEAM}`)]), groups, BANK)).toBe(false);
    expect(hidesPasswordsFrom(view('member', [grant(BANK, 'manage')]), groups, BANK)).toBe(false);
  });

  it('is not a collection with no grant, an unknown collection, or another member\'s grant', () => {
    expect(hidesPasswordsFrom(view('member'), groups, BANK)).toBe(false);
    expect(hidesPasswordsFrom(view('member', [grant(BANK, 'view-hide-passwords')]), groups, undefined)).toBe(false);
    expect(hidesPasswordsFrom(view('member', [grant(BANK, 'view-hide-passwords', `user:${OTHER}`)]), groups, BANK)).toBe(false);
  });
});

describe('the scope of a report', () => {
  const items = [
    { id: 'i-bank', collectionId: BANK },
    { id: 'i-mail', collectionId: MAIL },
    { id: 'i-archive', collectionId: ARCHIVE },
    { id: 'i-unknown' },
  ];

  it('covers every item of an Owner, and hides nothing', () => {
    const scope = spaceReportScope(view('owner'), groups, items);
    expect([...scope.itemIds].sort()).toEqual(['i-archive', 'i-bank', 'i-mail', 'i-unknown']);
    expect(scope.hiddenPasswordIds.size).toBe(0);
  });

  it('covers every item of an Admin, and hides the passwords their grants hide', () => {
    const scope = spaceReportScope(view('admin', [grant(MAIL, 'view-hide-passwords')]), groups, items);
    expect(scope.itemIds.size).toBe(4);
    expect([...scope.hiddenPasswordIds]).toEqual(['i-mail']);
  });

  it('covers only the collections a member manages', () => {
    const scope = spaceReportScope(view('member', [grant(BANK, 'manage'), grant(MAIL, 'edit')]), groups, items);
    expect([...scope.itemIds]).toEqual(['i-bank']);
    expect(scope.hiddenPasswordIds.size).toBe(0);
  });

  it('covers nothing for a member who manages nothing, even where their passwords are hidden', () => {
    const scope = spaceReportScope(view('member', [grant(BANK, 'view-hide-passwords')]), groups, items);
    expect(scope.itemIds.size).toBe(0);
    expect(scope.hiddenPasswordIds.size).toBe(0);
  });

  it('leaves out the items it is not given', () => {
    const scope = spaceReportScope(view('owner'), groups, [{ id: 'only', collectionId: BANK }]);
    expect([...scope.itemIds]).toEqual(['only']);
  });
});
