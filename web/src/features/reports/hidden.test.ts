import { describe, expect, it, vi } from 'vitest';
import type { CollectionDto, GrantDto, MemberDto, SpaceSummaryDto, SpaceViewDto } from '@/api/spaces';
import { isListed, isPasswordHidden, loadCollectionAccess, shownCollections } from './hidden';

const me = (role: MemberDto['role']) => ({ user: 'u1', role, state: 'confirmed' }) as MemberDto;
const grant = (grantee: string, permission: GrantDto['permission'], collection = 'c1'): GrantDto => ({ collection, grantee, permission });
const collection = (id: string) => ({ id }) as CollectionDto;
const groups = [{ id: 'g1', members: ['u1'] }];

/** A space of the collections c1, c2 and c3 as the person sees it. */
const view = (role: MemberDto['role'], grants: GrantDto[]) => ({ me: me(role), grants, collections: [collection('c1'), collection('c2'), collection('c3')] });

describe('shownCollections', () => {
  it('lists the collections whose passwords the person may read, as space:collection', () => {
    const shown = shownCollections('s1', view('member', [grant('user:u1', 'view'), grant('group:g1', 'manage', 'c2')]), groups);
    expect([...shown].sort()).toEqual(['s1:', 's1:c1', 's1:c2']);
  });

  it('leaves out a collection every grant of which hides them, and one with no grant at all', () => {
    const shown = shownCollections(
      's1',
      view('member', [grant('user:u1', 'view-hide-passwords'), grant('group:g1', 'edit-hide-passwords'), grant('user:u2', 'view', 'c2'), grant('user:u1', 'view', 'c3')]),
      groups,
    );
    expect([...shown].sort()).toEqual(['s1:', 's1:c3']);
  });

  it('shows the passwords of a collection when one of its grants does not hide them', () => {
    const shown = shownCollections('s1', view('member', [grant('user:u1', 'view-hide-passwords'), grant('group:g1', 'edit')]), groups);
    expect(shown.has('s1:c1')).toBe(true);
  });

  it('hides everything, the unknown collection too, when the person holds no grant or only hiding ones', () => {
    expect(shownCollections('s1', view('member', []), groups).size).toBe(0);
    expect(shownCollections('s1', view('member', [grant('user:u1', 'view-hide-passwords')]), groups).size).toBe(0);
  });

  it('lets the grants decide for an Owner or an Admin, and never exempts the role', () => {
    for (const role of ['owner', 'admin'] as const) {
      expect(shownCollections('s1', view(role, []), groups).size, role).toBe(0);
      expect(shownCollections('s1', view(role, [grant('user:u1', 'view-hide-passwords')]), groups).size, role).toBe(0);
      expect([...shownCollections('s1', view(role, [grant('user:u1', 'view-hide-passwords'), grant('user:u1', 'view', 'c2')]), groups)].sort(), role).toEqual([
        's1:',
        's1:c2',
      ]);
    }
  });
});

describe('isPasswordHidden', () => {
  it('never hides the own vault, and hides a space item until the answer is known', () => {
    expect(isPasswordHidden({ owner: 'user:u1' }, undefined)).toBe(false);
    expect(isPasswordHidden({ owner: 'space:s1', collectionId: 'c1' }, undefined)).toBe(true);
  });

  it('shows an item only in a collection whose passwords are shown', () => {
    const shown = new Set(['s1:c1']);
    expect(isPasswordHidden({ owner: 'space:s1', collectionId: 'c1' }, shown)).toBe(false);
    expect(isPasswordHidden({ owner: 'space:s1', collectionId: 'c2' }, shown)).toBe(true);
    expect(isPasswordHidden({ owner: 'space:s2', collectionId: 'c1' }, shown)).toBe(true);
  });

  it('hides an item whose collection the space does not have', () => {
    expect(isPasswordHidden({ owner: 'space:s1', collectionId: 'gone' }, new Set(['s1:c1', 's1:']))).toBe(true);
  });

  it('judges an item with no collection by the rule for an unknown one', () => {
    expect(isPasswordHidden({ owner: 'space:s1' }, new Set(['s1:c1', 's1:']))).toBe(false);
    expect(isPasswordHidden({ owner: 'space:s1' }, new Set(['s1:c1']))).toBe(true);
  });
});

describe('loadCollectionAccess', () => {
  const summary = (id: string, state: MemberDto['state']) => ({ space: { id }, member: { state } }) as unknown as SpaceSummaryDto;

  it('joins the confirmed spaces, and leaves out a space the person is not a member of yet', async () => {
    const views: Record<string, SpaceViewDto> = {
      s1: view('member', [grant('user:u1', 'view')]) as unknown as SpaceViewDto,
      s2: view('member', [grant('user:u1', 'view', 'c2'), grant('user:u1', 'view-hide-passwords')]) as unknown as SpaceViewDto,
    };
    const get = vi.fn(async (id: string) => ({ ...views[id], groups }) as SpaceViewDto);
    const api = { list: async () => [summary('s1', 'confirmed'), summary('s2', 'confirmed'), summary('s3', 'invited')], get };
    const { shown, held } = await loadCollectionAccess({ api } as never);
    expect([...shown].sort()).toEqual(['s1:', 's1:c1', 's2:', 's2:c2']);
    expect([...held].sort()).toEqual(['s1:c1', 's2:c1', 's2:c2']);
    expect(get).not.toHaveBeenCalledWith('s3');
    expect(isPasswordHidden({ owner: 'space:s3', collectionId: 'c1' }, shown)).toBe(true);
  });
});

describe('isListed', () => {
  const held = new Set(['s1:c1']);
  const sealed = (owner: string, collectionId?: string) => ({ owner, collectionId, data: null });

  it('leaves out what doesn\'t open of a collection that isn\'t shared with the person', () => {
    expect(isListed(sealed('space:s1', 'c2'), held)).toBe(false);
    expect(isListed(sealed('space:s1'), held)).toBe(false);
    expect(isListed(sealed('space:s1', 'c1'), undefined), 'nor any before the spaces are read').toBe(false);
  });

  it('lists what should open and doesn\'t, and all that opens', () => {
    expect(isListed(sealed('space:s1', 'c1'), held)).toBe(true);
    expect(isListed(sealed('user:u1'), undefined)).toBe(true);
    expect(isListed({ owner: 'space:s1', collectionId: 'c2', data: {} }, undefined)).toBe(true);
  });
});
