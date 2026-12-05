import { describe, expect, it } from 'vitest';
import type { GrantDto, MemberDto } from '@/api/spaces';
import { hidesPasswords, isPasswordHidden } from './hidden';

const me = (role: MemberDto['role']) => ({ user: 'u1', role }) as MemberDto;
const grant = (grantee: string, permission: GrantDto['permission'], collection = 'c1'): GrantDto => ({ collection, grantee, permission });

describe('hidesPasswords', () => {
  it('is true when every grant of the person hides, directly or through a group', () => {
    const groups = [{ id: 'g1', members: ['u1'] }];
    expect(hidesPasswords({ me: me('member'), grants: [grant('user:u1', 'view-hide-passwords')] }, groups, 'c1')).toBe(true);
    expect(hidesPasswords({ me: me('member'), grants: [grant('group:g1', 'edit-hide-passwords')] }, groups, 'c1')).toBe(true);
  });

  it('is false when one grant shows them, or the person has none, or owns the space', () => {
    const groups = [{ id: 'g1', members: ['u1'] }];
    const both = [grant('user:u1', 'view-hide-passwords'), grant('group:g1', 'edit')];
    expect(hidesPasswords({ me: me('member'), grants: both }, groups, 'c1')).toBe(false);
    expect(hidesPasswords({ me: me('member'), grants: [] }, groups, 'c1')).toBe(false);
    expect(hidesPasswords({ me: me('member'), grants: [grant('user:u2', 'view-hide-passwords')] }, groups, 'c1')).toBe(false);
    expect(hidesPasswords({ me: me('owner'), grants: [grant('user:u1', 'view-hide-passwords')] }, groups, 'c1')).toBe(false);
    expect(hidesPasswords({ me: me('member'), grants: [grant('user:u1', 'view-hide-passwords', 'c2')] }, groups, 'c1')).toBe(false);
  });
});

describe('isPasswordHidden', () => {
  it('never hides the own vault, and hides a space item until the answer is known', () => {
    expect(isPasswordHidden({ owner: 'user:u1' }, undefined)).toBe(false);
    expect(isPasswordHidden({ owner: 'space:s1', collectionId: 'c1' }, undefined)).toBe(true);
    expect(isPasswordHidden({ owner: 'space:s1', collectionId: 'c1' }, new Set(['s1:c1']))).toBe(true);
    expect(isPasswordHidden({ owner: 'space:s1', collectionId: 'c2' }, new Set(['s1:c1']))).toBe(false);
  });
});
