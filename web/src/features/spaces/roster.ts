// Who is in a space, as far as a restore review compares it (docs/crypto.md, "Restored server").
import type { ChainMember, ChainView } from '@/crypto/types';
import type { KeptRoster } from '@/spaces/anchors';

const RANK: Record<ChainMember['role'], number> = { owner: 3, admin: 2, custom: 1, member: 0 };

/** What a member can do with a collection, one bit each: more bits is more access. */
const REACH = 1;
const EDIT = 2;
const MANAGE = 4;
const SEES_PASSWORDS = 8;

const BITS: Record<string, number> = {
  view: REACH | SEES_PASSWORDS,
  'view-hide-passwords': REACH,
  edit: REACH | EDIT | SEES_PASSWORDS,
  'edit-hide-passwords': REACH | EDIT,
  manage: REACH | EDIT | MANAGE | SEES_PASSWORDS,
};

function accessOf(view: ChainView, member: ChainMember, collection: string): number {
  if (member.role === 'owner' || member.role === 'admin') return REACH | EDIT | MANAGE | SEES_PASSWORDS;
  let bits = 0;
  for (const grant of view.grants) {
    if (grant.collection !== collection) continue;
    const [kind, id] = grant.grantee.split(':');
    const mine =
      kind === 'user' ? id === member.id : (view.groups.find((g) => g.id === id)?.members.includes(member.id) ?? false);
    if (mine) bits |= BITS[grant.permission] ?? 0;
  }
  return bits;
}

/** The roster of a verified chain that has a head. */
export function rosterOf(view: ChainView): KeptRoster {
  if (!view.head) throw new Error('a space with no chain has no roster');
  return {
    head: view.head,
    spaceKeyVersion: view.space.keyVersion,
    collections: Object.fromEntries(view.collections.map((c) => [c.id, c.keyVersion])),
    members: Object.fromEntries(
      view.members.map((member) => [
        member.id,
        {
          rank: RANK[member.role],
          in: member.status !== 'removed',
          access: Object.fromEntries(view.collections.map((c) => [c.id, accessOf(view, member, c.id)])),
        },
      ]),
    ),
  };
}
