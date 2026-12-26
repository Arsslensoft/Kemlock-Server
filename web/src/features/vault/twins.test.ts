import { describe, expect, it } from 'vitest';
import { vaultItem } from '@/test/tools-fixtures';
import { toB64 } from './forms/keyMaterial';
import { twinOf } from './twins';
import type { ItemData, VaultItem } from './vault';

const MINE = 'user:me';
const SPACE = 'space:s';
/** A v4 public key packet: the last byte makes another key, with another fingerprint. */
const key = (last: number) => {
  const body = [4, 0, 0, 0, 1, 1, 0, 8, 0xc3, 0, 8, last];
  return toB64(Uint8Array.from([0xc6, body.length, ...body]));
};
const SECRET = 'JBSWY3DPEHPK3PXP';

const twin = (kind: string, fields: ItemData, items: VaultItem[], more: { owner?: string; before?: VaultItem; selfId?: string } = {}) =>
  twinOf({ kind, fields, owner: MINE, ...more }, items);

describe('an item the apps would take for another', () => {
  it('is a contact with a key that another contact holds', async () => {
    const max = vaultItem('contact', { name: 'Max', public: key(3) }, { owner: MINE });
    const person = vaultItem('contact', { name: 'Alex' }, { owner: MINE });
    expect(await twin('contact', { name: 'M. Test', public: key(3) }, [person, max])).toBe(max);
    expect(await twin('contact', { name: 'Eve', public: key(5) }, [person, max])).toBeUndefined();
    // People without a key are never the same one, whatever their names
    expect(await twin('contact', { name: 'Alex' }, [person, max])).toBeUndefined();
  });

  it('is an MFA code with the issuer and the secret of another, however the secret is written', async () => {
    const code = vaultItem('otp', { issuer: 'GitHub', label: 'sam', secret: SECRET }, { owner: MINE });
    expect(await twin('otp', { issuer: 'GitHub', label: 'other', secret: 'jbsw y3dp ehpk 3pxp==' }, [code])).toBe(code);
    expect(await twin('otp', { issuer: 'GitLab', secret: SECRET }, [code])).toBeUndefined();
    expect(await twin('otp', { issuer: 'GitHub', secret: 'KRSXG5CTMVRXEZLU' }, [code])).toBeUndefined();
  });

  it('is looked for in the vault or space it is saved to', async () => {
    const shared = vaultItem('otp', { issuer: 'GitHub', secret: SECRET }, { owner: SPACE });
    expect(await twin('otp', { issuer: 'GitHub', secret: SECRET }, [shared])).toBeUndefined();
    expect(await twin('otp', { issuer: 'GitHub', secret: SECRET }, [shared], { owner: SPACE })).toBe(shared);
  });

  it('is not the item itself, and an edit of something else is never held back', async () => {
    const before = vaultItem('contact', { name: 'Max', public: key(3) }, { owner: MINE });
    const other = vaultItem('contact', { name: 'Max again', public: key(3) }, { owner: MINE });
    expect(await twin('contact', { name: 'Max T', public: key(3) }, [before], { before })).toBeUndefined();
    expect(await twin('contact', { name: 'Max T', public: key(3) }, [before, other], { before })).toBeUndefined();
    expect(await twin('contact', { name: 'Max', public: key(3) }, [other], { selfId: other.id })).toBeUndefined();
    // Another key put in its place is asked about
    const eve = vaultItem('contact', { name: 'Eve', public: key(5) }, { owner: MINE });
    expect(await twin('contact', { name: 'Max', public: key(5) }, [before, eve], { before })).toBe(eve);
  });

  it('is only asked about contacts and codes', async () => {
    const login = vaultItem('login', { name: 'GitHub', secret: SECRET }, { owner: MINE });
    expect(await twin('login', { name: 'GitHub', secret: SECRET }, [login])).toBeUndefined();
  });
});
