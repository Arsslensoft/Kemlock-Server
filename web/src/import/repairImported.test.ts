import { beforeEach, describe, expect, it } from 'vitest';
import type { BatchRequest } from '@/api/types';
import { type VaultDeps, VaultStore, saveItem } from '@/features/vault/vault';
import { crypto, resetFakeCrypto } from '@/test/fake-crypto';
import { repairImportedItems } from './repairImported';

const OWNER = 'user:00000000-0000-4000-8000-0000000000aa';

function setup() {
  const batches: BatchRequest[] = [];
  const deps: VaultDeps = {
    api: {
      async putItem(dto) {
        return { item: dto, etag: null };
      },
      async putBatch(request) {
        batches.push(request);
        return request.writes.map((w) => w.item);
      },
      async sync() {
        return { notModified: true, cursor: null };
      },
    },
    crypto,
  };
  return { deps, batches, store: new VaultStore() };
}

beforeEach(async () => {
  resetFakeCrypto();
  await crypto.unlock('u', new TextEncoder().encode('wrapped:u'), new Uint8Array(), new Uint8Array());
});

describe('repairImportedItems', () => {
  it('writes what an earlier import left under other names, once', async () => {
    const { deps, batches, store } = setup();
    const passkey = { credentialId: 'c', rpId: 'example.org', userHandle: 'h', userName: 'ada', privateKey: 'k', algorithm: -7 };
    const login = await saveItem(deps, store, {
      kind: 'login',
      owner: OWNER,
      fields: {
        name: 'Mail',
        passkeys: [passkey],
        passwordHistory: [{ password: 'old', replacedAt: '2026-08-12T00:00:00.000Z' }],
      },
    });
    const code = await saveItem(deps, store, {
      kind: 'otp',
      owner: OWNER,
      fields: { name: 'Mail', secret: 'otpauth://totp/Mail:ada?secret=JBSWY3DP&digits=8' },
    });
    const person = await saveItem(deps, store, {
      kind: 'identity',
      owner: OWNER,
      fields: { name: 'Me', firstName: 'Ada', documents: [{ kind: 'tax-number', number: '1' }] },
    });

    // Not before the account signs: the repair's own signature would hide what is unsigned.
    await expect(repairImportedItems(deps, store, OWNER)).resolves.toBe(false);
    store.signedOwners.add(OWNER);
    await expect(repairImportedItems(deps, store, OWNER)).resolves.toBe(true);

    const fixed = store.items.get(login.id)?.data;
    expect(fixed).not.toHaveProperty('passkeys');
    expect(fixed?.['previousPasswords']).toEqual([{ password: 'old', until: Date.UTC(2026, 7, 12) }]);
    const made = [...store.items.values()].find((item) => item.kind === 'passkey');
    expect(made?.data).toMatchObject({ rpId: 'example.org', privateKey: 'k', links: [{ id: login.id }] });
    expect(fixed?.['links']).toEqual([{ id: made?.id }]);
    expect(store.items.get(code.id)?.data).toMatchObject({ secret: 'JBSWY3DP', digits: 8, label: 'ada', issuer: 'Mail' });
    expect(store.items.get(person.id)?.data).toMatchObject({ givenName: 'Ada', documents: [{ type: 'taxNumber', number: '1' }] });

    const written = batches.length;
    await expect(repairImportedItems(deps, store, OWNER)).resolves.toBe(false);
    expect(batches).toHaveLength(written);
  });
});
