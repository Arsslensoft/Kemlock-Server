import { beforeEach, describe, expect, it } from 'vitest';
import { ApiError } from '@/api/errors';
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

  it('dates the rewrite just after the item, so a later change elsewhere wins', async () => {
    const { deps, store } = setup();
    const made = Date.UTC(2026, 7, 12);
    const person = await saveItem(
      { ...deps, now: () => new Date(made) },
      store,
      { kind: 'identity', owner: OWNER, fields: { name: 'Me', firstName: 'Ada' } },
    );
    const passkey = { credentialId: 'c', rpId: 'example.org', userHandle: 'h', privateKey: 'k' };
    await saveItem(
      { ...deps, now: () => new Date(made) },
      store,
      { kind: 'login', owner: OWNER, fields: { name: 'Mail', passkeys: [passkey] } },
    );
    store.signedOwners.add(OWNER);

    await expect(repairImportedItems(deps, store, OWNER)).resolves.toBe(true);

    expect(store.items.get(person.id)?.data?.['updatedAt']).toBe(made + 1);
    // The passkey item made from the login too: a deletion made before this run would still win.
    for (const item of store.items.values()) expect(item.data?.['updatedAt']).toBe(made + 1);
  });

  it('writes only over the revision it read', async () => {
    const { deps, store } = setup();
    const person = await saveItem(deps, store, { kind: 'identity', owner: OWNER, fields: { firstName: 'Ada' } });
    store.signedOwners.add(OWNER);
    const sent: Array<number | null> = [];
    const refusing: VaultDeps = {
      ...deps,
      api: {
        ...deps.api,
        async putBatch(request) {
          sent.push(...request.writes.map((write) => write.expectedRevision));
          throw new ApiError(409, undefined);
        },
      },
    };

    await expect(repairImportedItems(refusing, store, OWNER)).resolves.toBe(false);

    expect(sent).toEqual([person.revision]);
    expect(store.items.get(person.id)?.data).toHaveProperty('firstName', 'Ada');
  });

  it('only adds to an item that was changed since the import', async () => {
    const { deps, store } = setup();
    const held = [1, 2, 3, 4, 5].map((n) => ({ password: `held${n}`, until: n }));
    const login = await saveItem(deps, store, {
      kind: 'login',
      owner: OWNER,
      fields: {
        name: 'Mail',
        previousPasswords: held,
        passwordHistory: [{ password: 'old', replacedAt: '2026-08-12T00:00:00.000Z' }],
      },
    });
    const code = await saveItem(deps, store, {
      kind: 'otp',
      owner: OWNER,
      // The digits were changed since: the link and the member disagree.
      fields: { name: 'Mail', secret: 'otpauth://totp/Mail:ada?secret=JBSWY3DP&digits=8', digits: 6 },
    });
    const person = await saveItem(deps, store, {
      kind: 'identity',
      owner: OWNER,
      fields: { name: 'Me', firstName: 'Ada', givenName: 'Augusta', documents: [{ kind: 'visa', number: '1' }] },
    });
    store.signedOwners.add(OWNER);

    await repairImportedItems(deps, store, OWNER);

    // A sixth password would push one out, so both lists stay as they are.
    expect(store.items.get(login.id)?.data?.['previousPasswords']).toEqual(held);
    expect(store.items.get(login.id)?.data).toHaveProperty('passwordHistory');
    expect(store.items.get(code.id)?.data).toMatchObject({ digits: 6, secret: expect.stringContaining('otpauth://') });
    expect(store.items.get(person.id)?.data).toMatchObject({
      givenName: 'Augusta',
      firstName: 'Ada',
      documents: [{ type: 'other', kind: 'visa', number: '1' }],
    });
  });

  it('keeps what a code link says that no member holds', async () => {
    const { deps, store } = setup();
    const link = 'otpauth://totp/Mail:ada?secret=JBSWY3DP&image=https%3A%2F%2Fexample.org%2Fa.png';
    const code = await saveItem(deps, store, {
      kind: 'otp',
      owner: OWNER,
      fields: { name: 'Mail', secret: link, label: 'ada@example.org', fields: [{ name: 'a', value: 'b', kind: 'text' }] },
    });
    store.signedOwners.add(OWNER);

    await repairImportedItems(deps, store, OWNER);

    expect(store.items.get(code.id)?.data).toMatchObject({
      secret: 'JBSWY3DP',
      label: 'ada@example.org',
      fields: [
        { name: 'a', value: 'b', kind: 'text' },
        { name: 'Original link', value: link, kind: 'hidden' },
      ],
    });
  });

  it('keeps both halves of a locked SSH key', async () => {
    const { deps, store } = setup();
    const key = await saveItem(deps, store, {
      kind: 'ssh-key',
      owner: OWNER,
      fields: { name: 'Server', privateKey: 'locked key text', publicKey: 'ssh-ed25519 AAAA ada@host' },
    });
    store.signedOwners.add(OWNER);

    await repairImportedItems(deps, store, OWNER);

    const data = store.items.get(key.id)?.data;
    expect(data).not.toHaveProperty('privateKey');
    expect(data?.['publicKey']).toBe('ssh-ed25519 AAAA ada@host');
    expect(data?.['fields']).toEqual([
      { name: 'Private key', value: 'locked key text', kind: 'hidden' },
      { name: 'Public key', value: 'ssh-ed25519 AAAA ada@host', kind: 'text' },
    ]);
  });
});
