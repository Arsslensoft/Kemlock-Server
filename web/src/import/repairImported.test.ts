import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ApiError } from '@/api/errors';
import type { BatchRequest } from '@/api/types';
import { type VaultDeps, VaultStore, saveItem } from '@/features/vault/vault';
import { crypto, resetFakeCrypto } from '@/test/fake-crypto';
import { type RepairKeeper, repairImportedItems, vaultAsSigned, withoutRepairs } from './repairImported';

const OWNER = 'user:00000000-0000-4000-8000-0000000000aa';
/** The server holds the vault this account signed. */
const signed = async () => true;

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

/** One item an old import left under other names, in a vault that signs. */
async function due() {
  const made = setup();
  const person = await saveItem(made.deps, made.store, { kind: 'identity', owner: OWNER, fields: { firstName: 'Ada' } });
  made.store.signedOwners.add(OWNER);
  return { ...made, person };
}

describe('when the repair waits', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('writes nothing while the server is not as signed', async () => {
    const { deps, batches, store } = await due();
    await expect(repairImportedItems(deps, store, OWNER, async () => false)).resolves.toBe(false);
    expect(batches).toHaveLength(0);
  });

  it('writes nothing while a restored server is being taken in, and waits for a run to end', async () => {
    const { deps, batches, store } = await due();
    await withoutRepairs(async () => {
      await expect(repairImportedItems(deps, store, OWNER, signed)).resolves.toBe(false);
    });
    expect(batches).toHaveLength(0);

    const order: string[] = [];
    let answer: ((yes: boolean) => void) | undefined;
    const run = repairImportedItems(deps, store, OWNER, () => new Promise<boolean>((resolve) => (answer = resolve)));
    void run.then(() => order.push('repair'));
    await vi.waitFor(() => expect(answer).toBeDefined());
    const work = withoutRepairs(async () => order.push('restore'));
    await new Promise((resolve) => setTimeout(resolve, 0));
    answer?.(true);
    await work;
    expect(order).toEqual(['repair', 'restore']);
    // Asked to stop before it was told to write.
    expect(batches).toHaveLength(0);
  });

  it('leaves it to the tab that is already at it', async () => {
    const { deps, batches, store } = await due();
    vi.stubGlobal('navigator', {
      locks: { request: (_name: string, _options: unknown, run: (lock: null) => unknown) => run(null) },
    });
    await expect(repairImportedItems(deps, store, OWNER, signed)).resolves.toBe(false);
    expect(batches).toHaveLength(0);
  });

  it('takes the server as signed only with an accepted list and no sign that it went back', async () => {
    const keeper = (over: Partial<RepairKeeper>): RepairKeeper => ({
      acceptedManifest: async () => ({ owner: OWNER, counter: 1, entries: [] }),
      verify: async () => undefined,
      getWarning: () => ({ manifests: [], items: [], publishFailed: false }),
      ...over,
    });
    const went = (verdict: 'missing' | 'unsigned') => () => ({
      manifests: [],
      items: [{ owner: OWNER, id: 'x', verdict }],
      publishFailed: false,
    });
    await expect(vaultAsSigned(keeper({}), OWNER)).resolves.toBe(true);
    // An item held for want of a signature says nothing about the others.
    await expect(vaultAsSigned(keeper({ getWarning: went('unsigned') }), OWNER)).resolves.toBe(true);
    await expect(vaultAsSigned(keeper({ getWarning: went('missing') }), OWNER)).resolves.toBe(false);
    await expect(vaultAsSigned(keeper({ acceptedManifest: async () => null }), OWNER)).resolves.toBe(false);
    await expect(
      vaultAsSigned(
        keeper({
          acceptedManifest: async () => {
            throw new Error('offline');
          },
        }),
        OWNER,
      ),
    ).resolves.toBe(false);
    await expect(
      vaultAsSigned(
        keeper({ getWarning: () => ({ manifests: [{ owner: OWNER, problem: 'rolled-back' }], items: [], publishFailed: false }) }),
        OWNER,
      ),
    ).resolves.toBe(false);
  });
});

describe('repairImportedItems', () => {
  it('writes the items one at a time when they turn out too large for one request', async () => {
    const { deps, batches, store } = setup();
    // The versions the save adds aren't in the estimate the batches are cut by.
    const notes = 'x'.repeat(50_000);
    for (let n = 0; n < 75; n++) {
      await saveItem(deps, store, { kind: 'identity', owner: OWNER, fields: { firstName: `Ada ${n}`, notes } });
    }
    store.signedOwners.add(OWNER);
    await expect(repairImportedItems(deps, store, OWNER, signed)).resolves.toBe(true);
    expect([...store.items.values()].every((item) => item.data?.['givenName'] !== undefined)).toBe(true);
    expect(batches.length).toBeGreaterThan(1);
  });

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
    await expect(repairImportedItems(deps, store, OWNER, signed)).resolves.toBe(false);
    store.signedOwners.add(OWNER);
    await expect(repairImportedItems(deps, store, OWNER, signed)).resolves.toBe(true);

    const fixed = store.items.get(login.id)?.data;
    expect(fixed).not.toHaveProperty('passkeys');
    // No version of a repair the person didn't make, which would keep the passkey's private key in the login.
    expect(fixed).not.toHaveProperty('history');
    expect(fixed?.['previousPasswords']).toEqual([{ password: 'old', until: Date.UTC(2026, 7, 12) }]);
    const made = [...store.items.values()].find((item) => item.kind === 'passkey');
    expect(made?.data).toMatchObject({ rpId: 'example.org', privateKey: 'k', links: [{ id: login.id }] });
    expect(fixed?.['links']).toEqual([{ id: made?.id }]);
    expect(store.items.get(code.id)?.data).toMatchObject({ secret: 'JBSWY3DP', digits: 8, label: 'ada', issuer: 'Mail' });
    expect(store.items.get(person.id)?.data).toMatchObject({ givenName: 'Ada', documents: [{ type: 'taxNumber', number: '1' }] });

    const written = batches.length;
    await expect(repairImportedItems(deps, store, OWNER, signed)).resolves.toBe(false);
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

    await expect(repairImportedItems(deps, store, OWNER, signed)).resolves.toBe(true);

    expect(store.items.get(person.id)?.data?.['updatedAt']).toBe(made + 1);
    // The passkey item made from the login too: a deletion made before this run would still win.
    for (const item of store.items.values()) expect(item.data?.['updatedAt']).toBe(made + 1);
  });

  it('writes only over the revision it read', async () => {
    const { deps, store } = setup();
    const person = await saveItem(deps, store, { kind: 'identity', owner: OWNER, fields: { firstName: 'Ada' } });
    store.signedOwners.add(OWNER);
    const sent: Array<number | null | undefined> = [];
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

    await expect(repairImportedItems(refusing, store, OWNER, signed)).resolves.toBe(false);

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

    await repairImportedItems(deps, store, OWNER, signed);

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

    await repairImportedItems(deps, store, OWNER, signed);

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

    await repairImportedItems(deps, store, OWNER, signed);

    const data = store.items.get(key.id)?.data;
    expect(data).not.toHaveProperty('privateKey');
    expect(data?.['publicKey']).toBe('ssh-ed25519 AAAA ada@host');
    expect(data?.['fields']).toEqual([
      { name: 'Private key', value: 'locked key text', kind: 'hidden' },
      { name: 'Public key', value: 'ssh-ed25519 AAAA ada@host', kind: 'text' },
    ]);
  });

  it('writes in one batch, and one by one around an item the server refuses', async () => {
    const { deps, store } = setup();
    const make = (name: string) =>
      saveItem(deps, store, { kind: 'identity', owner: OWNER, fields: { firstName: name } });
    const [bad, good] = [await make('Ada'), await make('Grace')];
    store.signedOwners.add(OWNER);
    const sizes: number[] = [];
    let down = true;
    const picky: VaultDeps = {
      ...deps,
      api: {
        ...deps.api,
        async putBatch(request) {
          sizes.push(request.writes.length);
          if (down) throw new Error('offline');
          if (request.writes.some((write) => write.item.id === bad.id)) throw new ApiError(409, undefined);
          return request.writes.map((write) => write.item);
        },
      },
    };

    // No answer is not a refusal: both are tried again.
    await expect(repairImportedItems(picky, store, OWNER, signed)).resolves.toBe(false);
    down = false;
    await expect(repairImportedItems(picky, store, OWNER, signed)).resolves.toBe(true);
    expect(sizes).toEqual([2, 2, 1, 1]);
    expect(store.items.get(good.id)?.data).toHaveProperty('givenName', 'Grace');
    // The refused one is left until it changes.
    await expect(repairImportedItems(picky, store, OWNER, signed)).resolves.toBe(false);
    expect(sizes).toHaveLength(4);
  });
});
