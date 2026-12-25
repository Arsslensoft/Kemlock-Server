import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { ChainMember, ChainView } from '@/crypto/types';
import { NO_RULES } from '@/test/fake-space-crypto';
import { sealFor } from '@/features/vault/vault';
import { SpaceWritesHeldError } from '@/lib/errors';
import { memoryStores } from '@/spaces/anchors';
import { holdSpaceWrites, spaceWritesHeld } from '@/spaces/holds';
import { fakeSpaceCrypto } from '@/test/fake-space-crypto';
import { acceptFirstContact, checkSpaceChain } from './chain';
import { fakeSpacesApi } from './fixtures';
import type { SpaceDeps } from './model';
import { RestoreRefused, acceptRestoredChain, keepReturned, previewOf, restorePreview } from './restore';
import { rosterOf } from './roster';

const SPACE = '20000000-0000-4000-8000-000000000001';
const ME = '10000000-0000-4000-8000-000000000001';
const LEE = '10000000-0000-4000-8000-000000000002';
const THEO = '10000000-0000-4000-8000-000000000003';
const INFRA = '30000000-0000-4000-8000-000000000001';

const member = (id: string, status: ChainMember['status'], role: ChainMember['role'] = 'member'): ChainMember => ({
  id,
  role,
  custom: [],
  status,
  invitedBy: ME,
});

function state(seq: number, members: ChainMember[], over: Partial<ChainView> = {}): ChainView {
  return {
    ok: true,
    chained: true,
    head: { seq, link: `l${seq}` },
    epoch: 1,
    links: Array.from({ length: seq + 1 }, (_, i) => `l${i}`),
    trusted: true,
    members,
    space: { keyVersion: 1, marked: false, nameHash: 'h', nameVersion: 1 },
    collections: [{ id: INFRA, keyVersion: 1, marked: false, nameHash: 'h', nameVersion: 1 }],
    groups: [],
    grants: [],
    keys: [],
    policies: NO_RULES,
    ...over,
  };
}

const ADMIN = member(ME, 'confirmed', 'owner');
/** What this browser accepted: Lee removed and the keys replaced, Theo added. */
const ACCEPTED = state(4, [ADMIN, member(LEE, 'removed'), member(THEO, 'confirmed')], {
  space: { keyVersion: 2, marked: false, nameHash: 'h', nameVersion: 1 },
});
/** What the restored server serves: from before the removal. */
const SERVED = state(2, [ADMIN, member(LEE, 'confirmed')], {
  grants: [{ collection: INFRA, grantee: `user:${LEE}`, permission: 'edit' }],
});
const ROLLED_BACK = { ok: false as const, reason: 'rolled back', seq: 2 };

let stores: ReturnType<typeof memoryStores>;
let api: ReturnType<typeof fakeSpacesApi>;

/** A page load: a new worker over what the browser and the server hold. */
function page(chain: ChainView | typeof ROLLED_BACK) {
  const crypto = fakeSpaceCrypto();
  crypto.chain = chain;
  const deps: SpaceDeps = { api, crypto, anchors: stores.anchors, restores: stores.restores };
  return { deps, crypto };
}

async function acceptedBefore() {
  await checkSpaceChain(page(ACCEPTED).deps, SPACE, ME);
}

/** Reviews and accepts the served chain, as the space page does. */
async function accept() {
  const run = page(ROLLED_BACK);
  expect(await checkSpaceChain(run.deps, SPACE, ME)).toMatchObject({ kind: 'unverified', restorable: true });
  run.crypto.chain = SERVED;
  const review = await restorePreview(run.deps, SPACE, ME);
  await acceptRestoredChain(run.deps, SPACE, ME, review);
  return run;
}

beforeEach(() => {
  stores = memoryStores();
  api = fakeSpacesApi();
  holdSpaceWrites(SPACE, false);
});

describe('a space whose server was restored', () => {
  it('is told apart from a chain that can’t be checked, at the home only', async () => {
    await acceptedBefore();
    expect(await checkSpaceChain(page(ROLLED_BACK).deps, SPACE, ME)).toEqual({
      kind: 'unverified',
      reason: 'rolled back',
      seq: 2,
      restorable: true,
    });
    const away = { ...page(ROLLED_BACK).deps, atHome: () => Promise.resolve(false) };
    expect(await checkSpaceChain(away, SPACE, ME)).not.toHaveProperty('restorable');
    // Served nothing at all, or forked: nothing to accept.
    for (const chain of [{ ok: false as const, reason: 'rolled back', seq: null }, { ...ROLLED_BACK, reason: 'forked' }]) {
      expect(await checkSpaceChain(page(chain as typeof ROLLED_BACK).deps, SPACE, ME)).not.toHaveProperty('restorable');
    }
  });

  it('shows who would come back, have more again or be missing', () => {
    const preview = previewOf(SERVED, rosterOf(ACCEPTED), { seq: 4, epoch: 1, links: ACCEPTED.links });
    expect(preview).toMatchObject({
      acceptedSeq: 4,
      servedSeq: 2,
      complete: true,
      returning: [LEE],
      widened: [],
      missing: [THEO],
      keysRolledBack: true,
    });
    const before = state(4, [ADMIN, member(LEE, 'confirmed')], {
      grants: [{ collection: INFRA, grantee: `user:${LEE}`, permission: 'view' }],
    });
    expect(previewOf(SERVED, rosterOf(before), { seq: 4, epoch: 1, links: before.links }).widened).toEqual([LEE]);
    expect(previewOf(SERVED, undefined, { seq: 4, epoch: 1, links: before.links }).complete).toBe(false);
  });

  it('opens nothing until the fingerprint is compared again, after a reload too', async () => {
    await acceptedBefore();
    const run = await accept();
    expect(await stores.anchors.load(ME, SPACE)).toBeUndefined();
    // The account's own chain is no shortcut.
    for (const deps of [run.deps, page(SERVED).deps]) {
      expect(await checkSpaceChain(deps, SPACE, ME)).toMatchObject({ kind: 'first-contact', restored: true });
    }
    expect(spaceWritesHeld(SPACE)).toBe(true);
    expect(await stores.anchors.load(ME, SPACE)).toBeUndefined();
  });

  it('lets go of a chain another tab still holds from before', async () => {
    await acceptedBefore();
    const other = page(ACCEPTED);
    await checkSpaceChain(other.deps, SPACE, ME);
    await accept();
    other.crypto.chain = SERVED;
    // The served head is gone from it: that page reads the whole chain again.
    api.chain.mockResolvedValue([]);
    expect(await checkSpaceChain(other.deps, SPACE, ME)).toMatchObject({ kind: 'first-contact', restored: true });
    expect(other.crypto.calls).toContain(`forgetSpaceChain:${SPACE}`);
  });

  it('writes nothing while a removed member is back, until the person keeps them', async () => {
    await acceptedBefore();
    await accept();
    const run = page(SERVED);
    await checkSpaceChain(run.deps, SPACE, ME);
    expect(await acceptFirstContact(run.deps, SPACE, ME)).toMatchObject({ kind: 'verified', returned: [LEE] });
    expect(await stores.anchors.load(ME, SPACE)).toMatchObject({ seq: 2 });

    const sealSpaceItem = vi.fn();
    const write = { id: 'i', owner: `space:${SPACE}`, kind: 'note', revision: 1, json: '{}', collectionId: INFRA };
    await expect(sealFor({ sealSpaceItem } as never, write)).rejects.toBeInstanceOf(SpaceWritesHeldError);
    expect(sealSpaceItem).not.toHaveBeenCalled();

    await keepReturned(run.deps, SPACE, ME, [LEE]);
    expect(await checkSpaceChain(page(SERVED).deps, SPACE, ME)).not.toHaveProperty('returned');
    expect(spaceWritesHeld(SPACE)).toBe(false);
  });

  it('holds every other member as one who may have been removed after a restore it could not compare', async () => {
    await acceptedBefore();
    // Nothing was kept of who was in the space, so nobody can be named.
    await stores.restores.save(ME, SPACE, { restores: [] });
    await accept();
    const run = page(SERVED);
    await checkSpaceChain(run.deps, SPACE, ME);
    const trust = await acceptFirstContact(run.deps, SPACE, ME);
    expect(trust).toMatchObject({ kind: 'verified', returned: [LEE], unchecked: [LEE] });
    expect(spaceWritesHeld(SPACE)).toBe(true);

    await keepReturned(run.deps, SPACE, ME, [LEE]);
    expect(await checkSpaceChain(page(SERVED).deps, SPACE, ME)).not.toHaveProperty('returned');
    expect(spaceWritesHeld(SPACE)).toBe(false);
  });

  it('lets writes go on once the member is removed again', async () => {
    await acceptedBefore();
    await accept();
    const run = page(SERVED);
    await checkSpaceChain(run.deps, SPACE, ME);
    await acceptFirstContact(run.deps, SPACE, ME);
    // A record made after the restore, so not the one that was given up.
    const removed = state(3, [ADMIN, member(LEE, 'removed')], {
      head: { seq: 3, link: 'n3' },
      links: ['l0', 'l1', 'l2', 'n3'],
    });
    expect(await checkSpaceChain(page(removed).deps, SPACE, ME)).not.toHaveProperty('returned');
    expect(spaceWritesHeld(SPACE)).toBe(false);
  });

  it('asks again when the server is restored a second time', async () => {
    await acceptedBefore();
    await accept();
    const run = page(SERVED);
    await checkSpaceChain(run.deps, SPACE, ME);
    await acceptFirstContact(run.deps, SPACE, ME);
    // The server has the record again (it was replicated back), then loses it again.
    await checkSpaceChain(page(state(3, [ADMIN, member(LEE, 'removed')])).deps, SPACE, ME);

    await accept();
    const { restores } = await stores.restores.load(ME, SPACE);
    expect(restores.map((r) => [r.seq, r.generation, r.lifted ?? false])).toEqual([
      [3, 1, true],
      [3, 2, false],
    ]);
  });

  it('accepts nothing but the chain that was reviewed', async () => {
    await acceptedBefore();
    const run = page(SERVED);
    const review = await restorePreview(run.deps, SPACE, ME);
    run.crypto.chain = state(1, [ADMIN]);
    await expect(acceptRestoredChain(run.deps, SPACE, ME, review)).rejects.toMatchObject({ reason: 'changed' });
    run.crypto.chain = ACCEPTED;
    await expect(restorePreview(run.deps, SPACE, ME)).rejects.toBeInstanceOf(RestoreRefused);
    expect(await stores.anchors.load(ME, SPACE)).toMatchObject({ seq: 4 });
  });
});
