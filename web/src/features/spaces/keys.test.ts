import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { CollectionDto, GrantDto, MemberDto, SpaceViewDto } from '@/api/spaces';
import { encodeB64, utf8 } from '@/lib/b64url';
import type { SpaceCrypto } from '@/spaces/crypto';
import { NO_CHAIN } from '@/test/fake-space-crypto';
import { loadSpaceAccess } from './access';
import { canEditCollection, collectionHidesPasswords, createSpaceKeyLoader, openSpaceKeys } from './keys';
import type { SpaceDeps } from './model';

// The boxes these tests serve carry no signature; `signed` says to treat them as signed ones, so the
// writable-collection list is tested apart from the box checks (boxes.test.ts).
const state = vi.hoisted(() => ({
  signed: true,
  readOnlyReasons: new Map<string, 'unsigned' | 'untrusted' | 'former'>(),
}));
vi.mock('./boxes', async (importOriginal) => {
  const original = await importOriginal<typeof import('./boxes')>();
  return {
    ...original,
    openUnchainedKeys: async (
      ctx: Parameters<typeof original.openUnchainedKeys>[0],
      served: Parameters<typeof original.openUnchainedKeys>[1],
      options?: Parameters<typeof original.openUnchainedKeys>[2],
    ) => {
      const readOnly = await original.openUnchainedKeys(ctx, served, { acceptUnsigned: true, ...options });
      if (state.signed) {
        original.clearOpenedUnsigned();
        for (const [ref, reason] of state.readOnlyReasons) {
          original.markOpenedKey(ctx.spaceId, ref as 'space' | `collection:${string}`, reason);
        }
        return [];
      }
      return readOnly;
    },
  };
});
beforeEach(() => {
  state.signed = true;
  state.readOnlyReasons.clear();
});

const SPACE = '00000000-0000-4000-8000-0000000000bb';
const ME = '00000000-0000-4000-8000-0000000000aa';
const C1 = '00000000-0000-4000-8000-0000000000c1';
const C2 = '00000000-0000-4000-8000-0000000000c2';
const C3 = '00000000-0000-4000-8000-0000000000c3';

function member(role: MemberDto['role'], over: Partial<MemberDto> = {}): MemberDto {
  return {
    user: ME,
    role,
    custom: [],
    state: 'confirmed',
    invitedBy: ME,
    invitedAt: 1,
    acceptedAt: 2,
    sealedSpaceKey: encodeB64(utf8('space-key')),
    keyVersion: 1,
    confirmation: null,
    revokedAt: null,
    ...over,
  };
}

const collection = (id: string): CollectionDto => ({
  id,
  parent: null,
  name: encodeB64(utf8(`name:${id}`)),
  keyVersion: 1,
  staleSince: null,
});

function view(role: MemberDto['role'], grants: GrantDto[]): SpaceViewDto {
  return {
    space: { id: SPACE, name: encodeB64(utf8('space')), keyVersion: 1, keysPendingSince: null, createdAt: 1 },
    me: member(role),
    collections: [collection(C1), collection(C2), collection(C3)],
    groups: [{ id: 'g1', name: '', members: [ME] }],
    grants,
    // This account holds keys for the first two collections only.
    collectionKeys: [C1, C2].map((c) => ({ collection: c, keyVersion: 1, sealed: encodeB64(utf8(`key:${c}`)) })),
  };
}

function deps(spaceView: SpaceViewDto) {
  const crypto = {
    // The server serves no chain for this space.
    spaceChainView: vi.fn(async () => null),
    verifySpaceChain: vi.fn(async () => NO_CHAIN),
    openSpace: vi.fn(async () => undefined),
    openCollection: vi.fn(async () => undefined),
    openName: vi.fn(async ({ ciphertext }: { ciphertext: Uint8Array }) =>
      new TextDecoder().decode(ciphertext).replace('name:', 'collection '),
    ),
  } as unknown as SpaceCrypto;
  const api = {
    list: vi.fn(async () => [{ space: spaceView.space, member: spaceView.me }]),
    get: vi.fn(async () => spaceView),
    chain: vi.fn(async () => []),
  } as unknown as SpaceDeps['api'];
  return { api, crypto } satisfies SpaceDeps;
}

describe('openSpaceKeys', () => {
  it('opens the space key, then every collection key sealed to me', async () => {
    const d = deps(view('member', []));
    await openSpaceKeys(d, SPACE);
    expect(d.crypto.openSpace).toHaveBeenCalledWith(expect.objectContaining({ spaceId: SPACE, keyVersion: 1 }));
    expect(d.crypto.openCollection).toHaveBeenCalledTimes(2);
    expect(d.crypto.openCollection).toHaveBeenCalledWith(expect.objectContaining({ collectionId: C2 }));
  });

  it('says so when the space key is not sealed to this account yet', async () => {
    const v = view('member', []);
    v.me = member('member', { sealedSpaceKey: null });
    await expect(openSpaceKeys(deps(v), SPACE)).rejects.toThrow('not sealed');
  });
});

describe('createSpaceKeyLoader', () => {
  it('opens a space once while the keys are held, and again after a lock', async () => {
    const d = deps(view('member', []));
    const loader = createSpaceKeyLoader(d);
    await Promise.all([loader.ensure(SPACE), loader.ensure(SPACE)]);
    await loader.ensure(SPACE);
    expect(d.api.get).toHaveBeenCalledTimes(1);
    loader.forget();
    await loader.ensure(SPACE);
    expect(d.api.get).toHaveBeenCalledTimes(2);
  });

  it('asks once in a sync for keys that do not open, and again in the next', async () => {
    const d = deps(view('member', []));
    vi.mocked(d.api.get).mockRejectedValueOnce(new Error('offline'));
    const loader = createSpaceKeyLoader(d);
    await expect(loader.ensure(SPACE)).rejects.toThrow('offline');
    await expect(loader.ensure(SPACE)).rejects.toThrow('offline');
    await expect(loader.reload(SPACE)).rejects.toThrow('offline');
    expect(d.api.get).toHaveBeenCalledTimes(1);
    loader.newSync();
    await loader.ensure(SPACE);
    expect(d.api.get).toHaveBeenCalledTimes(2);
  });

  it('reads keys an earlier sync opened again, once, when an item does not open', async () => {
    const d = deps(view('member', []));
    const loader = createSpaceKeyLoader(d);
    await loader.ensure(SPACE);
    // Opened in this sync: nothing newer to read.
    await loader.reload(SPACE);
    expect(d.api.get).toHaveBeenCalledTimes(1);
    loader.newSync();
    await loader.ensure(SPACE);
    await Promise.all([loader.reload(SPACE), loader.reload(SPACE)]);
    expect(d.api.get).toHaveBeenCalledTimes(2);
  });

  it('tracks unsigned keys opened by ensure and clears them on forget', async () => {
    state.signed = false;
    const d = deps(view('member', []));
    const loader = createSpaceKeyLoader(d);
    expect(loader.isUnsignedKey(SPACE, C1)).toBe(false);
    await loader.ensure(SPACE);
    expect(loader.isUnsignedKey(SPACE, C1)).toBe(true);
    loader.forget();
    expect(loader.isUnsignedKey(SPACE, C1)).toBe(false);
  });
});

describe('canEditCollection', () => {
  it('lets an owner or admin edit, and others only by an edit grant, direct or through a group', () => {
    const grants: GrantDto[] = [
      { collection: C1, grantee: `user:${ME}`, permission: 'view' },
      { collection: C2, grantee: 'group:g1', permission: 'edit' },
      { collection: C3, grantee: 'user:someone-else', permission: 'manage' },
    ];
    const v = view('member', grants);
    expect(canEditCollection(v, v.groups, C1)).toBe(false);
    expect(canEditCollection(v, v.groups, C2)).toBe(true);
    expect(canEditCollection(v, v.groups, C3)).toBe(false);
    expect(canEditCollection(view('owner', []), [], C1)).toBe(true);
    expect(canEditCollection(view('admin', []), [], C3)).toBe(true);
  });
});

describe('collectionHidesPasswords', () => {
  it('hides passwords only when every grant of the collection that applies to me hides them', () => {
    const grants: GrantDto[] = [
      { collection: C1, grantee: `user:${ME}`, permission: 'edit-hide-passwords' },
      { collection: C2, grantee: `user:${ME}`, permission: 'view-hide-passwords' },
      { collection: C2, grantee: 'group:g1', permission: 'edit' },
      { collection: C3, grantee: `user:${ME}`, permission: 'view' },
    ];
    const v = view('member', grants);
    const groups = [{ id: 'g1', members: [ME] }];
    expect(collectionHidesPasswords(v, groups, C1)).toBe(true);
    // The more permissive grant, here through a group, wins.
    expect(collectionHidesPasswords(v, groups, C2)).toBe(false);
    expect(collectionHidesPasswords(v, [], C2)).toBe(true);
    expect(collectionHidesPasswords(v, groups, C3)).toBe(false);
  });

  it('fails closed: with no grant at all the passwords count as hidden, an owner or admin included', () => {
    const grants: GrantDto[] = [{ collection: C1, grantee: 'user:someone-else', permission: 'manage' }];
    expect(collectionHidesPasswords(view('member', grants), [], C1)).toBe(true);
    expect(collectionHidesPasswords(view('owner', []), [], C1)).toBe(true);
    expect(collectionHidesPasswords(view('admin', []), [], C3)).toBe(true);
  });
});

describe('loadSpaceAccess, where to save', () => {
  it('says for each collection whether my grants hide passwords', async () => {
    const d = deps(
      view('member', [
        { collection: C1, grantee: `user:${ME}`, permission: 'edit' },
        { collection: C2, grantee: `user:${ME}`, permission: 'edit-hide-passwords' },
      ]),
    );
    const list = (await loadSpaceAccess(d)).writable;
    expect(Object.fromEntries(list.map((c) => [c.collectionId, c.hidesPasswords]))).toMatchObject({ [C1]: false });
  });

  it('lists the collections I hold a key for and may edit, with their names', async () => {
    const d = deps(
      view('member', [
        { collection: C1, grantee: `user:${ME}`, permission: 'edit' },
        { collection: C2, grantee: `user:${ME}`, permission: 'view' },
        { collection: C3, grantee: `user:${ME}`, permission: 'manage' },
      ]),
    );
    const list = (await loadSpaceAccess(d)).writable;
    // C2 is view only, and C3 has no key copy for this account.
    expect(list.map((c) => c.collectionId)).toEqual([C1]);
    expect(list[0]).toMatchObject({ spaceId: SPACE, collectionName: `collection ${C1}` });
  });

  it('offers nothing under a key opened from an unsigned box: it is read-only', async () => {
    state.signed = false;
    const d = deps(view('owner', []));
    expect((await loadSpaceAccess(d)).writable).toEqual([]);
    state.signed = true;
    expect((await loadSpaceAccess(d)).writable.length).toBeGreaterThan(0);
  });

  it('skips collections and spaces whose opened key is read-only (untrusted or former sealer)', async () => {
    const d = deps(view('owner', []));

    // One collection read-only (untrusted sealer): only the other writable collection is offered.
    state.readOnlyReasons.set(`collection:${C1}`, 'untrusted');
    expect((await loadSpaceAccess(d)).writable.map((c) => c.collectionId)).toEqual([C2]);

    // Former member sealer on a collection is skipped the same way.
    state.readOnlyReasons.clear();
    state.readOnlyReasons.set(`collection:${C2}`, 'former');
    expect((await loadSpaceAccess(d)).writable.map((c) => c.collectionId)).toEqual([C1]);

    // A read-only space key skips every collection of that space.
    state.readOnlyReasons.clear();
    state.readOnlyReasons.set('space', 'untrusted');
    expect((await loadSpaceAccess(d)).writable).toEqual([]);

    state.readOnlyReasons.set('space', 'former');
    expect((await loadSpaceAccess(d)).writable).toEqual([]);
  });

  it('skips a space that is not confirmed yet, and one whose keys do not open', async () => {
    const pending = view('member', []);
    pending.me = member('member', { state: 'accepted', sealedSpaceKey: null });
    expect((await loadSpaceAccess(deps(pending))).writable).toEqual([]);

    const broken = deps(view('owner', []));
    vi.mocked(broken.crypto.openSpace).mockRejectedValueOnce(new Error('invalid'));
    expect((await loadSpaceAccess(broken)).writable).toEqual([]);
  });
});
