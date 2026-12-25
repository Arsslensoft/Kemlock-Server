// @vitest-environment node
import { describe, expect, it } from 'vitest';
import type { GrantDto, MemberViewDto, SealedByDto } from '@/api/spaces';
import { decodeB64, encodeB64, utf8 } from '@/lib/b64url';
import { uuidBytes } from '@/sharing/bundle';
import { memoryPinStore } from '@/spaces/anchors';
import { type BoxStore, memoryBoxStore } from '@/spaces/boxstore';
import { fakeBoxSignature, fakeSpaceCrypto } from '@/test/fake-space-crypto';
import {
  type BoxContext,
  type BoxKey,
  type BoxRefusal,
  KeyBoxRefused,
  type ReadOnlyNote,
  WrongAccount,
  clearOpenedUnsigned,
  isOpenedUnsigned,
  markOpenedKey,
  openKeyBox,
  openedReadOnlyReason,
  openUnchainedKeys,
  signedInAccount,
} from './boxes';
import {
  FINANCE,
  INFRA,
  LEE,
  ME,
  SPACE,
  THEO,
  confirmedBy,
  fakeSpacesApi,
  fingerprintTextOf,
  member,
  memberView,
  spaceView,
} from './fixtures';
import { loadSpaceAccess } from './access';
import { openSpaceKeys } from './keys';
import type { SpaceDeps } from './model';

const BOX = utf8('collection-box');

interface Options {
  /** Lee's role, who sealed the keys. */
  role?: MemberViewDto['role'];
  custom?: MemberViewDto['custom'];
  /** Whether I confirmed Lee; a roster the server lists with nobody vouching for Lee when false. */
  confirmed?: boolean;
  grants?: GrantDto[];
  /** Whether a person compared Lee's fingerprint in this browser (a pin). */
  pinned?: boolean;
}

/** I am the owner; Lee is a member I confirmed, who sealed the keys served to me. */
async function setup(options: Options = {}) {
  const crypto = fakeSpaceCrypto();
  const me = memberView(ME, 'sam@example.co', { role: 'owner' });
  crypto.ownFingerprintText = await fingerprintTextOf(me);
  crypto.ownBundle = decodeB64(me.publicBundle);
  const listed = memberView(LEE, 'lee@example.co', {
    role: options.role ?? 'admin',
    custom: options.custom ?? [],
  });
  const lee = options.confirmed === false ? listed : await confirmedBy(ME, listed);
  const roster = [me, lee];
  const boxes: BoxStore = memoryBoxStore();
  const api = fakeSpacesApi();
  api.members.mockResolvedValue(roster);
  const deps: SpaceDeps = { api, crypto, pins: memoryPinStore(), boxes };
  if (options.pinned) await deps.pins?.save(ME, LEE, await fingerprintTextOf(lee));
  const ctx: BoxContext = {
    deps,
    spaceId: SPACE,
    me: ME,
    members: async () => roster,
    access: async () => ({ grants: options.grants ?? [], groups: [] }),
  };
  return { crypto, ctx, deps, api, me, lee, boxes, roster };
}

/** A box `sealer` sealed to me, with the signature they would make (the fake crypto's). */
function signedBy(
  sealer: MemberViewDto,
  key: BoxKey,
  version: number,
  over: { box?: Uint8Array; signedVersion?: number; bundle?: Uint8Array } = {},
): { sealed: string; sealedBy: SealedByDto } {
  const box = over.box ?? BOX;
  const signature = fakeBoxSignature({
    sealerBundle: over.bundle ?? decodeB64(sealer.publicBundle),
    spaceId: SPACE,
    ...(key === 'space' ? {} : { collectionId: key.collection }),
    keyVersion: version,
    recipientId: uuidBytes(ME),
    sealed: box,
  });
  return {
    sealed: encodeB64(box),
    sealedBy: {
      account: sealer.user,
      keyVersion: over.signedVersion ?? 1,
      signature: encodeB64(signature),
    },
  };
}

async function refusal(promise: Promise<unknown>): Promise<BoxRefusal> {
  const error = await promise.then(
    () => null,
    (caught: unknown) => caught,
  );
  expect(error).toBeInstanceOf(KeyBoxRefused);
  return (error as KeyBoxRefused).reason;
}

const finance: BoxKey = { collection: FINANCE };

describe('a signed key box', () => {
  it('opens when a member I confirmed signed it, and was allowed to seal it, to read only', async () => {
    const { ctx, crypto, lee } = await setup();
    const box = signedBy(lee, finance, 1);
    await expect(openKeyBox(ctx, { key: finance, version: 1, ...box })).resolves.toEqual({
      legacy: false,
    });
    expect(crypto.calls).toContain(`verifyKeyBox:${FINANCE}`);
    // Nobody compared Lee's fingerprint here: nothing is written under the key.
    expect(crypto.calls).toContain(`openCollection:${FINANCE}:unsigned`);
    expect(crypto.calls).not.toContain(`openCollection:${FINANCE}`);
  });

  it('opens a key I sealed myself, against the keys this browser holds', async () => {
    const { ctx, crypto, me } = await setup();
    const box = signedBy(me, 'space', 2);
    await expect(openKeyBox(ctx, { key: 'space', version: 2, ...box })).resolves.toEqual({
      legacy: false,
    });
    expect(crypto.calls).toContain(`openSpace:${SPACE}`);
  });

  it('is refused when the signature is not the sealer’s over this box', async () => {
    const { ctx, crypto, lee } = await setup();
    // Signed for another box, another key version and another key: none is this one.
    const other = signedBy(lee, finance, 1, { box: utf8('another-box') });
    expect(
      await refusal(openKeyBox(ctx, { key: finance, version: 1, sealed: encodeB64(BOX), sealedBy: other.sealedBy })),
    ).toBe('bad-signature');
    const later = signedBy(lee, finance, 2);
    expect(await refusal(openKeyBox(ctx, { key: finance, version: 1, ...later }))).toBe('bad-signature');
    const infra = signedBy(lee, { collection: INFRA }, 1);
    expect(await refusal(openKeyBox(ctx, { key: finance, version: 1, ...infra }))).toBe('bad-signature');
    expect(crypto.calls.some((call) => call.startsWith('openCollection'))).toBe(false);
  });

  it('is refused when the server made the signature up', async () => {
    const { ctx, crypto, lee } = await setup();
    const forged = {
      sealed: encodeB64(BOX),
      sealedBy: { account: lee.user, keyVersion: 1, signature: encodeB64(utf8('forged')) },
    };
    expect(await refusal(openKeyBox(ctx, { key: finance, version: 1, ...forged }))).toBe('bad-signature');
    const notEncoded = { sealed: encodeB64(BOX), sealedBy: { account: lee.user, keyVersion: 1, signature: '!!' } };
    expect(await refusal(openKeyBox(ctx, { key: finance, version: 1, ...notEncoded }))).toBe('bad-signature');
    expect(crypto.calls.some((call) => call.startsWith('openCollection'))).toBe(false);
  });

  it('is refused when the sealer is nobody the roster lists', async () => {
    const { ctx, lee } = await setup();
    const box = signedBy(lee, finance, 1);
    const stranger = { ...box.sealedBy, account: THEO };
    expect(await refusal(openKeyBox(ctx, { key: finance, version: 1, sealed: box.sealed, sealedBy: stranger }))).toBe(
      'sealer-unknown',
    );
  });

  it('is refused when I can not trace the sealer to myself or to a fingerprint a person compared', async () => {
    const { ctx, lee } = await setup({ confirmed: false });
    expect(await refusal(openKeyBox(ctx, { key: finance, version: 1, ...signedBy(lee, finance, 1) }))).toBe(
      'sealer-not-verified',
    );
  });

  it('is refused when the signature names another key version of the sealer than their bundle', async () => {
    const { ctx, lee } = await setup();
    const box = signedBy(lee, finance, 1, { signedVersion: 2 });
    expect(await refusal(openKeyBox(ctx, { key: finance, version: 1, ...box }))).toBe('sealer-version');
  });

  it('is refused when the sealer could not have been allowed to seal that key', async () => {
    const plain = await setup({ role: 'member' });
    const box = signedBy(plain.lee, finance, 1);
    expect(await refusal(openKeyBox(plain.ctx, { key: finance, version: 1, ...box }))).toBe('sealer-not-allowed');
    expect(
      await refusal(openKeyBox(plain.ctx, { key: 'space', version: 1, ...signedBy(plain.lee, 'space', 1) })),
    ).toBe('sealer-not-allowed');

    // Manage on the collection is enough for it, and manage-users for the space key.
    const manager = await setup({
      role: 'member',
      grants: [{ collection: FINANCE, grantee: `user:${LEE}`, permission: 'manage' }],
    });
    await expect(
      openKeyBox(manager.ctx, { key: finance, version: 1, ...signedBy(manager.lee, finance, 1) }),
    ).resolves.toEqual({ legacy: false });
    const users = await setup({ role: 'custom', custom: ['manage-users'] });
    await expect(
      openKeyBox(users.ctx, { key: 'space', version: 1, ...signedBy(users.lee, 'space', 1) }),
    ).resolves.toEqual({ legacy: false });
    // A custom member who may manage groups seals the keys of a collection they hold.
    const groups = await setup({
      role: 'custom',
      custom: ['manage-groups'],
      grants: [{ collection: FINANCE, grantee: `user:${LEE}`, permission: 'view' }],
    });
    await expect(
      openKeyBox(groups.ctx, { key: finance, version: 1, ...signedBy(groups.lee, finance, 1) }),
    ).resolves.toEqual({ legacy: false });
  });

  it('opens again without asking who sealed it, once accepted: a sealer who left changes nothing', async () => {
    const { ctx, lee, roster, crypto } = await setup();
    const box = signedBy(lee, finance, 1);
    await openKeyBox(ctx, { key: finance, version: 1, ...box });
    // Lee is removed from the roster, and nobody can trace them any more.
    roster.splice(roster.indexOf(lee), 1);
    crypto.calls.length = 0;
    await expect(openKeyBox(ctx, { key: finance, version: 1, ...box })).resolves.toEqual({
      legacy: false,
    });
    expect(crypto.calls).not.toContain(`verifyKeyBox:${FINANCE}`);
    // A box that differs is checked afresh, and fails.
    const other = signedBy(lee, finance, 1, { box: utf8('replacement') });
    expect(await refusal(openKeyBox(ctx, { key: finance, version: 1, ...other }))).toBe('sealer-unknown');
  });
});

describe('a key box from before keys were signed', () => {
  const unsigned = { sealed: encodeB64(BOX), sealedBy: null };

  it('is refused on a fresh browser until explicitly confirmed, then remembered and flagged', async () => {
    const { ctx, crypto, boxes } = await setup();
    // Fresh browser: never silently opened or pinned without explicit confirmation.
    expect(await refusal(openKeyBox(ctx, { key: finance, version: 1, ...unsigned }))).toBe('unsigned-unconfirmed');
    expect(crypto.calls.some((call) => call.startsWith('openCollection'))).toBe(false);
    expect(await boxes.load(ME, SPACE, `collection:${FINANCE}`, 1)).toBeUndefined();

    // Once explicitly confirmed, it opens read-only and is remembered.
    await expect(openKeyBox(ctx, { key: finance, version: 1, ...unsigned }, { acceptUnsigned: true })).resolves.toEqual({
      legacy: true,
    });
    expect(crypto.calls).toContain(`openCollection:${FINANCE}:unsigned`);
    expect((await boxes.load(ME, SPACE, `collection:${FINANCE}`, 1))?.signed).toBe(false);
    // The same box opens again without re-confirming, and is still flagged; nobody is asked who sealed it.
    await expect(openKeyBox(ctx, { key: finance, version: 1, sealed: unsigned.sealed, sealedBy: undefined })).resolves
      .toEqual({ legacy: true });
  });

  it('is refused when it is another box than the one accepted for that key and version', async () => {
    const { ctx } = await setup();
    await openKeyBox(ctx, { key: finance, version: 1, ...unsigned }, { acceptUnsigned: true });
    const swapped = { sealed: encodeB64(utf8('a-box-the-server-made')), sealedBy: null };
    expect(
      await refusal(openKeyBox(ctx, { key: finance, version: 1, ...swapped }, { acceptUnsigned: true })),
    ).toBe('unsigned-changed');
  });

  it('is refused once a signed box of that key was accepted: the signature can not be taken away', async () => {
    const { ctx, lee, crypto } = await setup();
    await openKeyBox(ctx, { key: finance, version: 1, ...signedBy(lee, finance, 1) });
    crypto.calls.length = 0;
    // The server serves a box of its own as the next version, with no signature (even with acceptUnsigned).
    const forged = { sealed: encodeB64(utf8('server-made-key')), sealedBy: null };
    expect(
      await refusal(openKeyBox(ctx, { key: finance, version: 2, ...forged }, { acceptUnsigned: true })),
    ).toBe('unsigned-downgrade');
    expect(crypto.calls.some((call) => call.startsWith('openCollection'))).toBe(false);
    // Nor is a box of another key of the space that this browser hadn't accepted before the first
    // signed one: the space has begun to be signed.
    expect(
      await refusal(openKeyBox(ctx, { key: { collection: INFRA }, version: 1, ...unsigned }, { acceptUnsigned: true })),
    ).toBe('unsigned-downgrade');
  });

  it('stays open after the space began to be signed, when this browser accepted it before', async () => {
    const { ctx, lee } = await setup();
    await openKeyBox(ctx, { key: finance, version: 1, ...unsigned }, { acceptUnsigned: true });
    await openKeyBox(ctx, { key: { collection: INFRA }, version: 1, ...signedBy(lee, { collection: INFRA }, 1) });
    await expect(openKeyBox(ctx, { key: finance, version: 1, ...unsigned })).resolves.toEqual({
      legacy: true,
    });
  });

  it('is replaced by a signed box of the same key and version', async () => {
    const { ctx, lee, boxes } = await setup();
    await openKeyBox(ctx, { key: finance, version: 1, ...unsigned }, { acceptUnsigned: true });
    const replacement = signedBy(lee, finance, 1, { box: utf8('re-sealed-by-lee') });
    await expect(openKeyBox(ctx, { key: finance, version: 1, ...replacement })).resolves.toEqual({
      legacy: false,
    });
    expect((await boxes.load(ME, SPACE, `collection:${FINANCE}`, 1))?.signed).toBe(true);
  });
});

describe('keys opened from an unsigned box', () => {
  const unsigned = { sealed: encodeB64(BOX), sealedBy: null };

  it('are read-only in the worker, on first sight and on every later visit', async () => {
    const { ctx, crypto } = await setup();
    await openKeyBox(ctx, { key: finance, version: 1, ...unsigned }, { acceptUnsigned: true });
    expect(crypto.calls).toContain(`openCollection:${FINANCE}:unsigned`);
    crypto.calls.length = 0;
    await openKeyBox(ctx, { key: finance, version: 1, ...unsigned });
    expect(crypto.calls).toContain(`openCollection:${FINANCE}:unsigned`);
  });

  it('are not marked read-only when a signed box of a member pinned here carried them', async () => {
    const { ctx, crypto, lee } = await setup({ pinned: true });
    await openKeyBox(ctx, { key: finance, version: 1, ...signedBy(lee, finance, 1) });
    expect(crypto.calls).toContain(`openCollection:${FINANCE}`);
    expect(crypto.calls).not.toContain(`openCollection:${FINANCE}:unsigned`);
  });
});

describe('the keys of a space with no chain', () => {
  it('processes signed boxes before unsigned boxes and refuses unseen unsigned boxes alongside signed ones', async () => {
    const { ctx, lee, crypto, boxes } = await setup({ pinned: true });
    const signed = signedBy(lee, { collection: INFRA }, 1);
    const spaceKey = encodeB64(utf8('space-box'));
    // A fresh browser receiving both a signed box and an attacker-injected unsigned box refuses the
    // unsigned box with `unsigned-downgrade` and never opens or pins it.
    expect(
      await refusal(
        openUnchainedKeys(
          ctx,
          {
            me: member(ME, { role: 'owner', sealedSpaceKey: spaceKey, sealedBy: null }),
            spaceKeyVersion: 1,
            collectionKeys: [
              { collection: INFRA, keyVersion: 1, ...signed },
              { collection: FINANCE, keyVersion: 1, sealed: encodeB64(BOX), sealedBy: null },
            ],
          },
          { acceptUnsigned: true },
        ),
      ),
    ).toBe('unsigned-downgrade');
    expect(crypto.calls).toContain(`openCollection:${INFRA}`);
    expect(crypto.calls).not.toContain(`openSpace:${SPACE}:unsigned`);
    expect(crypto.calls).not.toContain(`openCollection:${FINANCE}:unsigned`);
    expect(await boxes.load(ME, SPACE, 'space', 1)).toBeUndefined();
    expect(await boxes.load(ME, SPACE, `collection:${FINANCE}`, 1)).toBeUndefined();
  });

  it('lists previously accepted legacy keys when a later key becomes signed', async () => {
    const { ctx, lee } = await setup();
    const spaceKey = member(ME, { role: 'owner', sealedBy: null });
    // First, the legacy space was explicitly accepted before any key was signed.
    await openUnchainedKeys(
      ctx,
      {
        me: spaceKey,
        spaceKeyVersion: 1,
        collectionKeys: [{ collection: FINANCE, keyVersion: 1, sealed: encodeB64(BOX), sealedBy: null }],
      },
      { acceptUnsigned: true },
    );
    // Later, INFRA arrives signed; the previously accepted unsigned keys stay open and flagged.
    const signed = signedBy(lee, { collection: INFRA }, 1);
    const legacy = await openUnchainedKeys(ctx, {
      me: spaceKey,
      spaceKeyVersion: 1,
      collectionKeys: [
        { collection: INFRA, keyVersion: 1, ...signed },
        { collection: FINANCE, keyVersion: 1, sealed: encodeB64(BOX), sealedBy: null },
      ],
    });
    expect(legacy).toEqual(['space', `collection:${FINANCE}`]);
  });

  it('is not opened when the server forges a collection key box and seals it to me', async () => {
    const { deps, api, crypto, lee } = await setup({ pinned: true });
    const signedSpace = signedBy(lee, 'space', 1);
    const real = signedBy(lee, { collection: INFRA }, 1);
    // The server made this key itself; it can't sign as Lee, so it signs with whatever it has.
    const forged = {
      collection: FINANCE,
      keyVersion: 1,
      sealed: encodeB64(utf8('the-servers-own-key')),
      sealedBy: { account: lee.user, keyVersion: 1, signature: encodeB64(utf8('not-lees')) },
    };
    api.get.mockResolvedValue(
      spaceView({
        me: member(ME, { role: 'owner', sealedSpaceKey: signedSpace.sealed, sealedBy: signedSpace.sealedBy }),
        collectionKeys: [{ collection: INFRA, keyVersion: 1, ...real }, forged],
      }),
    );
    await expect(openSpaceKeys(deps, SPACE)).rejects.toBeInstanceOf(KeyBoxRefused);
    expect(crypto.calls).toContain(`openCollection:${INFRA}`);
    expect(crypto.calls).not.toContain(`openCollection:${FINANCE}`);

    // Nor when it leaves the signature off a key it had served signed before.
    const signed = signedBy(lee, { collection: FINANCE }, 1);
    api.get.mockResolvedValue(
      spaceView({
        me: member(ME, { role: 'owner', sealedSpaceKey: signedSpace.sealed, sealedBy: signedSpace.sealedBy }),
        collectionKeys: [{ collection: FINANCE, keyVersion: 1, ...signed }],
      }),
    );
    await openSpaceKeys(deps, SPACE);
    api.get.mockResolvedValue(
      spaceView({
        me: member(ME, { role: 'owner', sealedSpaceKey: signedSpace.sealed, sealedBy: signedSpace.sealedBy }),
        collectionKeys: [
          { collection: FINANCE, keyVersion: 2, sealed: encodeB64(utf8('the-servers-own-key')), sealedBy: null },
        ],
      }),
    );
    crypto.calls.length = 0;
    await expect(openSpaceKeys(deps, SPACE)).rejects.toBeInstanceOf(KeyBoxRefused);
    expect(crypto.calls).not.toContain(`openCollection:${FINANCE}`);
  });
});

describe('the account the server names as mine', () => {
  it('is checked against the one signed in here and never used in its place', async () => {
    const { deps, crypto, api, lee } = await setup();
    const signedIn: SpaceDeps = { ...deps, account: () => ME };
    expect(signedInAccount(signedIn, ME)).toBe(ME);
    expect(() => signedInAccount(signedIn, THEO)).toThrow(WrongAccount);
    expect(() => signedInAccount({ ...deps, account: () => null }, ME)).toThrow(WrongAccount);
    // Without a session (a test) the server's word stands.
    expect(signedInAccount(deps, THEO)).toBe(THEO);

    // The server can't reach an empty record by serving another id as mine: a box this browser
    // accepted stays the only one accepted for that key, and the space doesn't open at all.
    const signedSpace = signedBy(lee, 'space', 1);
    api.get.mockResolvedValue(
      spaceView({
        me: member(ME, { role: 'owner', sealedSpaceKey: signedSpace.sealed, sealedBy: signedSpace.sealedBy }),
        collectionKeys: [],
      }),
    );
    await openSpaceKeys(signedIn, SPACE);
    crypto.calls.length = 0;
    api.get.mockResolvedValue(
      spaceView({
        me: member(THEO, { role: 'owner', sealedSpaceKey: encodeB64(utf8('the-servers-own-key')) }),
      }),
    );
    await expect(openSpaceKeys(signedIn, SPACE)).rejects.toBeInstanceOf(WrongAccount);
    expect(crypto.calls.some((call) => call.startsWith('openSpace'))).toBe(false);
  });
});

describe('the sealer’s key version', () => {
  it('is the one the signature names, looked up as the sealer’s bundle at that version', async () => {
    const { ctx, lee } = await setup();
    // The bundle listed for Lee is at version 1: a box signed at version 1 verifies against it, and
    // one signed at another version has no bundle here to verify against, so it is refused.
    await expect(
      openKeyBox(ctx, { key: finance, version: 1, ...signedBy(lee, finance, 1, { signedVersion: 1 }) }),
    ).resolves.toEqual({ legacy: false });
    const earlier = signedBy(lee, { collection: INFRA }, 1, { signedVersion: 0 });
    expect(await refusal(openKeyBox(ctx, { key: { collection: INFRA }, version: 1, ...earlier }))).toBe(
      'sealer-version',
    );
  });
});

describe('a sealer nobody here has compared', () => {
  it('names the member whose fingerprint a person should compare, and opens once they did', async () => {
    const { ctx, deps, lee } = await setup({ confirmed: false });
    const box = { key: finance, version: 1, ...signedBy(lee, finance, 1) };
    const error = await openKeyBox(ctx, box).then(
      () => null,
      (caught: unknown) => caught,
    );
    expect(error).toBeInstanceOf(KeyBoxRefused);
    expect((error as KeyBoxRefused).reason).toBe('sealer-not-verified');
    // Nobody confirmed Lee, so Lee's own fingerprint is the one to compare.
    expect((error as KeyBoxRefused).compare?.user).toBe(LEE);

    await deps.pins?.save(ME, LEE, await fingerprintTextOf(lee));
    await expect(openKeyBox(ctx, box)).resolves.toEqual({ legacy: false });
  });

  it('names the root of the confirmations that lead to the sealer, not the sealer', async () => {
    const { ctx, deps, me, crypto } = await setup();
    // Theo, whom the server lists as an owner but nobody confirmed, confirmed Lee, who sealed the key.
    const theo = memberView(THEO, 'theo@example.co', { role: 'owner', invitedBy: THEO });
    const lee = await confirmedBy(THEO, memberView(LEE, 'lee@example.co', { role: 'admin' }));
    const roster = [me, theo, lee];
    const traced: BoxContext = { ...ctx, members: async () => roster };
    const box = { key: finance, version: 1, ...signedBy(lee, finance, 1) };
    const error = await openKeyBox(traced, box).then(
      () => null,
      (caught: unknown) => caught,
    );
    expect((error as KeyBoxRefused).reason).toBe('sealer-not-verified');
    expect((error as KeyBoxRefused).compare?.user).toBe(THEO);
    expect(crypto.calls.some((call) => call.startsWith('openCollection'))).toBe(false);

    await deps.pins?.save(ME, THEO, await fingerprintTextOf(theo));
    await expect(openKeyBox(traced, box)).resolves.toEqual({ legacy: false });
  });
});

describe('who may write under the keys of a space with no chain', () => {
  const kind = (reason: string) => `openCollection:${FINANCE}${reason}`;
  const sha256 = async (bytes: Uint8Array) =>
    encodeB64(new Uint8Array(await globalThis.crypto.subtle.digest('SHA-256', bytes as BufferSource)));

  it('is a key I sealed, or one a member pinned here sealed, and nobody else', async () => {
    const mine = await setup();
    await openKeyBox(mine.ctx, { key: finance, version: 1, ...signedBy(mine.me, finance, 1) });
    expect(mine.crypto.calls).toContain(kind(''));
    expect((await mine.boxes.load(ME, SPACE, `collection:${FINANCE}`, 1))?.writable).toBe(true);

    const pinned = await setup({ pinned: true });
    await openKeyBox(pinned.ctx, { key: finance, version: 1, ...signedBy(pinned.lee, finance, 1) });
    expect(pinned.crypto.calls).toContain(kind(''));
    expect((await pinned.boxes.load(ME, SPACE, `collection:${FINANCE}`, 1))?.writable).toBe(true);
  });

  it('is not a key an admin the server lists sealed, though my confirmation of them verifies', async () => {
    const { ctx, crypto, boxes, lee } = await setup({ role: 'admin' });
    clearOpenedUnsigned();
    const told: string[] = [];
    await expect(
      openKeyBox(
        ctx,
        { key: finance, version: 1, ...signedBy(lee, finance, 1) },
        { onReadOnly: (note) => told.push(`${note.reason}:${note.member?.user}`) },
      ),
    ).resolves.toEqual({ legacy: false });
    // It opens, to read, and nothing is sealed or written under it; the page is told whom to compare,
    // and the key is read-only for that reason, not as one nobody signed.
    expect(crypto.calls).toContain(kind(':unsigned'));
    expect(crypto.calls).not.toContain(kind(''));
    expect(told).toEqual([`untrusted:${LEE}`]);
    expect(openedReadOnlyReason(SPACE, FINANCE)).toBe('untrusted');
    expect(await boxes.load(ME, SPACE, `collection:${FINANCE}`, 1)).toEqual({
      hash: await sha256(BOX),
      signed: true,
      writable: false,
    });
  });

  it('becomes a key to write under once the sealer is pinned, the same box opened again', async () => {
    const { ctx, deps, crypto, boxes, lee } = await setup();
    const box = { key: finance, version: 1, ...signedBy(lee, finance, 1) };
    await openKeyBox(ctx, box);
    expect(crypto.calls).toContain(kind(':unsigned'));

    await deps.pins?.save(ME, LEE, await fingerprintTextOf(lee));
    crypto.calls.length = 0;
    await openKeyBox(ctx, box);
    expect(crypto.calls).toContain(kind(''));
    expect((await boxes.load(ME, SPACE, `collection:${FINANCE}`, 1))?.writable).toBe(true);
  });

  it('is asked again for a box kept before this was asked, and read only when it can not be shown', async () => {
    const { ctx, deps, crypto, boxes, lee, roster } = await setup();
    const box = { key: finance, version: 1, ...signedBy(lee, finance, 1) };
    await boxes.save(ME, SPACE, `collection:${FINANCE}`, 1, { hash: await sha256(BOX), signed: true });

    // The sealer is not pinned: the kept box still opens, to read only, and the record is as it was.
    await openKeyBox(ctx, box);
    expect(crypto.calls).toContain(kind(':unsigned'));
    expect(await boxes.load(ME, SPACE, `collection:${FINANCE}`, 1)).toEqual({
      hash: await sha256(BOX),
      signed: true,
    });

    // A sealer who is gone can't be shown either way: read only, never refused, and the reason is
    // told: the key was sealed by a former member.
    clearOpenedUnsigned();
    roster.splice(roster.indexOf(lee), 1);
    crypto.calls.length = 0;
    const notes: ReadOnlyNote[] = [];
    await expect(
      openKeyBox(ctx, box, { onReadOnly: (note) => notes.push(note) }),
    ).resolves.toEqual({ legacy: false });
    expect(crypto.calls).toContain(kind(':unsigned'));
    expect(notes).toEqual([{ reason: 'former' }]);
    expect(openedReadOnlyReason(SPACE, FINANCE)).toBe('former');

    // Pinned and listed, the same kept box is one to write under.
    roster.push(lee);
    await deps.pins?.save(ME, LEE, await fingerprintTextOf(lee));
    crypto.calls.length = 0;
    await openKeyBox(ctx, box);
    expect(crypto.calls).toContain(kind(''));
    expect((await boxes.load(ME, SPACE, `collection:${FINANCE}`, 1))?.writable).toBe(true);
  });
});

describe('a box sealed under a key version its sealer has since replaced', () => {
  const kind = (reason: string) => `openCollection:${FINANCE}${reason}`;

  it('is writable once the sealer is pinned: the pin of their current bundle stands for their history', async () => {
    const { ctx, deps, crypto, lee } = await setup();
    // The bundle this browser saw vouched for Lee at version 0, which the history serves.
    const earlier = utf8('lee-bundle-at-version-0');
    deps.pastBundle = async () => earlier;
    const box = {
      key: finance,
      version: 1,
      ...signedBy(lee, finance, 1, { signedVersion: 0, bundle: earlier }),
    };
    await openKeyBox(ctx, box);
    expect(crypto.calls).toContain(kind(':unsigned'));

    await deps.pins?.save(ME, LEE, await fingerprintTextOf(lee));
    crypto.calls.length = 0;
    await openKeyBox(ctx, box);
    expect(crypto.calls).toContain(kind(''));
  });
});

describe('openedReadOnlyReason', () => {
  it('reports an unsigned collection key ahead of a signed-but-read-only space key', () => {
    clearOpenedUnsigned();
    markOpenedKey(SPACE, 'space', 'untrusted');
    markOpenedKey(SPACE, `collection:${FINANCE}`, 'unsigned');
    markOpenedKey(SPACE, `collection:${INFRA}`, 'former');

    expect(openedReadOnlyReason(SPACE, FINANCE)).toBe('unsigned');
    expect(isOpenedUnsigned(SPACE, FINANCE)).toBe(true);
    // When the collection key is not unsigned, the space key's reason still leads.
    expect(openedReadOnlyReason(SPACE, INFRA)).toBe('untrusted');
    expect(isOpenedUnsigned(SPACE, INFRA)).toBe(false);

    markOpenedKey(SPACE, 'space', 'former');
    expect(openedReadOnlyReason(SPACE, FINANCE)).toBe('unsigned');
    expect(isOpenedUnsigned(SPACE, FINANCE)).toBe(true);
    clearOpenedUnsigned();
  });
});

describe('unchained confirmation replay and unpinned sealer restriction', () => {
  it('opens a box sealed by an unpinned member with only a replayed chain-era confirm statement read-only and blocks writes', async () => {
    const { deps, api, crypto, lee } = await setup({ role: 'admin', pinned: false });
    clearOpenedUnsigned();
    // Lee has only a legacy/chain-era `"confirm"` statement and is not locally pinned.
    expect(lee.confirmation).not.toBeNull();
    const spaceBox = signedBy(lee, 'space', 1);
    const colBox = signedBy(lee, finance, 1);
    api.list.mockResolvedValue([
      {
        space: spaceView().space,
        member: member(ME, { role: 'owner', sealedSpaceKey: spaceBox.sealed, sealedBy: spaceBox.sealedBy }),
      },
    ]);
    api.get.mockResolvedValue(
      spaceView({
        me: member(ME, { role: 'owner', sealedSpaceKey: spaceBox.sealed, sealedBy: spaceBox.sealedBy }),
        collectionKeys: [{ collection: FINANCE, keyVersion: 1, ...colBox }],
      }),
    );

    // Neither the space nor collection is offered for item writes: both opened read-only (`unsigned`).
    expect((await loadSpaceAccess(deps)).writable).toEqual([]);
    expect(crypto.calls).toContain(`openSpace:${SPACE}:unsigned`);
    expect(crypto.calls).toContain(`openCollection:${FINANCE}:unsigned`);
    expect(crypto.calls).not.toContain(`openSpace:${SPACE}`);
    expect(crypto.calls).not.toContain(`openCollection:${FINANCE}`);
    expect(openedReadOnlyReason(SPACE, FINANCE)).toBe('untrusted');

    // Once Lee is explicitly pinned in this browser, the same boxes open writable.
    await deps.pins?.save(ME, LEE, await fingerprintTextOf(lee));
    crypto.calls.length = 0;
    const writable = (await loadSpaceAccess(deps)).writable;
    expect(writable.map((entry) => entry.collectionId)).toEqual([FINANCE]);
    expect(crypto.calls).toContain(`openSpace:${SPACE}`);
    expect(crypto.calls).toContain(`openCollection:${FINANCE}`);
    clearOpenedUnsigned();
  });
});
