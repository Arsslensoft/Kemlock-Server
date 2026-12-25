import { beforeEach, describe, expect, it, vi } from 'vitest';
import { createApi } from '@/api/client';
import { ApiError, NetworkError } from '@/api/errors';
import type { InstallRequest, RotationPlanDto, StagedItemDto } from '@/api/rotation';
import type { ItemDto } from '@/api/types';
import { createSession } from '@/app/session';
import { startSessionCheck } from '@/app/sessionCheck';
import { encodeB64, fromUtf8, utf8 } from '@/lib/b64url';
import { makeBundleB64 } from '@/test/bundles';
import { problem } from '@/test/render';
import { crypto as fakeCrypto, fakeCalls, resetFakeCrypto } from '@/test/fake-crypto';
import { SecretKeyRequiredError } from '@/lib/errors';
import { PasskeyError } from '@/lib/passkey';
import { registerLocalStore } from '@/local/registry';
import {
  RotationBlockedError,
  RotationCancelled,
  RotationPasswordError,
  RotationProofSpentError,
  RotationUnknownError,
  type RotationDeps,
  readdPasskeyUnlock,
  rotateKeys,
  rotationSession,
} from './rotationModel';
import { verifiedRotationContacts } from './useRotateKeys';

const USER = '00000000-0000-4000-8000-000000000001';
const DEVICE = '00000000-0000-4000-8000-0000000000d1';
const OWNER = `user:${USER}`;

function plan(overrides: Partial<RotationPlanDto> = {}): RotationPlanDto {
  return {
    keyVersion: 1,
    hasPassword: true,
    publicBundle: 'YnVuZGxl',
    kit: null,
    passkeys: [],
    deviceCopies: [],
    emergency: [],
    asContact: [],
    recovery: [],
    sends: [],
    items: { count: 2 },
    spaces: 0,
    previousKeys: null,
    ...overrides,
  };
}

function item(id: string, revision: number): ItemDto {
  return {
    id,
    owner: OWNER,
    kind: 'login',
    format: 'kem1',
    revision,
    keyVersion: 1,
    ciphertext: encodeB64(utf8(JSON.stringify([id, OWNER, 'login', revision, '{"name":"x"}']))),
    itemKey: encodeB64(utf8('item-key')),
  };
}

const A = '00000000-0000-4000-8000-00000000000a';
const B = '00000000-0000-4000-8000-00000000000b';

function incomplete(): ApiError {
  return new ApiError(409, { type: 'urn:kemlock:problem:rotation-incomplete', title: 'changed' } as never);
}

/** The server's refusal of a proof that ran out. */
function refused(): ApiError {
  return new ApiError(400, { type: 'urn:kemlock:problem:invalid-request', title: 'bad', detail: 'the code is wrong' } as never);
}

function setup(overrides: { plans?: RotationPlanDto[]; pages?: ItemDto[][]; install?: () => Promise<unknown> } = {}) {
  const plans = overrides.plans ?? [plan()];
  const pages = overrides.pages ?? [[item(A, 1), item(B, 3)]];
  const staged: Array<{ rotationId: string; toVersion: number; ids: string[]; bytes: number }> = [];
  const stagedItems: StagedItemDto[] = [];
  const installs: InstallRequest[] = [];
  let planCalls = 0;
  let syncCalls = 0;
  const api = {
    plan: vi.fn(async () => plans[Math.min(planCalls++, plans.length - 1)] as RotationPlanDto),
    stage: vi.fn(
      async (request: {
        rotationId: string;
        toVersion: number;
        items: StagedItemDto[];
      }) => {
      stagedItems.push(...request.items);
      staged.push({
        rotationId: request.rotationId,
        toVersion: request.toVersion,
        ids: request.items.map((i) => i.id),
        bytes: request.items.reduce((sum, i) => sum + i.ciphertext.length + i.itemKey.length, 0),
      });
      return { staged: request.items.length };
    }),
    abandon: vi.fn(async () => undefined),
    install: vi.fn(async (request: InstallRequest) => {
      installs.push(request);
      if (overrides.install) return (await overrides.install()) as never;
      return { keyVersion: 2, tokens: null };
    }),
    finishSpaces: vi.fn(async () => undefined),
    prelogin: vi.fn(async () => ({ memoryKib: 65536, iterations: 3, parallelism: 4, salt: encodeB64(new Uint8Array(16)) })),
    opaqueStart: vi.fn(async () => ({ response: encodeB64(utf8('resp')), loginState: 'state' })),
    sync: vi.fn(async () => {
      const page = pages[Math.min(syncCalls++, pages.length - 1)] ?? [];
      return { notModified: false as const, page: { items: page, cursor: 'c', more: false } };
    }),
  };
  const deps: RotationDeps = {
    api: api as unknown as RotationDeps['api'],
    sends: { list: vi.fn(async () => []) },
    crypto: fakeCrypto,
    userId: USER,
    deviceId: DEVICE,
    randomBytes: (n) => new Uint8Array(n).fill(7),
  };
  return { api, deps, staged, installs, stagedItems };
}

describe('rotateKeys', () => {
  beforeEach(async () => {
    resetFakeCrypto();
    await fakeCrypto.unlock(USER, utf8(`wrapped:${USER}`), utf8('mk'), utf8('ek'));
  });

  it('moves every item, stages them, proves the password and installs once', async () => {
    const { api, deps, staged, installs } = setup();
    const progress: string[] = [];
    const result = await rotateKeys(deps, { email: 'sam@example.org', password: 'correct horse', makeKit: true }, (p) =>
      progress.push(`${p.phase}:${p.done}/${p.total}`),
    );

    expect(result).toMatchObject({ keyVersion: 2, kit: { kitId: 'NEWKIT22' } });
    expect(result.kit?.pieces).toHaveLength(3);
    expect(staged).toHaveLength(1);
    expect(staged[0]?.ids.sort()).toEqual([A, B]);
    expect(staged[0]?.toVersion).toBe(2);
    expect(installs).toHaveLength(1);
    const request = installs[0];
    expect(request).toMatchObject({
      fromVersion: 1,
      toVersion: 2,
      loginState: 'state',
      kit: { kitId: 'NEWKIT22' },
      dropKit: false,
      spacesHandled: false,
    });
    expect(request?.rotationId).toBe(staged[0]?.rotationId);
    expect(fromUtf8(decodeWrapped(request?.wrappedRootKey))).toContain('wrapped:v2');
    expect(result.rewritten.map((i) => [i.id, i.revision, i.keyVersion]).sort()).toEqual([
      [A, 2, 2],
      [B, 4, 2],
    ]);
    expect(progress).toContain('items:2/2');
    // There are none: "0 of 0" says nothing
    expect(progress.filter((p) => p.startsWith('sends'))).toEqual([]);
    expect(progress.at(-1)).toBe('done:1/1');
    expect(api.abandon).not.toHaveBeenCalled();
    // The worker started, moved, and committed; it never aborted.
    expect(fakeCalls).toContain('rotationStart');
    expect(fakeCalls.filter((call) => call === 'rotationResealItem')).toHaveLength(2);
    expect(fakeCalls.indexOf('rotationCommit')).toBeGreaterThan(fakeCalls.indexOf('rotationWrapPassword'));
    expect(fakeCalls).not.toContain('rotationAbort');
  });

  it('signs each item it moves as a write of the account, by the new keys, and lists it signed', async () => {
    const { deps, stagedItems } = setup();
    const result = await rotateKeys(deps, { email: 'sam@example.org', password: 'correct horse', makeKit: false });
    expect(stagedItems).toHaveLength(2);
    for (const entry of stagedItems) {
      expect(entry.writer).toBe(USER);
      expect(entry.writerKeyVersion).toBe(2);
      expect(entry.writeSignature).toBeTruthy();
    }
    // What the keeper lists next carries the same signatures.
    expect(result.rewritten.map((i) => [i.writer, i.writerKeyVersion])).toEqual([
      [USER, 2],
      [USER, 2],
    ]);
    expect(result.rewritten.every((i) => i.writeSignature)).toBe(true);
  });

  it('always makes a new Recovery Kit for an account with no password', async () => {
    const { deps, installs } = setup({ plans: [plan({ hasPassword: false })] });
    const result = await rotateKeys(deps, { email: 'sam@example.org', password: '', makeKit: false });
    expect(installs[0]?.kit?.kitId).toBe('NEWKIT22');
    expect(result.kit?.pieces).toHaveLength(3);
  });

  it('asks for a new proof, and does not retry with the one it used, when the account changed', async () => {
    const { deps, api } = setup({
      install: async () => {
        throw incomplete();
      },
    });
    await expect(
      rotateKeys(deps, { email: 'sam@example.org', password: 'pw', makeKit: false, proof: '123456' }),
    ).rejects.toBeInstanceOf(RotationProofSpentError);
    expect(api.install).toHaveBeenCalledTimes(1);
    expect(api.abandon).toHaveBeenCalled();
  });

  it('installs nothing until the new Recovery Kit is confirmed saved', async () => {
    const { deps, api } = setup({});
    const confirmKit = vi.fn(async (_kit: { pieces: string[] }): Promise<false> => false);
    await expect(
      rotateKeys({ ...deps, confirmKit }, { email: 'sam@example.org', password: 'pw', makeKit: true }),
    ).rejects.toBeInstanceOf(RotationCancelled);
    expect(confirmKit.mock.calls[0]?.[0].pieces.length).toBeGreaterThan(0);
    expect(api.install).not.toHaveBeenCalled();
    expect(api.abandon).toHaveBeenCalled();

    const yes = setup({});
    await rotateKeys(
      { ...yes.deps, confirmKit: async () => ({}) },
      { email: 'sam@example.org', password: 'pw', makeKit: true },
    );
    expect(yes.api.install).toHaveBeenCalledTimes(1);
  });

  it('installs with the proof given beside the saved kit, and asks again beside the same kit when it ran out', async () => {
    let calls = 0;
    const { deps, installs } = setup({
      install: async () => {
        if (calls++ === 0) throw refused();
        return { keyVersion: 2, tokens: null };
      },
    });
    const proofs = ['111111', '222222'];
    const seen: Array<{ pieces: string[]; refused?: unknown }> = [];
    const result = await rotateKeys(
      {
        ...deps,
        confirmKit: async (kit) => {
          seen.push(kit);
          return { proof: proofs[seen.length - 1] as string };
        },
      },
      { email: 'sam@example.org', password: 'pw', makeKit: true },
    );
    expect(installs.map((request) => request.proof)).toEqual(proofs);
    expect(seen).toHaveLength(2);
    expect(seen[0]?.refused).toBeUndefined();
    expect(seen[1]?.refused).toBeInstanceOf(ApiError);
    expect(seen[1]?.pieces).toEqual(seen[0]?.pieces);
    expect(installs[1]?.kit).toEqual(installs[0]?.kit);
    expect(result.kit?.pieces).toEqual(seen[0]?.pieces);
  });

  it('says it is not known whether the keys were rotated when the answer to a new kit\'s install is lost', async () => {
    const { deps } = setup({
      install: async () => {
        throw new NetworkError(new Error('offline'));
      },
    });
    await expect(
      rotateKeys({ ...deps, confirmKit: async () => ({}) }, { email: 'sam@example.org', password: 'pw', makeKit: true }),
    ).rejects.toBeInstanceOf(RotationUnknownError);
  });

  it('sends the list of the items it moved with the install, signed by the new keys', async () => {
    const { deps, api } = setup({});
    const manifest = vi.fn(async (_items: ItemDto[]) => new Uint8Array([1, 2, 3]));
    await rotateKeys({ ...deps, manifest }, { email: 'sam@example.org', password: 'pw', makeKit: false });

    expect(manifest.mock.calls[0]?.[0].length).toBeGreaterThan(0);
    const request = api.install.mock.calls[0]?.[0];
    expect(request?.manifest?.manifest).toBe(encodeB64(new Uint8Array([1, 2, 3])));
    expect(request?.manifest?.signature).toBeTruthy();
  });

  it('hands the new kit over as soon as the server has the keys, before they are made the account\'s', async () => {
    const seen: Array<string | undefined> = [];
    const failing = {
      ...fakeCrypto,
      rotationCommit: vi.fn(async () => Promise.reject(new Error('the worker failed'))),
    };
    const { deps } = setup();
    await expect(
      rotateKeys(
        { ...deps, crypto: failing, onInstalled: ({ kit }) => seen.push(kit?.kitId) },
        { email: 'sam@example.org', password: 'pw', makeKit: true },
      ),
    ).rejects.toThrow('the worker failed');
    // The pieces were given before the commit that failed.
    expect(seen).toEqual(['NEWKIT22']);
  });

  it('says a federated account is not rotated here, before the worker starts', async () => {
    const { deps, api } = setup();
    api.plan.mockRejectedValue(
      new ApiError(409, { type: 'urn:kemlock:problem:rotation-federated', title: 'federated' } as never),
    );
    await expect(
      rotateKeys(deps, { email: 'sam@example.org', password: 'pw', makeKit: false }),
    ).rejects.toMatchObject({ reason: 'federated' });
    expect(fakeCalls).not.toContain('rotationStart');
  });

  it('names a Send made while the items were moved, by reading and moving the Sends again each round', async () => {
    let attempts = 0;
    const { deps, installs } = setup({
      install: async () => {
        attempts += 1;
        if (attempts === 1) throw incomplete();
        return { keyVersion: 2, tokens: null };
      },
    });
    const send = (id: string) => ({ id, kind: 'text', sealedKey: encodeB64(utf8('key')), meta: encodeB64(utf8('meta')) });
    const list = vi
      .fn()
      .mockResolvedValueOnce([send('s1')])
      .mockResolvedValue([send('s1'), send('s2')]);
    await rotateKeys(
      { ...deps, sends: { list } as never },
      { email: 'sam@example.org', password: 'pw', makeKit: false },
    );
    expect(installs.map((request) => request.sends?.map((s) => s.id))).toEqual([['s1'], ['s1', 's2']]);
  });

  it('keeps every staging request under the body limit, however large the items', async () => {
    const big = (id: string) => {
      const base = item(id, 1);
      return {
        ...base,
        ciphertext: encodeB64(utf8(JSON.stringify([id, OWNER, 'login', 1, 'x'.repeat(700_000)]))),
      };
    };
    const ids = [A, B, '00000000-0000-4000-8000-00000000000c'];
    const { deps, staged } = setup({ pages: [ids.map(big)] });
    await rotateKeys(deps, { email: 'sam@example.org', password: 'pw', makeKit: false });
    // Each item is about 0.93 MB encoded: two would pass 1.2 MB, so each goes alone.
    expect(staged.map((request) => request.ids.length)).toEqual([1, 1, 1]);
    for (const request of staged) expect(request.bytes).toBeLessThanOrEqual(1_200_000);
  });

  it('seals again what this browser keeps for the account, after the install and before the new keys are committed', async () => {
    const order: string[] = [];
    const moved: string[] = [];
    const remove = registerLocalStore({
      name: 'test-store',
      resealAll: async (account, reseal) => {
        order.push(`reseal:${account}:${fakeCalls.includes('rotationCommit') ? 'after' : 'before'}`);
        moved.push(await reseal('anchor/one', 'v1:kept'));
      },
    });
    try {
      const { api, deps } = setup();
      api.install.mockImplementation(async () => {
        order.push('install');
        return { keyVersion: 2, tokens: null };
      });
      await rotateKeys(deps, { email: 'sam@example.org', password: 'pw', makeKit: false });
      expect(order).toEqual(['install', `reseal:${USER}:before`]);
      expect(moved).toEqual(['v2:kept']);
      expect(fakeCalls.indexOf('rotationResealLocal')).toBeLessThan(fakeCalls.indexOf('rotationCommit'));
    } finally {
      remove();
    }
  });

  it('does not seal again what this browser keeps when the install fails', async () => {
    const reseal = vi.fn(async () => undefined);
    const remove = registerLocalStore({ name: 'test-store', resealAll: reseal });
    try {
      const { deps } = setup({
        install: async () => {
          throw new ApiError(500, { type: 'urn:kemlock:problem:internal', title: 'no' } as never);
        },
      });
      await expect(rotateKeys(deps, { email: 'sam@example.org', password: 'pw', makeKit: false })).rejects.toBeInstanceOf(ApiError);
      expect(reseal).not.toHaveBeenCalled();
    } finally {
      remove();
    }
  });

  it('keeps the session through a check and a refused renewal between the install and the new keys', async () => {
    const soon = Date.now() + 600_000;
    const answered = { userId: USER, deviceId: DEVICE, admin: false } as const;
    const stored = new Map<string, string>();
    const storage = {
      getItem: (key: string) => stored.get(key) ?? null,
      setItem: (key: string, value: string) => void stored.set(key, value),
      removeItem: (key: string) => void stored.delete(key),
    };
    const seal = {
      seal: async (_tab: string, _account: string, _device: string, text: string) => text,
      open: async (_tab: string, _account: string, _device: string, text: string) => text,
      reset: async () => undefined,
    };
    const page = createSession({ storage, seal });
    page.signedIn({ email: 'sam@example.org', ...answered });
    page.unlocked();
    page.tokenStore.set({ access: 'old', refresh: 'old-refresh', accessExpiresAt: soon, refreshExpiresAt: soon });

    // The server has the new keys: it refuses the old access token and the old refresh token.
    const ended = vi.fn(() => page.end());
    const client = createApi({
      origin: 'https://vault.example.org',
      tokens: page.tokenStore,
      dpop: async () => 'proof',
      fetch: async () => problem(401, 'session-ended', {}, { 'WWW-Authenticate': 'DPoP error="invalid_token"' }),
      onSessionEnded: ended,
    });
    const stop = startSessionCheck({ open: () => true, ping: () => client.accountKeys() });
    let reloaded: string | undefined;
    const remove = registerLocalStore({
      name: 'test-store',
      resealAll: async () => {
        // Inside the gap: the minute's check, and another call, both refused.
        window.dispatchEvent(new Event('focus'));
        await expect(client.accountKeys()).rejects.toBeInstanceOf(ApiError);
        expect(page.tokenStore.get()?.access).toBe('old');
        // And what a reload here takes back.
        page.leaving();
        const next = createSession({ storage: { ...storage, removeItem: () => undefined }, seal, navigationType: () => 'reload' });
        await next.restore();
        reloaded = next.tokenStore.get()?.access;
      },
    });
    try {
      const { api, deps } = setup();
      api.install.mockImplementation(async () => ({
        keyVersion: 2,
        tokens: {
          accessToken: 'new',
          refreshToken: 'new-refresh',
          tokenType: 'DPoP',
          expiresIn: 600,
          refreshExpiresIn: 600,
          ...answered,
        },
      }) as never);
      await rotateKeys(
        { ...deps, session: rotationSession(client, page) },
        { email: 'sam@example.org', password: 'pw', makeKit: false },
      );
      expect(ended).not.toHaveBeenCalled();
      expect(page.getState().status).toBe('unlocked');
      expect(reloaded).toBe('new');
      expect(page.tokenStore.get()?.access).toBe('new');
      // The hold is let go: a session ended later is ended.
      await expect(client.accountKeys()).rejects.toBeInstanceOf(ApiError);
      expect(ended).toHaveBeenCalledOnce();
    } finally {
      stop();
      remove();
    }
  });

  it('removes what it cannot re-wrap and says how much', async () => {
    const withWraps = plan({
      kit: { kitId: 'OLDKITID' },
      passkeys: [{ id: 'p1', credentialId: 'Y3JlZA' }],
      emergency: [{ id: 'g1', state: 'confirmed', granteeId: null, granteeEmail: null, granteeBundle: null }],
      recovery: [{ space: 's1', keySeq: 4 }],
      deviceCopies: [{ deviceId: DEVICE }],
    });
    const { deps, installs } = setup({ plans: [withWraps] });
    const result = await rotateKeys(deps, { email: 'sam@example.org', password: 'pw', makeKit: false });
    expect(installs[0]).toMatchObject({
      dropKit: true,
      dropPasskeys: ['p1'],
      dropEmergency: ['g1'],
      dropRecovery: ['s1'],
      deviceCopy: { protection: 'web-crypto' },
    });
    expect(installs[0]?.kit).toBeUndefined();
    expect(result.removed).toEqual({ passkeys: [{ id: 'p1', credentialId: 'Y3JlZA' }], emergency: 1, recovery: 1 });
    expect(result.kit).toBeNull();
  });

  it('seals the new root key to a contact whose signed bundle the person compared, and only to that one', async () => {
    const GRANTEE = '00000000-0000-4000-8000-0000000000c1';
    const OTHER = '00000000-0000-4000-8000-0000000000c2';
    const bundle = makeBundleB64(GRANTEE);
    const swapped = makeBundleB64(GRANTEE, 1, 0x33);
    const validSig = encodeB64(utf8('sig'));
    const grant = (
      id: string,
      granteeId: string,
      granteeBundle: string,
      granteeBundleSignature: string | null = validSig,
    ) => ({
      id,
      state: 'confirmed',
      granteeId,
      granteeEmail: `${id}@example.org`,
      granteeBundle,
      granteeBundleSignature,
    });
    const held = plan({
      emergency: [
        grant('kept', GRANTEE, bundle),
        grant('swapped', GRANTEE, swapped),
        grant('unseen', OTHER, bundle),
        grant('wrong-account', OTHER, makeBundleB64(GRANTEE)),
        grant('unsigned', GRANTEE, bundle, null),
        grant('self', USER, makeBundleB64(USER)),
      ],
    });
    const { deps, installs } = setup({ plans: [held] });
    const result = await rotateKeys(deps, {
      email: 'sam@example.org',
      password: 'pw',
      makeKit: false,
      // The person compared `bundle` for `kept`, the old bundle for `swapped`, nothing for
      // `unseen`, a wrong-account bundle, an unsigned bundle, and their own account's bundle.
      emergencyKeep: {
        kept: bundle,
        swapped: bundle,
        'wrong-account': makeBundleB64(GRANTEE),
        unsigned: bundle,
        self: makeBundleB64(USER),
      },
    });
    const request = installs[0];
    expect(request?.emergency?.map((box) => box.id)).toEqual(['kept']);
    expect(request?.dropEmergency?.sort()).toEqual(['self', 'swapped', 'unseen', 'unsigned', 'wrong-account']);
    expect(fakeCalls.filter((call) => call === 'rotationSealEmergencyKey')).toHaveLength(1);
    expect(result.removed.emergency).toBe(5);
  });

  it('refuses to seal the new root key when an emergency contact bundle signature fails verification', async () => {
    const GRANTEE = '00000000-0000-4000-8000-0000000000c1';
    const bundle = makeBundleB64(GRANTEE);
    const held = plan({
      emergency: [
        {
          id: 'forged',
          state: 'confirmed',
          granteeId: GRANTEE,
          granteeEmail: 'forged@example.org',
          granteeBundle: bundle,
          granteeBundleSignature: encodeB64(utf8('bad-sig')),
        },
      ],
    });
    const { deps } = setup({ plans: [held] });
    await expect(
      rotateKeys(deps, {
        email: 'sam@example.org',
        password: 'pw',
        makeKit: false,
        emergencyKeep: { forged: bundle },
      }),
    ).rejects.toThrow('invalid');
  });

  it('gives a fingerprint only for an emergency contact whose bundle self-signature verifies', async () => {
    const GRANTEE = '00000000-0000-4000-8000-0000000000c1';
    const OTHER = '00000000-0000-4000-8000-0000000000c2';
    const validBundle = makeBundleB64(GRANTEE);
    const validSig = encodeB64(utf8('sig'));
    const contacts = await verifiedRotationContacts(
      [
        {
          id: 'good',
          state: 'confirmed',
          granteeId: GRANTEE,
          granteeEmail: 'good@example.org',
          granteeBundle: validBundle,
          granteeBundleSignature: validSig,
        },
        {
          id: 'no-sig',
          state: 'confirmed',
          granteeId: OTHER,
          granteeEmail: 'nosig@example.org',
          granteeBundle: makeBundleB64(OTHER),
          granteeBundleSignature: null,
        },
        {
          id: 'bad-sig',
          state: 'confirmed',
          granteeId: OTHER,
          granteeEmail: 'badsig@example.org',
          granteeBundle: makeBundleB64(OTHER),
          granteeBundleSignature: encodeB64(utf8('forged')),
        },
        {
          id: 'wrong-account',
          state: 'confirmed',
          granteeId: OTHER,
          granteeEmail: 'wrong@example.org',
          granteeBundle: validBundle,
          granteeBundleSignature: validSig,
        },
        {
          id: 'self',
          state: 'confirmed',
          granteeId: USER,
          granteeEmail: 'self@example.org',
          granteeBundle: makeBundleB64(USER),
          granteeBundleSignature: validSig,
        },
      ],
      USER,
      fakeCrypto,
    );
    // Every grant is listed, so the person sees which ones the rotation removes.
    expect(contacts.map((c) => c.id)).toEqual(['good', 'no-sig', 'bad-sig', 'wrong-account', 'self']);
    expect(contacts[0]?.fingerprint).toBeTruthy();
    for (const contact of contacts.slice(1)) {
      expect(contact, contact.id).toMatchObject({ bundle: null, fingerprint: null });
    }
  });

  it('seals a recovery enrolment to the key a verified chain gives, and removes the others', async () => {
    const held = plan({
      recovery: [
        { space: '00000000-0000-4000-8000-0000000000e1', keySeq: 4 },
        { space: '00000000-0000-4000-8000-0000000000e2', keySeq: 9 },
      ],
    });
    const { deps, installs } = setup({ plans: [held] });
    const recoveryKeys = vi.fn(async (space: string) =>
      space.endsWith('e1') ? new Uint8Array(1600).fill(5) : undefined,
    );
    const result = await rotateKeys(
      { ...deps, recoveryKeys },
      { email: 'sam@example.org', password: 'pw', makeKit: false },
    );
    expect(installs[0]?.recovery).toEqual([
      { space: '00000000-0000-4000-8000-0000000000e1', keySeq: 4, box: expect.any(String) },
    ]);
    expect(installs[0]?.dropRecovery).toEqual(['00000000-0000-4000-8000-0000000000e2']);
    expect(recoveryKeys).toHaveBeenCalledWith('00000000-0000-4000-8000-0000000000e1', 4);
    expect(result.removed.recovery).toBe(1);
  });

  it('asks nothing of a password an account without one does not have', async () => {
    const { api, deps, installs } = setup({ plans: [plan({ hasPassword: false })] });
    await rotateKeys(deps, { email: 'sam@example.org', password: '', makeKit: false });
    expect(api.prelogin).not.toHaveBeenCalled();
    expect(installs[0]?.loginState).toBeUndefined();
    expect(installs[0]?.wrappedRootKey).toBeUndefined();
  });

  it('refuses an account that is in a space before the worker starts', async () => {
    const { deps, api } = setup({ plans: [plan({ spaces: 2 })] });
    await expect(rotateKeys(deps, { email: 'sam@example.org', password: 'pw', makeKit: false })).rejects.toBeInstanceOf(
      RotationBlockedError,
    );
    expect(fakeCalls).not.toContain('rotationStart');
    expect(api.stage).not.toHaveBeenCalled();
  });

  it('stages what changed and installs again when the server says the account changed', async () => {
    let attempts = 0;
    const { deps, staged, installs } = setup({
      pages: [[item(A, 1), item(B, 3)], [item(A, 2), item(B, 3)]],
      install: async () => {
        attempts += 1;
        if (attempts === 1) throw incomplete();
        return { keyVersion: 2, tokens: null };
      },
    });
    const result = await rotateKeys(deps, { email: 'sam@example.org', password: 'pw', makeKit: false });
    expect(result.keyVersion).toBe(2);
    expect(installs).toHaveLength(2);
    // The item that moved on is listed at the revision it was staged again at.
    expect(result.rewritten.find((i) => i.id === A)?.revision).toBe(3);
    // Only the item that moved on is staged again.
    expect(staged.map((s) => s.ids)).toEqual([[A, B], [A]]);
    expect(fakeCalls.filter((call) => call === 'rotationCommit')).toHaveLength(1);
  });

  it('gives up after five rounds and leaves the account as it was', async () => {
    const { deps, api } = setup({
      install: async () => {
        throw incomplete();
      },
    });
    await expect(rotateKeys(deps, { email: 'sam@example.org', password: 'pw', makeKit: false })).rejects.toBeInstanceOf(
      ApiError,
    );
    expect(api.install).toHaveBeenCalledTimes(5);
    expect(api.abandon).toHaveBeenCalled();
    expect(fakeCalls).toContain('rotationAbort');
    expect(fakeCalls).not.toContain('rotationCommit');
  });

  it('says a wrong password, and drops what it staged', async () => {
    const { deps, api } = setup();
    const failing = { ...fakeCrypto, opaqueLoginFinish: vi.fn(async () => Promise.reject(new Error('no'))) };
    await expect(
      rotateKeys({ ...deps, crypto: failing }, { email: 'sam@example.org', password: 'nope', makeKit: false }),
    ).rejects.toBeInstanceOf(RotationPasswordError);
    expect(api.install).not.toHaveBeenCalled();
    expect(api.abandon).toHaveBeenCalled();
  });

  it('turns a 401 from the server into a wrong password', async () => {
    const { deps } = setup({
      install: async () => {
        throw new ApiError(401, { type: 'urn:kemlock:problem:unauthorized', title: 'no' } as never);
      },
    });
    await expect(rotateKeys(deps, { email: 'sam@example.org', password: 'pw', makeKit: false })).rejects.toBeInstanceOf(
      RotationPasswordError,
    );
  });
  it('proves a 2SKD password and wraps the rotated root key under rotationWrapPasswordV2', async () => {
    const { api, deps, installs } = setup();
    Object.assign(api, {
      preloginInfo: vi.fn(async () => ({
        kdf: { memoryKib: 65536, iterations: 3, parallelism: 4, salt: encodeB64(new Uint8Array(16)) },
        secretKeyVersion: 1,
        opaqueEpoch: 1,
      })),
    });

    const result = await rotateKeys(deps, {
      email: 'sam@example.org',
      password: 'correct horse',
      secretKey: 'KL1-000000-000000-000000-000000-00000',
      makeKit: false,
    });

    expect(result.keyVersion).toBe(2);
    expect(installs).toHaveLength(1);
    expect(fromUtf8(decodeWrapped(installs[0]?.wrappedRootKey))).toContain('wrapped-v2:v2:');
    expect(fakeCalls).toContain('derive2skdAuthSecret');
    expect(fakeCalls).toContain('rotationWrapPasswordV2');
    expect(fakeCalls).not.toContain('rotationWrapPassword');
    expect(fakeCalls.indexOf('rotationCommit')).toBeGreaterThan(
      fakeCalls.indexOf('rotationWrapPasswordV2'),
    );
  });

  it('aborts cleanly and reports SecretKeyRequiredError when a 2SKD account rotates without a Secret Key', async () => {
    const { api, deps } = setup();
    Object.assign(api, {
      preloginInfo: vi.fn(async () => ({
        kdf: { memoryKib: 65536, iterations: 3, parallelism: 4, salt: encodeB64(new Uint8Array(16)) },
        secretKeyVersion: 1,
        opaqueEpoch: 1,
      })),
    });

    await expect(
      rotateKeys(deps, { email: 'sam@example.org', password: 'correct horse', makeKit: false }),
    ).rejects.toBeInstanceOf(SecretKeyRequiredError);
    expect(api.install).not.toHaveBeenCalled();
    expect(api.abandon).toHaveBeenCalledOnce();
    expect(fakeCalls).toContain('rotationAbort');
  });
});

function decodeWrapped(value: string | undefined): Uint8Array {
  const bytes = value ? atob(value.replace(/-/g, '+').replace(/_/g, '/')) : '';
  return Uint8Array.from(bytes, (c) => c.charCodeAt(0));
}

describe('readdPasskeyUnlock', () => {
  const CREDENTIAL = encodeB64(utf8('credential'));

  beforeEach(async () => {
    resetFakeCrypto();
    await fakeCrypto.unlock(USER, utf8(`wrapped:${USER}`), utf8('mk'), utf8('ek'));
  });

  it('touches only that passkey and keeps the new root key wrapped under its PRF output', async () => {
    const putPrf = vi.fn(async () => undefined);
    const assert = vi.fn(async () => ({ credentialId: utf8('credential'), prfOutput: utf8('prf-output') }));
    await readdPasskeyUnlock({ api: { putPrf }, crypto: fakeCrypto, assert, randomBytes: (n) => new Uint8Array(n) }, { id: 'p1', credentialId: CREDENTIAL });
    expect(assert).toHaveBeenCalledWith(
      expect.objectContaining({ allowCredentials: [{ type: 'public-key', id: CREDENTIAL }] }),
    );
    expect(putPrf).toHaveBeenCalledWith('p1', { wrappedKey: expect.any(String), keyVersion: 1 }, undefined);
  });

  it('sends the fresh proof it was given with the copy', async () => {
    const putPrf = vi.fn(async () => undefined);
    const assert = vi.fn(async () => ({ credentialId: utf8('credential'), prfOutput: utf8('prf-output') }));
    await readdPasskeyUnlock(
      { api: { putPrf }, crypto: fakeCrypto, assert, randomBytes: (n) => new Uint8Array(n) },
      { id: 'p1', credentialId: CREDENTIAL },
      '731904',
    );
    expect(putPrf).toHaveBeenCalledWith('p1', { wrappedKey: expect.any(String), keyVersion: 1 }, '731904');
  });

  it('refuses another passkey, or one that gives no PRF output', async () => {
    const putPrf = vi.fn(async () => undefined);
    const other = vi.fn(async () => ({ credentialId: utf8('someone-else'), prfOutput: utf8('prf') }));
    const none = vi.fn(async () => ({ credentialId: utf8('credential') }));
    for (const assert of [other, none]) {
      await expect(
        readdPasskeyUnlock({ api: { putPrf }, crypto: fakeCrypto, assert }, { id: 'p1', credentialId: CREDENTIAL }),
      ).rejects.toBeInstanceOf(PasskeyError);
    }
    expect(putPrf).not.toHaveBeenCalled();
  });

  it('calls a proof builder only after the passkey touch succeeds', async () => {
    const order: string[] = [];
    const putPrf = vi.fn(async () => {
      order.push('putPrf');
    });
    const assert = vi.fn(async () => {
      order.push('assert');
      return { credentialId: utf8('credential'), prfOutput: utf8('prf-output') };
    });
    const buildProof = vi.fn(async () => {
      order.push('proof');
      return '731904';
    });
    await readdPasskeyUnlock(
      { api: { putPrf }, crypto: fakeCrypto, assert, randomBytes: (n) => new Uint8Array(n) },
      { id: 'p1', credentialId: CREDENTIAL },
      buildProof,
    );
    expect(order).toEqual(['assert', 'proof', 'putPrf']);
    expect(putPrf).toHaveBeenCalledWith('p1', { wrappedKey: expect.any(String), keyVersion: 1 }, '731904');

    // When the passkey touch fails or returns no PRF output, the proof builder is never called.
    const unused = vi.fn(async () => '731904');
    await expect(
      readdPasskeyUnlock(
        {
          api: { putPrf },
          crypto: fakeCrypto,
          assert: vi.fn(async () => ({ credentialId: utf8('credential') })),
        },
        { id: 'p1', credentialId: CREDENTIAL },
        unused,
      ),
    ).rejects.toBeInstanceOf(PasskeyError);
    expect(unused).not.toHaveBeenCalled();
  });
});
