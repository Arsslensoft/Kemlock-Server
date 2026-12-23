// What the person's word on a restore does, for the owners it is said of.
import { describe, expect, it, vi } from 'vitest';
import { utf8 } from '@/lib/b64url';
import { manifestKeeper } from '@/manifest/instance';
import { crypto, resetFakeCrypto } from '@/test/fake-crypto';
import { acceptRestored } from './hooks';
import type { RestoreEnv } from './restore';
import { createOutboxStore } from './restoreOutbox';
import { VaultStore } from './vault';

const mocks = vi.hoisted(() => ({ account: '99999999-9999-4999-8999-999999999999', env: undefined as unknown }));
vi.mock('./restoreWiring', () => ({ createRestoreEnv: () => mocks.env }));
vi.mock('@/app/services', async (importOriginal) => {
  const real = await importOriginal<typeof import('@/app/services')>();
  return {
    ...real,
    session: { ...real.session, getState: () => ({ ...real.session.getState(), userId: mocks.account }) },
  };
});

const OWN = `user:${mocks.account}`;
const ONE = 'space:11111111-1111-4111-8111-111111111111';
const TWO = 'space:22222222-2222-4222-8222-222222222222';
const seal = {
  sealLocal: async (label: string, text: string) => `${label}\n${text}`,
  openLocal: async (label: string, sealed: string) => sealed.slice(label.length + 1),
};

describe('saying a server was restored', () => {
  it('takes the ready owners as the base and signs their lists, and leaves the others alone', async () => {
    resetFakeCrypto();
    await crypto.unlock(mocks.account, utf8(`wrapped:${mocks.account}`), new Uint8Array(), new Uint8Array());
    const accept = vi.fn(async () => ({}));
    const readAgain = vi.fn(async () => undefined);
    const outbox = createOutboxStore(undefined, seal);
    const env: RestoreEnv = {
      account: mocks.account,
      deps: { api: {} as RestoreEnv['deps']['api'], crypto },
      store: new VaultStore(),
      outbox,
      accept,
      readAgain,
      ready: async (owner) => owner !== TWO,
      forget: async () => undefined,
    };
    mocks.env = env;
    const republish = vi.spyOn(manifestKeeper, 'republish').mockResolvedValue(true);
    vi.spyOn(manifestKeeper, 'settled').mockResolvedValue(undefined);
    vi.spyOn(manifestKeeper, 'verify').mockResolvedValue(undefined);

    const result = await acceptRestored([OWN, ONE, TWO]);
    expect(result.waiting).toEqual([TWO]);
    expect(accept.mock.calls).toEqual([[OWN], [ONE]]);
    expect(readAgain).toHaveBeenCalledWith([OWN, ONE]);
    expect(republish.mock.calls).toEqual([[OWN], [ONE]]);
  });
});
