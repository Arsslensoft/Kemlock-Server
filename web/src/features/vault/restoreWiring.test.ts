// A restore as it is wired to the page: what is read again, and which spaces are ready for it.
import { describe, expect, it, vi } from 'vitest';
import type { SpaceTrust } from '@/features/spaces/chain';
import { createOutboxStore } from './restoreOutbox';
import { type RestoreParts, createRestoreEnv } from './restoreWiring';
import { type VaultItem, VaultStore } from './vault';

const ACCOUNT = '99999999-9999-4999-8999-999999999999';
const ONE = 'space:11111111-1111-4111-8111-111111111111';
const TWO = 'space:22222222-2222-4222-8222-222222222222';
const seal = {
  sealLocal: async (label: string, text: string) => `${label}\n${text}`,
  openLocal: async (label: string, sealed: string) => sealed.slice(label.length + 1),
};

function setup(trust: Record<string, unknown> = {}, fail = false) {
  const store = new VaultStore();
  const seen: string[][] = [];
  const order: string[] = [];
  const parts: RestoreParts = {
    account: ACCOUNT,
    deps: {} as RestoreParts['deps'],
    store,
    outbox: createOutboxStore(undefined, seal),
    keeper: {
      acceptServed: vi.fn(async () => ({})),
      forgetDeletions: vi.fn(async () => undefined),
      acceptedList: vi.fn(async () => ({ manifest: null, byFormer: false, vouched: [], deleted: {} })),
      settled: vi.fn(async () => undefined),
      republish: vi.fn(async () => true),
      reset: vi.fn(() => void order.push('keeper')),
    },
    sync: {
      reset: () => void order.push('sync.reset'),
      async runSync() {
        order.push('runSync');
        seen.push([...store.restoring]);
        if (fail) throw new Error('offline');
      },
    },
    forgetKeys: () => void order.push('keys'),
    chain: async (space) => trust[space] as SpaceTrust,
  };
  return { env: createRestoreEnv(parts), store, seen, order };
}

describe('reading a restored server again', () => {
  it('forgets what was held and reads with the accepted owners marked, only for that read', async () => {
    const run = setup();
    run.store.items.set('a', { id: 'a' } as VaultItem);
    await run.env.readAgain([ONE, TWO]);
    expect(run.order).toEqual(['sync.reset', 'keys', 'keeper', 'runSync']);
    expect(run.store.items.size).toBe(0);
    expect(run.seen).toEqual([[ONE, TWO]]);
    expect(run.store.restoring.size).toBe(0);
  });

  it('drops the marks when the read fails too', async () => {
    const run = setup({}, true);
    await expect(run.env.readAgain([ONE, TWO])).rejects.toThrow('offline');
    expect(run.store.restoring.size).toBe(0);
  });

  it('takes a space as the base only on a checked history with nobody back in it', async () => {
    const one = ONE.slice('space:'.length);
    const two = TWO.slice('space:'.length);
    const run = setup({ [one]: { kind: 'verified' }, [two]: { kind: 'verified', returned: ['x'] } });
    expect(await run.env.ready(`user:${ACCOUNT}`)).toBe(true);
    expect(await run.env.ready(ONE)).toBe(true);
    expect(await run.env.ready(TWO)).toBe(false);
    const first = setup({ [one]: { kind: 'first-contact', restored: true }, [two]: { kind: 'unchained' } });
    expect(await first.env.ready(ONE)).toBe(false);
    expect(await first.env.ready(TWO)).toBe(true);
  });
});
