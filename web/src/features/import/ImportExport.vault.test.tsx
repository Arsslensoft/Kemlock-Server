import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { BatchRequest } from '@/api/types';
import { crypto, resetFakeCrypto } from '@/test/fake-crypto';
import { vaultStore } from '@/features/vault/vault';
import { importIntoVault } from './ImportExport';

const seen = vi.hoisted(() => ({ steps: [] as string[], batches: [] as unknown[], readable: true }));

// The vault's own dependencies, which sign every write and tell the manifest keeper of it. The
// import must write through these and no others.
vi.mock('@/features/vault/hooks', async () => {
  const fake = await import('@/test/fake-crypto');
  return {
    deps: {
      crypto: fake.crypto,
      api: {
        putItem: async () => {
          throw new Error('an import writes in batches');
        },
        putBatch: async (request: BatchRequest) => {
          seen.steps.push('write');
          seen.batches.push(request);
          return request.writes.map((write) => write.item);
        },
        sync: async () => ({ notModified: true, cursor: null }),
      },
    },
    readBack: async () => {
      seen.steps.push('read');
      return seen.readable;
    },
    useVault: () => ({ active: [], isLoading: false }),
    vaultKey: ['vault'],
  };
});

vi.mock('@/manifest/instance', () => ({
  manifestKeeper: {
    settled: async () => {
      seen.steps.push('settled');
    },
    flush: async () => {
      await new Promise((resolve) => setTimeout(resolve, 10));
      seen.steps.push('listed');
    },
    getWarning: () => ({ manifests: [], items: [], publishFailed: false }),
  },
}));

const OWNER = 'user:00000000-0000-4000-8000-0000000000aa';

beforeEach(async () => {
  seen.steps.length = 0;
  seen.batches.length = 0;
  seen.readable = true;
  vaultStore.reset();
  resetFakeCrypto();
  await crypto.unlock('u', new TextEncoder().encode('wrapped:u'), new Uint8Array(), new Uint8Array());
});

describe('an import into the vault', () => {
  it('writes through the vault\'s signed and watched API and waits for the signed list', async () => {
    const items = [{ id: '00000000-0000-4000-8000-000000000001', kind: 'login', data: { name: 'A' } }];
    await expect(importIntoVault({ items, warnings: [] }, OWNER, () => undefined)).resolves.toEqual({
      imported: 1,
      present: 0,
    });
    expect(seen.batches).toHaveLength(1);
    expect(seen.steps).toEqual(['read', 'write', 'settled', 'listed']);
  });

  it('writes nothing when the vault cannot be read first', async () => {
    seen.readable = false;
    const items = [{ id: '00000000-0000-4000-8000-000000000001', kind: 'login', data: { name: 'A' } }];
    await expect(importIntoVault({ items, warnings: [] }, OWNER, () => undefined)).rejects.toThrow();
    expect(seen.steps).toEqual(['read']);
  });
});
