import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { BatchRequest } from '@/api/types';
import { crypto, resetFakeCrypto } from '@/test/fake-crypto';
import { vaultStore } from '@/features/vault/vault';
import { importIntoVault, refusedItems } from './ImportExport';

const seen = vi.hoisted(() => ({
  steps: [] as string[],
  batches: [] as unknown[],
  readable: true,
  /** The server goes away after the first batch. */
  broken: false,
  findings: [] as Array<{ owner: string; id: string; verdict: string; revision?: number }>,
}));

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
          if (seen.broken && seen.batches.length > 0) throw new Error('down');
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
    getWarning: () => ({ manifests: [], items: seen.findings, publishFailed: false }),
  },
}));

const OWNER = 'user:00000000-0000-4000-8000-0000000000aa';

beforeEach(async () => {
  seen.steps.length = 0;
  seen.batches.length = 0;
  seen.readable = true;
  seen.findings = [];
  seen.broken = false;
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

  it('continues an import that stopped after its first batch, and adds nothing twice', async () => {
    const conversion = () => ({
      items: Array.from({ length: 600 }, (_, i) => ({
        id: globalThis.crypto.randomUUID(),
        kind: 'note',
        data: { title: `n${i}` },
      })),
      warnings: [],
      source: 'one file|chrome-csv',
    });
    seen.broken = true;
    await expect(importIntoVault(conversion(), OWNER, () => undefined)).rejects.toThrow('down');
    expect(vaultStore.items.size).toBe(500);

    seen.broken = false;
    await expect(importIntoVault(conversion(), OWNER, () => undefined)).resolves.toEqual({
      imported: 100,
      present: 500,
    });
    expect(vaultStore.items.size).toBe(600);
  });

  it('writes nothing when the vault cannot be read first', async () => {
    seen.readable = false;
    const items = [{ id: '00000000-0000-4000-8000-000000000001', kind: 'login', data: { name: 'A' } }];
    await expect(importIntoVault({ items, warnings: [] }, OWNER, () => undefined)).rejects.toThrow();
    expect(seen.steps).toEqual(['read']);
  });
});

describe('what an export says the server holds and this page did not take in', () => {
  it('counts the refusals of the chosen places that no later copy has caught up with', async () => {
    const id = (n: number) => `00000000-0000-4000-8000-00000000000${n}`;
    await importIntoVault({ items: [{ id: id(1), kind: 'note', data: { title: 'held' } }], warnings: [] }, OWNER, () => undefined);
    seen.findings = [
      { owner: OWNER, id: id(1), verdict: 'unsigned', revision: 2 },
      // The page holds this revision by now.
      { owner: OWNER, id: id(1), verdict: 'forged', revision: 1 },
      { owner: OWNER, id: id(2), verdict: 'missing', revision: 1 },
      // Taken in all the same: nothing is left out for it.
      { owner: OWNER, id: id(3), verdict: 'resurrected', revision: 4 },
      { owner: 'space:other', id: id(4), verdict: 'forged', revision: 1 },
    ];
    expect(refusedItems(new Set([OWNER]))).toBe(2);
  });
});
