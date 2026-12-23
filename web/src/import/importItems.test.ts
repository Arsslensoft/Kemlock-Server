import { beforeEach, describe, expect, it } from 'vitest';
import type { BatchRequest } from '@/api/types';
import { type VaultDeps, VaultStore } from '@/features/vault/vault';
import { crypto, resetFakeCrypto } from '@/test/fake-crypto';
import { importItems, sourceMark } from './importItems';
import type { NewItem } from './toItems';

const OWNER = 'user:00000000-0000-4000-8000-0000000000aa';

/** A store and a server that answers batches, or fails from the `failFrom`th on. */
function setup(failFrom = Number.POSITIVE_INFINITY) {
  const batches: BatchRequest[] = [];
  let calls = 0;
  const deps: VaultDeps = {
    api: {
      async putItem(dto) {
        return { item: dto, etag: null };
      },
      async putBatch(request) {
        calls += 1;
        if (calls >= failFrom) throw new Error('down');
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

/** One reading of a file of 600 notes and a login with its code: the ids are new each time. */
function reading(): NewItem[] {
  const id = () => globalThis.crypto.randomUUID();
  const notes = Array.from({ length: 600 }, (_, i) => ({
    id: id(),
    kind: 'note',
    data: { title: `n${i}`, updatedAt: Date.now() },
  }));
  const login = id();
  return [
    ...notes,
    { id: login, kind: 'login', data: { name: 'Mail', password: 'pw' } },
    { id: id(), kind: 'otp', data: { name: 'Mail', secret: 'JBSWY3DP', linkedLoginId: login } },
  ];
}

beforeEach(async () => {
  resetFakeCrypto();
  await crypto.unlock('u', new TextEncoder().encode('wrapped:u'), new Uint8Array(), new Uint8Array());
});

describe('an import that is run again', () => {
  it('writes only what an import that stopped half-way did not', async () => {
    const source = await sourceMark(new TextEncoder().encode('the file'), 'bitwarden-json');
    const { deps, store } = setup(2);
    await expect(importItems(deps, store, reading(), OWNER, undefined, source)).rejects.toThrow('down');
    const saved = store.items.size;
    expect(saved).toBeGreaterThan(0);
    expect(saved).toBeLessThan(602);

    const again = setup();
    const progress: number[] = [];
    const outcome = await importItems(again.deps, store, reading(), OWNER, (done) => progress.push(done), source);

    expect(outcome).toEqual({ imported: 602 - saved, present: saved });
    expect(store.items.size).toBe(602);
    expect(progress.at(-1)).toBe(602);
    // Reading the same file once more adds nothing.
    await expect(importItems(again.deps, store, reading(), OWNER, undefined, source)).resolves.toEqual({
      imported: 0,
      present: 602,
    });
    expect(store.items.size).toBe(602);
  });

  it('links a code that was missing to the login already stored', async () => {
    const source = await sourceMark(new TextEncoder().encode('the file'), 'bitwarden-json');
    const { deps, store } = setup();
    await importItems(deps, store, reading(), OWNER, undefined, source);
    const of = (kind: string) => [...store.items.values()].find((item) => item.kind === kind);
    const login = of('login');
    store.items.delete(of('otp')?.id ?? '');

    await expect(importItems(deps, store, reading(), OWNER, undefined, source)).resolves.toEqual({
      imported: 1,
      present: 601,
    });
    expect(of('otp')?.data?.['linkedLoginId']).toBe(login?.id);
  });

  it('keeps two entries that are alike, and takes another file as new', async () => {
    const twice = () => [1, 2].map(() => ({ id: globalThis.crypto.randomUUID(), kind: 'note', data: { title: 'same' } }));
    const { deps, store } = setup();
    const one = await sourceMark(new TextEncoder().encode('one'), 'chrome-csv');
    await expect(importItems(deps, store, twice(), OWNER, undefined, one)).resolves.toMatchObject({ imported: 2 });
    const two = await sourceMark(new TextEncoder().encode('two'), 'chrome-csv');
    await expect(importItems(deps, store, twice(), OWNER, undefined, two)).resolves.toMatchObject({ imported: 2 });
    expect(store.items.size).toBe(4);
  });
});
