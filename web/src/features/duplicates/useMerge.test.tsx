// A merge and its Undo write through the vault's own API, which signs; and a merge whose answer is
// lost takes its copied files back only when the server did not store it.
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { act, renderHook } from '@testing-library/react';
import type { ReactNode } from 'react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { SyncResult } from '@/api/client';
import { NetworkError } from '@/api/errors';
import { signedApi } from '@/api/signedWrites';
import type { ItemDto } from '@/api/types';
import { type VaultDeps, saveItem, vaultStore } from '@/features/vault/vault';
import { utf8 } from '@/lib/b64url';
import { crypto, resetFakeCrypto } from '@/test/fake-crypto';
import { defaultPicks, planMerge } from './merge';
import { useMergeActions } from './useMerge';

const h = vi.hoisted(() => ({
  deps: {} as VaultDeps,
  removed: vi.fn(async () => undefined),
}));
vi.mock('@/features/vault/hooks', () => ({
  get deps() {
    return h.deps;
  },
  itemFiles: {},
  vaultKey: ['vault'],
}));
vi.mock('@/features/vault/fileCopy', async (original) => ({
  ...(await original<typeof import('@/features/vault/fileCopy')>()),
  removeFiles: h.removed,
}));
vi.mock('./attachmentCopy', async (original) => ({
  ...(await original<typeof import('./attachmentCopy')>()),
  copyAttachments: async (_files: unknown, _kept: string, copies: unknown[]) => ({
    entries: copies.map(() => ({ id: 'att', serverId: 'file-2' })),
    files: copies.map(() => 'file-2'),
  }),
}));

const ACCOUNT = '99999999-9999-4999-8999-999999999999';
const OWN = `user:${ACCOUNT}`;

beforeEach(async () => {
  resetFakeCrypto();
  await crypto.unlock(ACCOUNT, utf8(`wrapped:${ACCOUNT}`), new Uint8Array(), new Uint8Array());
  vaultStore.reset();
  h.removed.mockClear();
});

/** A server in memory. `lose` makes the next batch fail, stored or not. */
function server() {
  const rows = new Map<string, ItemDto>();
  const batches: ItemDto[][] = [];
  const lose: { next?: 'stored' | 'dropped' } = {};
  h.deps = {
    api: signedApi(
      {
        putItem: async (item) => {
          rows.set(item.id, item);
          return { item, etag: null };
        },
        putBatch: async (request) => {
          const items = request.writes.map((write) => write.item);
          const lost = lose.next;
          delete lose.next;
          if (lost !== 'dropped') {
            batches.push(items);
            for (const item of items) rows.set(item.id, item);
          }
          if (lost) throw new NetworkError('offline');
          return items;
        },
        sync: async (): Promise<SyncResult> => ({
          notModified: false,
          page: { items: [...rows.values()], cursor: 'c', more: false },
        }),
      },
      crypto,
    ),
    crypto,
  };
  return { batches, lose };
}

async function twoNotes(withFile = false) {
  const files = withFile ? { attachments: [{ id: 'att', serverId: 'file-1', name: 'a.pdf' }] } : {};
  const a = await saveItem(h.deps, vaultStore, { kind: 'note', owner: OWN, fields: { title: 'A', text: 'x' } });
  const b = await saveItem(h.deps, vaultStore, { kind: 'note', owner: OWN, fields: { title: 'B', text: 'x', ...files } });
  const plan = planMerge([a, b], defaultPicks([a, b]), new Date());
  if (!plan) throw new Error('no plan');
  return plan;
}

function hook() {
  const client = new QueryClient();
  const wrapper = ({ children }: { children: ReactNode }) => (
    <QueryClientProvider client={client}>{children}</QueryClientProvider>
  );
  return renderHook(() => useMergeActions(), { wrapper }).result;
}

describe('useMergeActions', () => {
  it('signs every item of the merge and of its Undo', async () => {
    const run = server();
    const plan = await twoNotes();
    const actions = hook();
    let merged!: Awaited<ReturnType<typeof actions.current.merge.mutateAsync>>;
    await act(async () => {
      merged = await actions.current.merge.mutateAsync(plan);
    });
    await act(async () => {
      await actions.current.undo.mutateAsync(merged);
    });
    expect(run.batches).toHaveLength(2);
    for (const batch of run.batches) {
      expect(batch).toHaveLength(2);
      for (const item of batch) expect(item.writeSignature).toBeTruthy();
    }
    expect(vaultStore.items.get(plan.trashed[0]?.id ?? '')?.data?.trashedAt).toBeUndefined();
  });

  it.each([
    ['stored' as const, 0],
    ['dropped' as const, 1],
  ])('after a lost answer to a batch that was %s, takes the copied files back %i times', async (how, times) => {
    const run = server();
    const plan = await twoNotes(true);
    const actions = hook();
    run.lose.next = how;
    await act(async () => {
      await expect(actions.current.merge.mutateAsync(plan)).rejects.toBeInstanceOf(NetworkError);
    });
    expect(h.removed).toHaveBeenCalledTimes(times);
  });
});
