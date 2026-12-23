// What a page sends again after the server was restored from a backup.
import { beforeEach, describe, expect, it } from 'vitest';
import type { PutResult } from '@/api/client';
import type { ItemDto } from '@/api/types';
import { utf8 } from '@/lib/b64url';
import { crypto, resetFakeCrypto } from '@/test/fake-crypto';
import { resendNewer } from './restore';
import { type VaultDeps, type VaultItem, VaultStore } from './vault';

const ACCOUNT = '99999999-9999-4999-8999-999999999999';
const OWNER = `user:${ACCOUNT}`;
const item = (id: string, revision: number): VaultItem => ({
  id,
  owner: OWNER,
  kind: 'login',
  format: 'kem1',
  revision,
  keyVersion: 1,
  data: { name: id },
  opened: true,
  sizes: { ciphertext: 1, itemKey: 1 },
});

beforeEach(async () => {
  resetFakeCrypto();
  await crypto.unlock(ACCOUNT, utf8(`wrapped:${ACCOUNT}`), new Uint8Array(), new Uint8Array());
});

describe('sending again what a restored server lacks', () => {
  it('writes what it serves older or not at all, and nothing it has', async () => {
    const puts: Array<[string, number, unknown]> = [];
    const api: VaultDeps['api'] = {
      async putItem(dto: ItemDto, condition): Promise<PutResult> {
        if (dto.id === 'gone') throw new Error('deleted');
        puts.push([dto.id, dto.revision, condition]);
        return { item: dto, etag: null };
      },
      async putBatch() {
        return [];
      },
      async sync() {
        return { notModified: true, cursor: null };
      },
    };
    const store = new VaultStore();
    store.items.set('older', item('older', 2));
    store.items.set('same', item('same', 4));
    const held = [item('older', 5), item('same', 4), item('new', 3), item('gone', 2)];

    expect(await resendNewer({ api, crypto }, store, held)).toEqual({ sent: 2, failed: 1 });
    expect(puts).toEqual([
      ['older', 3, { ifMatch: 2 }],
      ['new', 1, { ifNoneMatch: true }],
    ]);
    expect(store.items.get('older')?.data).toEqual({ name: 'older' });
    expect(store.items.get('new')?.revision).toBe(1);
  });
});
