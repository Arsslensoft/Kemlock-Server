import { describe, expect, it } from 'vitest';
import type { SpaceFileDto } from '@/api/files';
import type { VaultItem } from '@/features/vault/vault';
import { unnamedFiles } from './files';

const NOW = Date.parse('2026-12-22T12:00:00Z');

function file(fileId: string, itemId: string, createdAt = '2026-12-20T12:00:00Z'): SpaceFileDto {
  return { fileId, itemId, size: 64, status: 'ready', createdAt };
}

const ITEMS: Record<string, VaultItem> = {
  note: { id: 'note', data: { attachments: [{ id: 'a', kemlockFile: 'named' }] } } as unknown as VaultItem,
  shut: { id: 'shut', data: null } as unknown as VaultItem,
};

describe('unnamedFiles', () => {
  it('finds only the settled files an opened item does not name', () => {
    const files = [
      file('named', 'note'),
      file('left', 'note'),
      file('fresh', 'note', '2026-12-22T11:30:00Z'),
      file('closed', 'shut'),
      file('unseen', 'gone'),
    ];
    expect(unnamedFiles(files, (id) => ITEMS[id], NOW).map((found) => found.file.fileId)).toEqual(['left']);
  });
});
