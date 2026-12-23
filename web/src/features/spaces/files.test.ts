import { describe, expect, it, vi } from 'vitest';
import type { SpaceFileDto } from '@/api/files';
import type { HeldRevision, VaultItem } from '@/features/vault/vault';
import type { ItemDto } from '@/api/types';
import { type RemoveDeps, type SpaceCopy, removeUnnamed, unnamedFiles } from './files';

const NOW = Date.parse('2026-12-22T12:00:00Z');

function file(fileId: string, itemId: string, createdAt = '2026-12-20T12:00:00Z'): SpaceFileDto {
  return { fileId, itemId, size: 64, status: 'ready', createdAt };
}

function item(id: string, data: unknown, owner = 'space:s', revision = 2): VaultItem {
  return { id, owner, revision, data } as unknown as VaultItem;
}

function copy(items: VaultItem[] = [item('note', { attachments: [{ id: 'a', kemlockFile: 'named' }] })]): SpaceCopy {
  return {
    synced: true,
    store: {
      items: new Map(items.map((i) => [i.id, i])),
      held: new Map<string, HeldRevision>(),
      unopened: new Map<string, ItemDto>(),
      beforeFullSync: new Map<string, VaultItem>(),
    },
    warning: { manifests: [], items: [] },
    unsent: [],
    writesHeld: false,
  };
}

const left = (files: SpaceFileDto[], of: SpaceCopy) => unnamedFiles('s', files, of, NOW).map((found) => found.file.fileId);
const ONE = [file('left', 'note')];

describe('unnamedFiles', () => {
  it('finds only the files a day old that no item names', () => {
    const files = [
      file('named', 'note'),
      file('left', 'note'),
      file('elsewhere', 'note'),
      file('own-member', 'note'),
      file('fresh', 'note', '2026-12-21T13:00:00Z'),
      file('unseen', 'gone'),
    ];
    const items = [
      item('note', { attachments: [{ id: 'a', kemlockFile: 'named' }], raw: { kept: 'OWN-MEMBER' } }),
      item('other', { file: { fileId: 'elsewhere' } }),
    ];
    expect(left(files, copy(items))).toEqual(['left']);
  });

  it('offers nothing while the copy of the space may be behind', () => {
    expect(left(ONE, copy())).toEqual(['left']);
    expect(left(ONE, { ...copy(), synced: false })).toEqual([]);
    expect(left(ONE, { ...copy(), writesHeld: true })).toEqual([]);
    expect(left(ONE, { ...copy(), unsent: [{ owner: 'space:s' }] })).toEqual([]);

    const held = copy();
    held.store.held.set('note', { dto: { id: 'note', owner: 'space:s' } as ItemDto, verdict: 'former' });
    expect(left(ONE, held)).toEqual([]);

    const unopened = copy();
    unopened.store.unopened.set('x', { id: 'x', owner: 'space:s' } as ItemDto);
    expect(left(ONE, unopened)).toEqual([]);

    expect(left(ONE, copy([item('note', {}), item('shut', null)]))).toEqual([]);

    const restored = copy();
    restored.store.beforeFullSync.set('note', item('note', {}, 'space:s', 3));
    expect(left(ONE, restored)).toEqual([]);

    const flagged = copy();
    flagged.warning.items.push({ id: 'z', owner: 'space:s', verdict: 'missing' });
    expect(left(ONE, flagged)).toEqual([]);

    const refused = copy();
    refused.warning.manifests.push({ owner: 'space:s', problem: 'invalid' });
    expect(left(ONE, refused)).toEqual([]);
  });
});

describe('removeUnnamed', () => {
  function deps(after: SpaceCopy, readable = true) {
    const remove = vi.fn(async () => undefined);
    const all: RemoveDeps = {
      readAgain: async () => readable,
      listFiles: async () => ONE,
      copy: () => after,
      remove,
      now: () => NOW,
    };
    return { all, remove };
  }

  it('removes a file that is still unused when read again', async () => {
    const { all, remove } = deps(copy());
    expect(await removeUnnamed(all, 's', 'left')).toBe('removed');
    expect(remove).toHaveBeenCalledWith('note', 'left');
  });

  it('keeps a file the item names by now, and removes nothing it could not read', async () => {
    const named = deps(copy([item('note', { file: { kemlockFile: 'left' } })]));
    expect(await removeUnnamed(named.all, 's', 'left')).toBe('kept');
    expect(named.remove).not.toHaveBeenCalled();

    const unread = deps(copy(), false);
    expect(await removeUnnamed(unread.all, 's', 'left')).toBe('unread');
    expect(unread.remove).not.toHaveBeenCalled();
  });
});
