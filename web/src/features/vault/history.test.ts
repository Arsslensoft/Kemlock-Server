import { describe, expect, it } from 'vitest';
import { vaultItem } from '@/test/tools-fixtures';
import { HISTORY_KEPT, HISTORY_MAX_BYTES } from './history';
import { sealedData, type ItemData } from './vault';

const NOW = new Date('2026-12-23T04:00:00.000Z');
const BEFORE = Date.parse('2026-12-01T18:03:10.000Z');

const login = (data: ItemData = {}) =>
  vaultItem('login', { name: 'Router', username: 'admin', password: 'old', updatedAt: BEFORE, ...data }, { id: 'l1' });
const save = (item: ReturnType<typeof vaultItem>, fields: ItemData) => sealedData(item, item.id, fields, NOW);

describe('the versions a save keeps (kemlock-core docs/item-history.md)', () => {
  it('keeps the content before a change, with the time it was saved, and nothing about the item itself', () => {
    const item = login({ pinned: true, tags: ['home'], previousPasswords: [{ password: 'older' }], later: { x: 1 } });
    expect(save(item, { username: 'root' })['history']).toEqual([
      {
        at: '2026-12-01T18:03:10.000Z',
        data: { name: 'Router', username: 'admin', password: 'old', later: { x: 1 } },
      },
    ]);
  });

  it('keeps none for a new item, a save that changes nothing, a pin, a tag or the Trash', () => {
    expect(sealedData(undefined, 'l1', { name: 'Router' }, NOW)).not.toHaveProperty('history');
    expect(save(login(), { username: 'admin' })).not.toHaveProperty('history');
    expect(save(login(), { pinned: true, tags: ['x'], trashedAt: NOW.toISOString() })).not.toHaveProperty('history');
    expect(save(login(), { note: undefined })).not.toHaveProperty('history');
  });

  it('keeps none for a kind whose secrets are not rolled back', () => {
    const code = vaultItem('otp', { issuer: 'A', counter: 1, updatedAt: BEFORE }, { id: 'o1' });
    expect(save(code, { counter: 2 })).not.toHaveProperty('history');
  });

  it('leaves the versions a save sets itself, and those that hold the content already', () => {
    const set = [{ at: '2026-11-01T00:00:00.000Z', data: { name: 'A' } }];
    expect(save(login(), { username: 'root', history: set })['history']).toEqual(set);
    const held = [{ at: '2026-12-01T18:03:10.000Z', data: { password: 'old', username: 'admin', name: 'Router' } }];
    expect(save(login({ history: held }), { username: 'root' })['history']).toEqual(held);
  });

  it('puts the newest first, keeps what an app wrote as it was, and no more than the apps do', () => {
    const versions = Array.from({ length: HISTORY_KEPT }, (_, n) => ({
      at: new Date(BEFORE - (n + 1) * 1000).toISOString(),
      data: { name: `v${n}` },
      ...(n === 0 ? { conflict: true, later: 1 } : {}),
    }));
    const kept = save(login({ history: versions }), { username: 'root' })['history'] as unknown[];
    expect(kept).toHaveLength(HISTORY_KEPT);
    expect(kept[0]).toMatchObject({ at: '2026-12-01T18:03:10.000Z' });
    expect(kept.slice(1)).toEqual(versions.slice(0, HISTORY_KEPT - 1));
  });

  it('drops the oldest until they fit, and a version too large alone', () => {
    const half = 'é'.repeat(HISTORY_MAX_BYTES / 4);
    const note = (text: string, history?: unknown) =>
      vaultItem('note', { title: 'N', text, updatedAt: BEFORE, ...(history ? { history } : {}) }, { id: 'n1' });
    const older = [{ at: '2026-11-01T00:00:00.000Z', data: { title: 'N', text: half } }];
    expect(save(note(half + 'x', older), { text: 'short' })['history']).toHaveLength(1);
    expect(save(note(half + half), { text: 'short' })).not.toHaveProperty('history');
  });

  it('never holds a file’s id or key, nor a note’s attachments', () => {
    const file = vaultItem(
      'file',
      { name: 'Scan', file: { id: 'f', key: 'secret', name: 'a.pdf', size: 3, type: 'application/pdf' }, updatedAt: BEFORE },
      { id: 'f1' },
    );
    expect(save(file, { name: 'Scan 2' })['history']).toEqual([
      { at: '2026-12-01T18:03:10.000Z', data: { name: 'Scan', file: { name: 'a.pdf', size: 3, type: 'application/pdf' } } },
    ]);
    const note = vaultItem('note', { title: 'N', attachments: [{ key: 'secret' }], updatedAt: BEFORE }, { id: 'n1' });
    expect(JSON.stringify(save(note, { title: 'M' })['history'])).not.toContain('secret');
    expect(save(note, { attachments: [] })).not.toHaveProperty('history');
  });

  it('keeps no passkey or old password list of an import, and no half of a first save', () => {
    const old = login({ passkeys: [{ privateKey: 'pk-secret' }], passwordHistory: [{ password: 'older-secret' }] });
    expect(save(old, { passkeys: undefined, passwordHistory: undefined })).not.toHaveProperty('history');
    expect(JSON.stringify(save(old, { username: 'root', passkeys: undefined, passwordHistory: undefined })['history'])).not.toContain(
      'secret',
    );
    const half = vaultItem('file', { name: 'Scan', updatedAt: BEFORE }, { id: 'f1' });
    expect(sealedData(half, 'f1', { file: { name: 'a.pdf' } }, NOW, true)).not.toHaveProperty('history');
  });

  it('takes a damaged date or history without stopping the save', () => {
    const odd = save(login({ updatedAt: 1e300, history: 'x' }), { username: 'root' });
    expect(odd['history']).toEqual([
      { at: NOW.toISOString(), data: { name: 'Router', username: 'admin', password: 'old' } },
    ]);
  });
});
