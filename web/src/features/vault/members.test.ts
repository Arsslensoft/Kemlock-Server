import { describe, expect, it } from 'vitest';

import { loginDefaults, loginFields } from './forms/login';
import { itemNote, previousPasswordsOf } from './members';
import type { VaultItem } from './vault';

describe('itemNote', () => {
  it('joins the two spellings of a note as the apps do, and repeats nothing', () => {
    expect(itemNote('login', { note: 'from the app', notes: 'from the web' })).toBe('from the app\n\nfrom the web');
    expect(itemNote('login', { note: 'kept, and more', notes: 'kept' })).toBe('kept, and more');
    expect(itemNote('login', { note: '', notes: 'only notes' })).toBe('only notes');
    expect(itemNote('login', { note: 'only note' })).toBe('only note');
    expect(itemNote('file', { note: 'older', notes: 'own' })).toBe('own\n\nolder');
    expect(itemNote('login', {})).toBe('');
  });

  it('loses neither note when an item holding both is opened and saved', () => {
    const item: VaultItem = {
      id: 'a',
      owner: 'user:u',
      kind: 'login',
      revision: 1,
      keyVersion: 1,
      sizes: { ciphertext: 1, itemKey: 1 },
      data: { name: 'Mail', username: 'ada', password: 'x', note: 'PIN 1234', notes: 'recovery: abc' },
    };
    const fields = loginFields(loginDefaults(item), item);
    expect(fields['note']).toBe('PIN 1234\n\nrecovery: abc');
    expect(fields).toHaveProperty('notes', undefined);
  });
});

describe('previousPasswordsOf', () => {
  it('dates an earlier password however its history entry spells the date', () => {
    const list = previousPasswordsOf({
      passwordHistory: [
        { password: 'a', lastUsedDate: '2024-01-02T00:00:00.000Z' },
        { password: 'b', until: 5000 },
      ],
    });
    expect(list.map((entry) => [entry.password, entry.until])).toEqual([
      ['a', Date.parse('2024-01-02T00:00:00.000Z')],
      ['b', 5000],
    ]);
  });
});
