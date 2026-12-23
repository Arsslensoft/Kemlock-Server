import { sealedData } from '../vault/vault';
import { describe, expect, it } from 'vitest';
import type { VaultItem } from '@/features/vault/vault';
import { login, vaultItem } from '@/test/tools-fixtures';
import {
  allWebsites,
  defaultPicks,
  keepInVault,
  mergeWrites,
  planMerge,
  undoWrites,
  websiteKey,
} from './merge';

const NOW = new Date('2026-11-22T10:00:00Z');

function pair(): [VaultItem, VaultItem] {
  const a = login('Proton Mail', 'sam', 'new-pass', ['proton.me'], {
    folder: 'Work',
    notes: 'Recovery phrase is in the Family safe.',
    tags: ['mail'],
    updatedAt: '2026-11-21T00:00:00Z',
  });
  const b = login('proton.me', 'sam', 'old-pass', ['account.proton.me', 'mail.proton.me'], {
    notes: 'Old account',
    tags: ['work'],
    passkeys: [{ credentialId: 'pk1', rpId: 'proton.me' }],
    updatedAt: '2026-08-12T00:00:00Z',
  });
  return [a, b];
}

describe('defaultPicks', () => {
  it('takes every field from the first item and keeps every website and passkey', () => {
    const [a, b] = pair();
    const picks = defaultPicks([a, b]);
    expect(picks.keepId).toBe(a.id);
    expect(picks.nameFrom).toBe(a.id);
    expect(picks.websites).toEqual(allWebsites([a, b]).map(websiteKey));
    expect(picks.websites).toHaveLength(3);
    expect(picks.passkeys).toEqual(['pk1']);
  });
});

describe('planMerge', () => {
  it('keeps the first item, trashes the other and parks the other password in history', () => {
    const [a, b] = pair();
    const plan = planMerge([a, b], defaultPicks([a, b]), NOW);
    expect(plan).not.toBeNull();
    expect(plan?.kept.id).toBe(a.id);
    expect(plan?.trashed.map((i) => i.id)).toEqual([b.id]);
    expect(plan?.fields['name']).toBe('Proton Mail');
    expect(plan?.fields['password']).toBe('new-pass');
    expect(plan?.fields['previousPasswords']).toEqual([{ password: 'old-pass', until: NOW.getTime() }]);
    expect(plan?.retired).toBe(1);
    expect(plan?.fields['websites']).toEqual(['proton.me', 'account.proton.me', 'mail.proton.me']);
    expect(plan?.fields['passkeys']).toEqual([{ credentialId: 'pk1', rpId: 'proton.me' }]);
    expect(plan?.fields['tags']).toEqual(['mail', 'work']);
    expect(plan?.fields['folder']).toBe('Work');
  });

  it('keeps the other password when picked, and drops an unticked website and passkey', () => {
    const [a, b] = pair();
    const picks = defaultPicks([a, b]);
    picks.passwordFrom = b.id;
    picks.websites = picks.websites.filter((k) => !k.startsWith('mail.proton.me'));
    picks.passkeys = [];
    const plan = planMerge([a, b], picks, NOW);
    expect(plan?.fields['password']).toBe('old-pass');
    expect(plan?.fields['previousPasswords']).toEqual([{ password: 'new-pass', until: NOW.getTime() }]);
    expect(plan?.fields['websites']).toEqual(['proton.me', 'account.proton.me']);
    expect(plan?.fields['passkeys']).toBeUndefined();
  });

  it('dates a different password and drops the dismissals that were about the old one', () => {
    const [a, b] = pair();
    const kept = {
      ...a,
      data: {
        ...a.data,
        passwordChangedAt: 1,
        healthIgnore: {
          weak: { at: 5, context: '' },
          noTwoStep: { at: 5, context: '' },
        },
      },
    };
    const picks = defaultPicks([kept, b]);
    picks.passwordFrom = b.id;
    const plan = planMerge([kept, b], picks, NOW);
    expect(plan?.fields['password']).toBe('old-pass');
    expect(plan?.fields['passwordChangedAt']).toBe(NOW.getTime());
    expect(plan?.fields['healthIgnore']).toEqual({ noTwoStep: { at: 5, context: '' } });
    // Undo puts both back.
    expect(plan?.before['passwordChangedAt']).toBe(1);
    expect(plan?.before['healthIgnore']).toEqual(kept.data?.['healthIgnore']);
  });

  it('leaves the date and the dismissals alone when the kept password stays', () => {
    const [a, b] = pair();
    const kept = {
      ...a,
      data: { ...a.data, passwordChangedAt: 1, healthIgnore: { weak: { at: 5, context: '' } } },
    };
    const donor = {
      ...b,
      data: { ...b.data, passwordChangedAt: 9, healthIgnore: { reused: { at: 9, context: '' } } },
    };
    const plan = planMerge([kept, donor], defaultPicks([kept, donor]), NOW);
    expect(plan?.fields['password']).toBe('new-pass');
    expect('passwordChangedAt' in (plan?.fields ?? {})).toBe(false);
    expect('healthIgnore' in (plan?.fields ?? {})).toBe(false);
  });

  it('does not copy the date or the dismissals of a login that goes into one that lacks them', () => {
    const [a, b] = pair();
    const donor = {
      ...b,
      data: { ...b.data, passwordChangedAt: 9, healthIgnore: { reused: { at: 9, context: '' } } },
    };
    const plan = planMerge([a, donor], defaultPicks([a, donor]), NOW);
    expect('passwordChangedAt' in (plan?.fields ?? {})).toBe(false);
    expect('healthIgnore' in (plan?.fields ?? {})).toBe(false);
  });

  it('can keep the second item: its name and notes win, the first is trashed', () => {
    const [a, b] = pair();
    const picks = { ...defaultPicks([a, b]), keepId: b.id, nameFrom: b.id, notesFrom: b.id, folderFrom: b.id };
    const plan = planMerge([a, b], picks, NOW);
    expect(plan?.kept.id).toBe(b.id);
    expect(plan?.trashed.map((i) => i.id)).toEqual([a.id]);
    // Written to the member the apps read, the older spelling removed.
    expect(plan?.fields['note']).toBe('Old account');
    expect(plan?.fields['notes']).toBeUndefined();
    expect(plan?.fields['folder']).toBeUndefined();
  });

  it('does not repeat a password the history already holds', () => {
    const [a, b] = pair();
    const withHistory = { ...a, data: { ...a.data, passwordHistory: [{ password: 'old-pass', replacedAt: 'x' }] } };
    const plan = planMerge([withHistory, b], defaultPicks([withHistory, b]), NOW);
    expect(plan?.retired).toBe(0);
    // Read from the old member once, and written under the one every client reads.
    expect(plan?.fields['previousPasswords']).toEqual([{ password: 'old-pass', until: 0 }]);
    expect(plan?.fields['passwordHistory']).toBeUndefined();
  });

  it('names a merged note in the member the apps read', () => {
    const a = vaultItem('note', { title: 'Alarm', text: 'x' });
    const b = vaultItem('note', { name: 'Alarm code', text: 'x' });
    const plan = planMerge([a, b], { ...defaultPicks([a, b]), nameFrom: b.id }, NOW);
    expect(plan?.fields).toMatchObject({ name: 'Alarm code', title: 'Alarm code' });
  });

  it('takes a title of address the kept identity lacks from the copy that goes', () => {
    const a = vaultItem('identity', { name: 'Me', givenName: 'Ada' });
    const b = vaultItem('identity', { name: 'Me', givenName: 'Ada', title: 'Dr' });
    const plan = planMerge([a, b], { ...defaultPicks([a, b]), keepId: a.id }, NOW);
    expect(plan?.fields['title']).toBe('Dr');
  });

  it('needs a kept item among at least two', () => {
    const [a] = pair();
    expect(planMerge([a], defaultPicks([a]), NOW)).toBeNull();
    expect(planMerge(pair(), { ...defaultPicks(pair()), keepId: 'nope' }, NOW)).toBeNull();
  });

  it('merges codes without login fields', () => {
    const a = vaultItem('otp', { name: 'AWS root', secret: 'JBSWY3DP' });
    const b = vaultItem('otp', { name: 'Amazon Web Services', secret: 'JBSWY3DP' });
    const plan = planMerge([a, b], { ...defaultPicks([a, b]), nameFrom: b.id }, NOW);
    expect(plan?.fields['name']).toBe('Amazon Web Services');
    expect(plan?.fields['password']).toBeUndefined();
    expect(plan?.kept.id).toBe(a.id);
  });
});

describe('mergeWrites and undoWrites', () => {
  it('leaves no version of what was merged in once it is undone', () => {
    const [a, b] = pair();
    const picks = defaultPicks([a, b]);
    picks.passwordFrom = b.id;
    const plan = planMerge([a, b], picks, NOW);
    if (!plan) throw new Error('no plan');
    const merged = sealedData(a, a.id, plan.fields, NOW);
    expect(merged['history']).toHaveLength(1);
    const undone = sealedData({ ...a, data: merged }, a.id, plan.before, NOW);
    expect(undone).not.toHaveProperty('history');
    expect(JSON.stringify(undone)).not.toContain('old-pass');
  });

  it('writes the kept item and trashes the others, then reverses both', () => {
    const [a, b] = pair();
    const plan = planMerge([a, b], defaultPicks([a, b]), NOW);
    if (!plan) throw new Error('no plan');
    const writes = mergeWrites(plan, NOW);
    expect(writes).toHaveLength(2);
    expect(writes[0]?.existing?.id).toBe(a.id);
    expect(writes[1]?.fields).toEqual({ trashedAt: NOW.toISOString() });

    // The saved items have moved on one revision each.
    const saved = [
      { ...a, revision: a.revision + 1 },
      { ...b, revision: b.revision + 1 },
    ];
    const undo = undoWrites(plan, saved);
    expect(undo[0]?.fields).toEqual(plan.before);
    expect(undo[0]?.fields['notes']).toBe('Recovery phrase is in the Family safe.');
    // Fields the merge added, and a had not, are removed again.
    expect('passkeys' in (undo[0]?.fields ?? {})).toBe(true);
    expect(undo[0]?.fields['passkeys']).toBeUndefined();
    expect(undo[1]?.fields).toEqual({ trashedAt: undefined });
  });
});

describe('a merge into a space’s item', () => {
  const SPACE = 'space:00000000-0000-4000-8000-0000000000bb';
  const shared = () => login('Router', 'admin', 'team-pass', ['router.lan'], { updatedAt: 1 }, { owner: SPACE });
  const own = () =>
    login('Router', 'admin', 'my-pass', ['my.example'], {
      updatedAt: 2,
      notes: 'my PIN is 4321',
      folder: 'Private',
      tags: ['mine'],
      history: [{ password: 'older' }],
      previousPasswords: [{ password: 'oldest', until: 5 }],
      passkeys: [{ credentialId: 'pk-mine', rpId: 'router.lan' }],
      attachments: [{ id: 'att', serverId: 'file-1', name: 'scan.pdf' }],
      fields: [{ name: 'Answer', value: 'blue', kind: 'hidden' }],
      recovery: 'codes in the drawer',
    });

  it('takes nothing from a personal copy that the person did not pick, and says what was left out', () => {
    const mine = own();
    const team = shared();
    const items = [mine, team];
    const picks = { ...keepInVault(items, defaultPicks(items), '00000000-0000-4000-8000-0000000000bb'), passwordFrom: team.id };
    const plan = planMerge(items, picks, NOW);
    expect(plan?.kept.id).toBe(team.id);
    const written = { ...team.data, ...plan?.fields };
    const text = JSON.stringify(written);
    for (const secret of ['my-pass', '4321', 'Private', 'mine', 'older', 'oldest', 'pk-mine', 'scan.pdf', 'blue', 'drawer', 'my.example']) {
      expect(text).not.toContain(secret);
    }
    expect(plan?.copies).toEqual([]);
    expect(plan?.leftOut).toEqual({
      details: 3,
      tags: 1,
      websites: 1,
      attachments: 1,
      passwords: 2,
      passkeys: 1,
      customFields: 1,
    });
  });

  it('takes what the person picks, the password and the note', () => {
    const mine = own();
    const team = shared();
    const items = [mine, team];
    const picks = { ...defaultPicks(items), keepId: team.id, passwordFrom: mine.id, notesFrom: mine.id };
    const plan = planMerge(items, picks, NOW);
    expect(plan?.fields['password']).toBe('my-pass');
    expect(JSON.stringify(plan?.fields)).toContain('4321');
    expect(plan?.fields['previousPasswords']).toEqual([{ password: 'team-pass', until: NOW.getTime() }]);
  });

  it('keeps an item’s earlier versions on it, inside one vault too', () => {
    const a = vaultItem('note', { title: 'A', text: 'x' });
    const b = vaultItem('note', { title: 'B', text: 'x', history: [{ text: 'was' }] });
    expect(planMerge([a, b], defaultPicks([a, b]), NOW)?.fields['history']).toBeUndefined();
  });
});
