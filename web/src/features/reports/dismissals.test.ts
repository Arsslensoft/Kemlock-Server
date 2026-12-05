import { describe, expect, it } from 'vitest';
import type { VaultItem } from '@/features/vault/vault';
import { dismissalEntry, parseFindingId, planDismiss, planMigration, planRestore } from './dismissals';
import { clearPasswordIgnoreFields, dismissFields, effectiveHealthIgnore, mergeHealthIgnore, readHealthIgnore, restoreFields } from './healthIgnore';
import { addLocalDismissal, readLocalDismissals, removeLocalDismissal } from './localDismissals';

function item(id: string, data: Record<string, unknown> = {}): VaultItem {
  return { id, owner: 'user:u', kind: 'login', revision: 2, keyVersion: 1, sizes: { ciphertext: 1, itemKey: 1 }, data: { name: id, ...data } };
}
const items = (...list: VaultItem[]) => new Map(list.map((i) => [i.id, i]));
const yes = () => true;

describe('healthIgnore', () => {
  it('reads entries, dropping one without a whole-number at', () => {
    const data = { healthIgnore: { weak: { at: 5, context: 'x' }, reused: { at: 'no' }, odd: 3 } };
    expect(readHealthIgnore(data)).toEqual({ weak: { at: 5, context: 'x' } });
  });

  it('reads the older codeWarning false as a dismissal of noTwoStep', () => {
    expect(effectiveHealthIgnore({ codeWarning: false })).toEqual({ noTwoStep: { at: 0, context: '' } });
    expect(effectiveHealthIgnore({ codeWarning: true })).toEqual({});
  });

  it('writes an entry beside the others, and codeWarning false for noTwoStep', () => {
    const data = { healthIgnore: { weak: { at: 1, context: '' } }, other: 1 };
    expect(dismissFields(data, 'unsecured', { at: 9, context: '' })).toEqual({
      healthIgnore: { weak: { at: 1, context: '' }, unsecured: { at: 9, context: '' } },
    });
    expect(dismissFields({}, 'noTwoStep', { at: 9, context: '' })).toEqual({
      healthIgnore: { noTwoStep: { at: 9, context: '' } },
      codeWarning: false,
    });
  });

  it('restores an entry, removing the key when it was the last, and clears codeWarning', () => {
    expect(restoreFields({ healthIgnore: { weak: { at: 1, context: '' } } }, 'weak')).toEqual({ healthIgnore: undefined });
    expect(restoreFields({ healthIgnore: { weak: { at: 1, context: '' }, reused: { at: 1, context: 'a,b' } } }, 'weak')).toEqual({
      healthIgnore: { reused: { at: 1, context: 'a,b' } },
    });
    expect(restoreFields({ codeWarning: false, healthIgnore: { noTwoStep: { at: 1, context: '' } } }, 'noTwoStep')).toEqual({
      healthIgnore: undefined,
      codeWarning: undefined,
    });
    expect(restoreFields({}, 'weak')).toBeUndefined();
  });

  it('drops the password kinds when the password changes, and only those', () => {
    const data = {
      healthIgnore: {
        weak: { at: 1, context: '' },
        compromisedSite: { at: 1, context: '2020-01-01' },
        noTwoStep: { at: 1, context: '' },
        unsecured: { at: 1, context: '' },
      },
    };
    expect(clearPasswordIgnoreFields(data)).toEqual({
      healthIgnore: { noTwoStep: { at: 1, context: '' }, unsecured: { at: 1, context: '' } },
    });
    expect(clearPasswordIgnoreFields({ healthIgnore: { weak: { at: 1, context: '' } } })).toEqual({ healthIgnore: undefined });
    expect(clearPasswordIgnoreFields({ healthIgnore: { unsecured: { at: 1, context: '' } } })).toBeUndefined();
  });

  it('takes the union of synced and local entries, the later one when both hold a kind', () => {
    const merged = mergeHealthIgnore({ weak: { at: 1, context: '' } }, { weak: { at: 5, context: '' }, reused: { at: 2, context: 'a,b' } });
    expect(merged).toEqual({ weak: { at: 5, context: '' }, reused: { at: 2, context: 'a,b' } });
  });
});

describe('dismissing', () => {
  it('writes the entry on every member of a reuse group, with the group as its context', () => {
    const a = item('a');
    const b = item('b');
    const plan = planDismiss({ kind: 'reused', itemIds: ['a', 'b'], context: '' }, items(a, b), yes, 100);
    expect(plan.writes.map((w) => w.existing?.id)).toEqual(['a', 'b']);
    expect(plan.writes[0]?.fields).toEqual({ healthIgnore: { reused: { at: 100, context: 'a,b' } } });
    expect(plan.local).toEqual([]);
  });

  it('keeps a read-only item local, in the same shape', () => {
    const a = item('a');
    const b = item('b');
    const plan = planDismiss({ kind: 'reused', itemIds: ['a', 'b'], context: '' }, items(a, b), (i) => i.id === 'a', 100);
    expect(plan.writes.map((w) => w.existing?.id)).toEqual(['a']);
    expect(plan.local).toEqual([{ itemId: 'b', kind: 'reused', entry: { at: 100, context: 'a,b' } }]);
  });

  it('uses the breach date as the context of a compromised site', () => {
    expect(dismissalEntry({ kind: 'compromisedSite', itemIds: ['a'], context: '2022-06-06' }, 7)).toEqual({ at: 7, context: '2022-06-06' });
  });

  it('names the kind and the items of a finding id', () => {
    expect(parseFindingId('reused:a,b')).toEqual({ kind: 'reused', itemIds: ['a', 'b'] });
    expect(parseFindingId('compromisedSite:a@2022-06-06')).toEqual({ kind: 'compromisedSite', itemIds: ['a'] });
    expect(parseFindingId('nonsense')).toBeUndefined();
  });

  it('restores the synced entry where the person may edit, and the local one everywhere', () => {
    const a = item('a', { healthIgnore: { weak: { at: 1, context: '' } } });
    const plan = planRestore('weak', ['a', 'b'], items(a, item('b')), yes);
    expect(plan.writes).toHaveLength(1);
    expect(plan.writes[0]?.fields).toEqual({ healthIgnore: undefined });
    expect(plan.local).toEqual([{ itemId: 'a', kind: 'weak' }, { itemId: 'b', kind: 'weak' }]);
  });
});

describe('migrating the old dealt-with list', () => {
  it('writes the entries into editable items, keeps read-only ones local, and leaves other kinds', () => {
    const a = item('a');
    const b = item('b');
    const c = item('c');
    const plan = planMigration(
      ['exposed:a', 'weak:a', 'reused:b+c', 'noCode:a', 'expiring:x', 'weak:gone'],
      items(a, b, c),
      (i) => i.id !== 'c',
      50,
    );
    expect(plan.kept).toEqual(['expiring:x']);
    expect(plan.done).toEqual(['exposed:a', 'weak:a', 'reused:b+c', 'noCode:a', 'weak:gone']);
    const byId = new Map(plan.writes.map((w) => [w.existing?.id, w.fields]));
    expect(byId.get('a')).toEqual({
      healthIgnore: {
        exposed: { at: 50, context: '' },
        weak: { at: 50, context: '' },
        noTwoStep: { at: 50, context: '' },
      },
      codeWarning: false,
    });
    expect(byId.get('b')).toEqual({ healthIgnore: { reused: { at: 50, context: 'b,c' } } });
    expect(plan.local).toEqual([{ itemId: 'c', kind: 'reused', entry: { at: 50, context: 'b,c' } }]);
  });

  it('does not write an entry an item already has', () => {
    const a = item('a', { healthIgnore: { weak: { at: 1, context: '' } } });
    expect(planMigration(['weak:a'], items(a), yes, 50).writes).toEqual([]);
  });
});

describe('device-local dismissals', () => {
  function fake() {
    const map = new Map<string, string>();
    return { getItem: (k: string) => map.get(k) ?? null, setItem: (k: string, v: string) => void map.set(k, v) };
  }

  it('keep entries per account and item, and remove them', () => {
    const storage = fake();
    addLocalDismissal('u1', 'a', 'weak', { at: 1, context: '' }, storage);
    addLocalDismissal('u1', 'a', 'reused', { at: 2, context: 'a,b' }, storage);
    addLocalDismissal('u2', 'a', 'weak', { at: 3, context: '' }, storage);
    expect(readLocalDismissals('u1', storage).get('a')).toEqual({ weak: { at: 1, context: '' }, reused: { at: 2, context: 'a,b' } });
    expect(readLocalDismissals('u2', storage).get('a')).toEqual({ weak: { at: 3, context: '' } });
    removeLocalDismissal('u1', 'a', 'weak', storage);
    removeLocalDismissal('u1', 'a', 'reused', storage);
    expect(readLocalDismissals('u1', storage).size).toBe(0);
  });

  it('survive damaged storage by reading as empty', () => {
    const storage = { getItem: () => '{not json', setItem: () => undefined };
    expect(readLocalDismissals('u', storage).size).toBe(0);
  });
});
