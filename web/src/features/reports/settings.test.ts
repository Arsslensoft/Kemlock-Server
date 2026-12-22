import { createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { vaultItem } from '@/test/tools-fixtures';
import { migrateOldChoice, readLeakConfirmation, writeLeakConfirmation } from './leakConfirmation';
import { addChainedSpaces, changeSettings, defaultSettings, mergeSettings, readSettings, settingsBody, settingsItemId, settingsItemOf } from './settings';

function expectedId(userId: string): string {
  const bytes = [...createHash('sha256').update(`kemlock-settings-v1|${userId}`).digest().subarray(0, 16)];
  bytes[6] = ((bytes[6] as number) & 0x0f) | 0x80;
  bytes[8] = ((bytes[8] as number) & 0x3f) | 0x80;
  const hex = bytes.map((b) => b.toString(16).padStart(2, '0')).join('');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

describe('settingsItemId', () => {
  it('is the first 16 bytes of the SHA-256, as a version 8 RFC 4122 UUID', async () => {
    for (const user of ['0b7e4c2a-1111-4222-8333-444455556666', 'local:vault-1', '']) {
      const id = await settingsItemId(user);
      expect(id).toBe(expectedId(user));
      expect(id).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-8[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
    }
  });
});

describe('settings', () => {
  const id = '00000000-0000-8000-8000-000000000000';

  it('start at the defaults, and a body that lacks a field has its default', () => {
    expect(readSettings(null, id)).toEqual(defaultSettings(id));
    const settings = readSettings({ id, leakCheck: { value: true, changedAt: 5 }, oldPasswordDays: { value: -3, changedAt: 9 } }, id);
    expect(settings.leakCheck).toEqual({ value: true, changedAt: 5, extra: {} });
    expect(settings.oldPasswordDays.value).toBe(365);
  });

  it('round-trips with the keys it does not know', () => {
    const body = {
      id,
      leakCheck: { value: true, changedAt: 5, note: 'x' },
      listRefresh: { value: false, changedAt: 0 },
      oldPasswordDays: { value: 180, changedAt: 7 },
      future: { a: 1 },
    };
    expect(settingsBody(readSettings(body, id))).toEqual(body);
  });

  it('stamp only the fields that change', () => {
    const changed = changeSettings(defaultSettings(id), { leakCheck: true, listRefresh: false, oldPasswordDays: 90 }, 1000);
    expect(changed.leakCheck).toMatchObject({ value: true, changedAt: 1000 });
    expect(changed.listRefresh.changedAt).toBe(0);
    expect(changed.oldPasswordDays).toMatchObject({ value: 90, changedAt: 1000 });
    expect(changeSettings(changed, { oldPasswordDays: -5 }, 2000).oldPasswordDays).toMatchObject({ value: 0, changedAt: 2000 });
  });

  it('merge per field: the later change wins, and a tie sends less', () => {
    const a = changeSettings(defaultSettings(id), { leakCheck: true, oldPasswordDays: 90 }, 100);
    const b = changeSettings(defaultSettings(id), { listRefresh: true, leakCheck: false }, 50);
    const merged = mergeSettings(a, b);
    expect(merged.leakCheck.value).toBe(true);
    expect(merged.listRefresh.value).toBe(true);
    expect(merged.oldPasswordDays.value).toBe(90);
    // Same whichever is first.
    expect(settingsBody(mergeSettings(b, a))).toEqual(settingsBody(merged));

    const x = changeSettings(defaultSettings(id), { leakCheck: true, listRefresh: true, oldPasswordDays: 90 }, 100);
    // A setting that goes back to its default value is still a change: it has to carry the stamp, so y is written out.
    const y = readSettings(
      {
        id,
        leakCheck: { value: true, changedAt: 100 },
        listRefresh: { value: false, changedAt: 100 },
        oldPasswordDays: { value: 30, changedAt: 100 },
      },
      id,
    );
    const tie = mergeSettings(x, y);
    expect(tie.leakCheck.value).toBe(true);
    expect(tie.listRefresh.value).toBe(false);
    expect(tie.oldPasswordDays.value).toBe(30);
  });

  it('opens older settings bodies without chainedSpaces cleanly and merges chainedSpaces as a grow-only union', () => {
    const legacyBody = {
      id,
      leakCheck: { value: true, changedAt: 5 },
      listRefresh: { value: false, changedAt: 0 },
      oldPasswordDays: { value: 180, changedAt: 7 },
    };
    const parsed = readSettings(legacyBody, id);
    expect(parsed.chainedSpaces).toEqual([]);
    // Empty chainedSpaces is omitted so the legacy body round-trips byte-for-byte.
    expect(settingsBody(parsed)).toEqual(legacyBody);

    const s1 = '10000000-0000-4000-8000-000000000001';
    const s2 = '10000000-0000-4000-8000-000000000002';
    const withOne = addChainedSpaces(parsed, [s2, s2, '']);
    expect(withOne.chainedSpaces).toEqual([s2]);
    expect(settingsBody(withOne)).toEqual({ ...legacyBody, chainedSpaces: [s2] });
    // Re-adding an existing space id is a no-op.
    expect(addChainedSpaces(withOne, [s2])).toBe(withOne);

    // Grow-only union regardless of report setting timestamps.
    const olderWithS1 = addChainedSpaces(changeSettings(defaultSettings(id), { leakCheck: false }, 10), [s1]);
    const newerWithS2 = addChainedSpaces(changeSettings(defaultSettings(id), { leakCheck: true }, 99), [s2]);
    expect(mergeSettings(olderWithS1, newerWithS2).chainedSpaces).toEqual([s1, s2]);
    expect(mergeSettings(newerWithS2, olderWithS1).chainedSpaces).toEqual([s1, s2]);
    // Report setting changes preserve chainedSpaces.
    expect(changeSettings(withOne, { listRefresh: true }, 20).chainedSpaces).toEqual([s2]);
    // Non-string entries in chainedSpaces are ignored rather than breaking settings load.
    expect(readSettings({ ...legacyBody, chainedSpaces: [s1, 42, '', null, s1] }, id).chainedSpaces).toEqual([s1]);
  });
});

describe('the device confirmation', () => {
  function fake() {
    const map = new Map<string, string>();
    return {
      getItem: (k: string) => map.get(k) ?? null,
      setItem: (k: string, v: string) => void map.set(k, v),
      removeItem: (k: string) => void map.delete(k),
      map,
    };
  }

  it('is per account, stamped, and clears', () => {
    const storage = fake();
    expect(readLeakConfirmation('u1', 5, storage)).toBeUndefined();
    writeLeakConfirmation('u1', 'confirmed', 5, storage);
    writeLeakConfirmation('u2', 'declined', 7, storage);
    expect(readLeakConfirmation('u1', 5, storage)).toBe('confirmed');
    expect(readLeakConfirmation('u2', 7, storage)).toBe('declined');
    expect(JSON.parse(storage.map.get('kemlock.reports.leakCheck.u1') ?? 'null')).toEqual({ choice: 'confirmed', stamp: 5 });
    writeLeakConfirmation('u1', undefined, 5, storage);
    expect(readLeakConfirmation('u1', 5, storage)).toBeUndefined();
  });

  it('counts only while its stamp is the setting\'s changedAt', () => {
    const storage = fake();
    writeLeakConfirmation('u1', 'confirmed', 5, storage);
    // Another device turned the check off and on again: the setting moved on, so the person is asked again.
    expect(readLeakConfirmation('u1', 9, storage)).toBeUndefined();
    expect(readLeakConfirmation('u1', 0, storage)).toBeUndefined();
    expect(readLeakConfirmation('u1', 5, storage)).toBe('confirmed');
  });

  it('is no answer when the value is not the JSON of this version', () => {
    const storage = fake();
    for (const stored of ['confirmed', 'declined', '', 'null', '[]', '{"choice":"confirmed"}', '{"choice":"confirmed","stamp":"5"}', '{"choice":"confirmed","stamp":5.5}', '{"choice":"maybe","stamp":5}', '{']) {
      storage.setItem('kemlock.reports.leakCheck.u1', stored);
      expect(readLeakConfirmation('u1', 5, storage), stored).toBeUndefined();
    }
  });

  it('reads the old per-account choice and writes nothing: the caller stamps the answer', () => {
    const storage = fake();
    storage.setItem('kemlock.health.hibp.u1', 'on');
    storage.setItem('kemlock.health.hibp.u2', 'off');
    expect(migrateOldChoice('u1', storage)).toBe('on');
    expect(migrateOldChoice('u2', storage)).toBe('off');
    expect(migrateOldChoice('u3', storage)).toBeUndefined();
    expect(readLeakConfirmation('u1', 0, storage)).toBeUndefined();
    expect(storage.map.has('kemlock.reports.leakCheck.u1')).toBe(false);
  });
});

describe('the settings item of the account', () => {
  it('is the one with the account id, not the first of its kind', () => {
    const other = vaultItem('settings', { leakCheck: { value: true, changedAt: 9 } }, { id: 'someone-elses' });
    const mine = vaultItem('settings', { leakCheck: { value: false, changedAt: 1 } }, { id: 'mine' });
    const login = vaultItem('login', {}, { id: 'mine-too' });
    expect(settingsItemOf([other, mine], 'mine')).toBe(mine);
    expect(settingsItemOf([other, mine], 'missing')).toBeUndefined();
    expect(settingsItemOf([other, mine], undefined)).toBeUndefined();
    expect(settingsItemOf([login], 'mine-too')).toBeUndefined();
  });
});
