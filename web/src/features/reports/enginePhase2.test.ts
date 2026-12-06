// The phase 2 kinds and the score of the engine, beside the shared vectors (vectors.test.ts).
import { describe, expect, it } from 'vitest';
import { report } from './engine';
import { DAY_MS } from './types';
import { EMPTY_DATA, NOW, estimate, input, login } from './testing';
import type { FindingKind, ReportDated, ReportInput } from './types';

const STRONG_A = 'kL9#mQ2$vR7!zx';
const STRONG_B = '8fJ#2kLq!zP0wX';
const STRONG_C = 'Qm4&tY8^nB3@wd';

const run = (i: ReportInput) => report(i, { estimate });
const ofKind = async (i: ReportInput, kind: FindingKind) => (await run(i)).findings.filter((finding) => finding.kind === kind);
/** A login that is old by none of the date rules, so the other checks can be read alone. */
const fresh = (partial: Parameters<typeof login>[0]) => login({ passwordChangedAt: NOW - 10 * DAY_MS, ...partial });
const dated = (partial: Partial<ReportDated> & { id: string }): ReportDated => ({
  type: 'card',
  expiresAt: NOW + 10 * DAY_MS,
  pinned: false,
  healthIgnore: {},
  ...partial,
});

describe('phase', () => {
  it('computes only the six phase 1 kinds, and no score, with phase 1', async () => {
    const i = input([login({ id: 'a', password: STRONG_A, previousPasswords: [STRONG_B] }), login({ id: 'b', password: STRONG_B })], {
      expiring: [dated({ id: 'c', expiresAt: NOW - 1 })],
    });
    const one = await report(i, { estimate, phase: 1 });
    expect(one.findings).toEqual([]);
    expect(one.score).toBeNull();
    const two = await report(i, { estimate });
    expect(two.findings.map((finding) => finding.kind).sort()).toEqual(['expired', 'historyReused', 'missingFields', 'missingFields', 'old', 'old']);
    expect(two.score).not.toBeNull();
  });
});

describe('old', () => {
  const setting = (days: number) => ({ settings: { oldPasswordDays: days } });

  it('flags a password changed oldPasswordDays ago or more, with the days', async () => {
    const at = (days: number) => ofKind(input([login({ id: 'a', passwordChangedAt: NOW - days * DAY_MS })]), 'old');
    expect(await at(364)).toEqual([]);
    expect(await at(365)).toMatchObject([{ id: 'old:a', severity: 'medium', detail: { days: 365 } }]);
    expect(await at(400)).toMatchObject([{ detail: { days: 400 } }]);
  });

  it('counts whole days, a floor, and never flags a date after now', async () => {
    const found = await ofKind(input([login({ id: 'a', passwordChangedAt: NOW - 366 * DAY_MS + 1 })]), 'old');
    expect(found).toMatchObject([{ detail: { days: 365 } }]);
    expect(await ofKind(input([login({ id: 'a', passwordChangedAt: NOW + DAY_MS })]), 'old')).toEqual([]);
  });

  it('is off at 0 and takes the setting', async () => {
    const logins = [login({ id: 'a', passwordChangedAt: NOW - 100 * DAY_MS })];
    expect(await ofKind(input(logins, setting(0)), 'old')).toEqual([]);
    expect(await ofKind(input(logins, setting(90)), 'old')).toHaveLength(1);
    expect(await ofKind(input(logins, setting(180)), 'old')).toEqual([]);
  });

  it('falls back to addedAt for a login made here, never for an import, and never without a date', async () => {
    expect(await ofKind(input([login({ id: 'a', addedAt: NOW - 500 * DAY_MS })]), 'old')).toHaveLength(1);
    expect(await ofKind(input([login({ id: 'a', addedAt: NOW - 500 * DAY_MS, imported: true })]), 'old')).toEqual([]);
    expect(await ofKind(input([login({ id: 'a', addedAt: null })]), 'old')).toEqual([]);
  });

  it('skips a login with no password or a hidden one', async () => {
    const old = { passwordChangedAt: NOW - 500 * DAY_MS };
    expect(await ofKind(input([login({ id: 'a', password: null, ...old }), login({ id: 'b', password: null, hiddenPassword: true, ...old })]), 'old')).toEqual([]);
  });
});

describe('historyReused', () => {
  it('flags a login whose password another login used before, naming the others sorted', async () => {
    const found = await ofKind(
      input([
        fresh({ id: 'a', password: STRONG_A }),
        fresh({ id: 'c', password: STRONG_B, previousPasswords: [STRONG_A] }),
        fresh({ id: 'b', password: STRONG_C, previousPasswords: ['x', STRONG_A, ''] }),
      ]),
      'historyReused',
    );
    expect(found).toMatchObject([{ id: 'historyReused:a', severity: 'info', detail: { with: ['b', 'c'] } }]);
  });

  it('never counts a login`s own history, an empty password, or a hidden login', async () => {
    const i = input([
      fresh({ id: 'a', password: STRONG_A, previousPasswords: [STRONG_A] }),
      fresh({ id: 'b', password: null, previousPasswords: [''] }),
      fresh({ id: 'c', password: STRONG_B, hiddenPassword: true, previousPasswords: [STRONG_C] }),
      fresh({ id: 'd', password: STRONG_C }),
    ]);
    expect(await ofKind(i, 'historyReused')).toEqual([]);
  });

  it('is independent of reused', async () => {
    const i = input([fresh({ id: 'a', password: STRONG_A }), fresh({ id: 'b', password: STRONG_A, previousPasswords: [STRONG_A] }), fresh({ id: 'c', password: STRONG_B, previousPasswords: [STRONG_A] })]);
    const result = await run(i);
    expect(result.findings.filter((f) => f.kind === 'reused').map((f) => f.id)).toEqual(['reused:a,b']);
    expect(result.findings.filter((f) => f.kind === 'historyReused').map((f) => f.id)).toEqual(['historyReused:a', 'historyReused:b']);
  });
});

describe('passkeyAvailable', () => {
  const data = { ...EMPTY_DATA, passkeySites: { 'b.example': {}, 'a.example': {} } };

  it('names the first domain, in sorted order, that supports passkeys', async () => {
    const found = await ofKind(input([fresh({ id: 'a', domains: ['z.example', 'b.example', 'a.example'] })], { data }), 'passkeyAvailable');
    expect(found).toMatchObject([{ id: 'passkeyAvailable:a', severity: 'info', detail: { domain: 'a.example' } }]);
  });

  it('is none when a passkey of the vault covers a domain of the login, linked or not', async () => {
    const passkeys = [{ id: 'p', rpId: 'b.example', domains: ['b.example'] }];
    expect(await ofKind(input([fresh({ id: 'a', domains: ['a.example'] })], { data, passkeys }), 'passkeyAvailable')).toEqual([]);
    expect(await ofKind(input([fresh({ id: 'a', domains: ['c.example'] })], { data }), 'passkeyAvailable')).toEqual([]);
  });

  it('still checks a login whose password is hidden', async () => {
    const found = await ofKind(input([fresh({ id: 'a', password: null, hiddenPassword: true, domains: ['a.example'] })], { data }), 'passkeyAvailable');
    expect(found).toHaveLength(1);
  });
});

describe('missingFields', () => {
  const site = [{ uri: 'https://a.example', match: null }];

  it('says which part is missing', async () => {
    const found = await run(
      input([
        fresh({ id: 'a', password: null, uris: site }),
        fresh({ id: 'b', uris: [] }),
        fresh({ id: 'c', password: '', uris: [{ uri: '  ', match: null }] }),
        fresh({ id: 'd', uris: site }),
      ]),
    );
    const missing = found.findings.filter((f) => f.kind === 'missingFields');
    expect(missing.map((f) => [f.id, f.detail])).toEqual([
      ['missingFields:a', { password: true, website: false }],
      ['missingFields:b', { password: false, website: true }],
      ['missingFields:c', { password: true, website: true }],
    ]);
    expect(missing[0]?.severity).toBe('info');
  });

  it('does not call a hidden password missing, and a regular expression rule is a website', async () => {
    const found = await ofKind(
      input([fresh({ id: 'a', password: null, hiddenPassword: true, uris: [{ uri: '^https://a', match: 4 }] })]),
      'missingFields',
    );
    expect(found).toEqual([]);
  });
});

describe('expired and expiring', () => {
  const run1 = (...items: ReportDated[]) => run(input([fresh({ id: 'l', uris: [{ uri: 'https://l.example', match: null }] })], { expiring: items }));

  it('is expiring from the lead time of its type, with the days left and the date as context', async () => {
    const lead = (type: ReportDated['type'], days: number) => run1(dated({ id: 'd', type, expiresAt: NOW + days * DAY_MS }));
    const kinds = async (type: ReportDated['type'], days: number) => (await lead(type, days)).findings.map((f) => f.kind);
    expect(await kinds('card', 61)).toEqual(['expiring']);
    expect(await kinds('card', 62)).toEqual([]);
    expect(await kinds('identity', 183)).toEqual(['expiring']);
    expect(await kinds('identity', 184)).toEqual([]);
    expect(await kinds('passport', 274)).toEqual(['expiring']);
    expect(await kinds('passport', 275)).toEqual([]);
    expect(await kinds('pgpKey', 60)).toEqual(['expiring']);
    expect(await kinds('pgpKey', 61)).toEqual([]);
    expect(await kinds('sshKey', 60)).toEqual(['expiring']);
    expect(await kinds('sshKey', 61)).toEqual([]);
    const found = (await lead('card', 30)).findings[0];
    expect(found).toMatchObject({
      kind: 'expiring',
      severity: 'info',
      itemIds: ['d'],
      context: '2026-01-04',
      id: 'expiring:d@2026-01-04',
      detail: { type: 'card', days: 30 },
    });
  });

  it('is still expiring at the last millisecond, with 0 days, and expired the millisecond after', async () => {
    const at = (offset: number) => run1(dated({ id: 'd', expiresAt: NOW + offset }));
    expect((await at(0)).findings).toMatchObject([{ kind: 'expiring', detail: { days: 0 } }]);
    expect((await at(-1)).findings).toMatchObject([{ kind: 'expired', severity: 'medium', context: '2025-12-04', detail: { type: 'card' } }]);
  });

  it('puts an expired item above an expiring one', async () => {
    const result = await run1(dated({ id: 'a', expiresAt: NOW + DAY_MS }), dated({ id: 'b', expiresAt: NOW - DAY_MS }));
    expect(result.findings.map((f) => f.kind)).toEqual(['expired', 'expiring']);
  });

  it('ignores an unknown type, an expiresAt out of range, and the later entry of an id', async () => {
    const result = await run1(
      dated({ id: 'a', type: 'cheque' as never }),
      dated({ id: 'b', expiresAt: 0 }),
      dated({ id: 'c', expiresAt: 253_402_300_799_999 + 1 }),
      dated({ id: 'd', expiresAt: NOW + DAY_MS }),
      dated({ id: 'd', expiresAt: NOW - DAY_MS }),
    );
    expect(result.findings.map((f) => f.id)).toEqual(['expiring:d@2025-12-06']);
  });

  it('is dismissed only while its context is the expiry date, in the item or on this device', async () => {
    const date = '2025-12-15';
    const entry = (context: string) => ({ expiring: { at: NOW, context } });
    const result = (item: Partial<ReportDated>) => run1(dated({ id: 'd', expiresAt: NOW + 10 * DAY_MS, ...item }));
    expect((await result({ healthIgnore: entry(date) })).dismissed).toEqual([`expiring:d@${date}`]);
    expect((await result({ healthIgnore: entry(date) })).findings).toEqual([]);
    expect((await result({ localIgnore: entry(date) })).dismissed).toEqual([`expiring:d@${date}`]);
    // Renewed with another date: it alerts again.
    expect((await result({ healthIgnore: entry('2025-12-01') })).findings).toHaveLength(1);
    // The two kinds are dismissed apart, and an entry of one does not hide the other.
    const expired = await run1(dated({ id: 'd', expiresAt: NOW - DAY_MS, healthIgnore: entry('2025-12-04') }));
    expect(expired.findings.map((f) => f.kind)).toEqual(['expired']);
  });

  it('has no password rule: an old entry still dismisses', async () => {
    const result = await run1(dated({ id: 'd', healthIgnore: { expiring: { at: 1, context: '2025-12-15' } } }));
    expect(result.findings).toEqual([]);
  });
});

describe('score', () => {
  const strong = (id: string, password: string, extra: Partial<Parameters<typeof login>[0]> = {}) =>
    login({ id, password, passwordChangedAt: NOW - 100 * DAY_MS, uris: [{ uri: `https://${id}.example`, match: null }], ...extra });

  const data = { ...EMPTY_DATA, twoFactor: { 'd.example': {} }, passkeySites: { 'd.example': {} } };
  const vault = (weakIgnore = {}) =>
    input(
      [
        strong('l1', 'password', { pinned: true, healthIgnore: weakIgnore }),
        strong('l2', STRONG_A),
        strong('l3', STRONG_A),
        strong('l4', STRONG_B, { domains: ['d.example'] }),
      ],
      { data },
    );

  it('is null for a vault with no logins, even with dated items', async () => {
    expect((await run(input([]))).score).toBeNull();
    expect((await run(input([], { expiring: [dated({ id: 'd' })] }))).score).toBeNull();
  });

  it('is 100 when nothing is wrong', async () => {
    expect((await run(input([strong('a', STRONG_A)]))).score).toBe(100);
  });

  it('matches the contract`s worked example, 41, and 56 once the weak finding is dismissed', async () => {
    const result = await run(vault());
    expect(result.findings.map((f) => f.id)).toEqual(['reused:l2,l3', 'weak:l1', 'noTwoStep:l4', 'passkeyAvailable:l4']);
    expect(result.score).toBe(41);
    const dismissed = await run(vault({ weak: { at: NOW, context: '' } }));
    expect(dismissed.dismissed).toEqual(['weak:l1']);
    expect(dismissed.score).toBe(56);
  });

  it('counts a pinned dated item double, in the total and in the penalty', async () => {
    const result = await run(input([strong('a', STRONG_A)], { expiring: [dated({ id: 'd', pinned: true, expiresAt: NOW - 1 })] }));
    // T = 1 + 2, P = 2 (medium) * 2, so floor((1005 * 3 + 2 * 4) / (10 * 3 + 4 * 4)) = floor(3023 / 46)
    expect(result.score).toBe(65);
  });

  it('can fall low but a fix always raises it', async () => {
    const weakOnes = input(
      Array.from({ length: 10 }, (_, n) => strong(`w${n}`, 'password')).map((item, n) => ({ ...item, password: `password${n}`.slice(0, 9) })),
    );
    const before = (await run(weakOnes)).score;
    const fixed = input(weakOnes.logins.map((item, n) => (n === 0 ? { ...item, password: STRONG_C } : item)));
    expect(before).not.toBeNull();
    expect((await run(fixed)).score ?? 0).toBeGreaterThanOrEqual(before ?? 0);
  });
});
