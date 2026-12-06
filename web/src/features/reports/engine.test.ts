import { describe, expect, it } from 'vitest';
import { report, unsecuredUris, userInputsOf } from './engine';
import { EMPTY_DATA, NOW, estimate, input, login } from './testing';
import type { BreachRow, ReportData } from './types';

// These cases are the phase 1 kinds; the phase 2 ones are in enginePhase2.test.ts.
const run = (i: ReturnType<typeof input>) => report(i, { estimate, phase: 1 });
const STRONG_A = 'kL9#mQ2$vR7!zx';
const STRONG_B = '8fJ#2kLq!zP0wX';

describe('exposed', () => {
  it('flags a password that Pwned Passwords knows, with its count', async () => {
    const result = await run(input([login({ id: 'a', password: STRONG_A })], { pwned: { [STRONG_A]: 12 } }));
    expect(result.findings).toEqual([
      { kind: 'exposed', severity: 'critical', itemIds: ['a'], context: '', id: 'exposed:a', detail: { count: 12 } },
    ]);
    expect(result.counts).toEqual({ exposed: 1 });
  });

  it('skips a hidden or empty password, and a count that is not above 0', async () => {
    const result = await run(
      input(
        [
          login({ id: 'a', password: null, hiddenPassword: true }),
          login({ id: 'b', password: '' }),
          login({ id: 'c', password: STRONG_A }),
        ],
        { pwned: { [STRONG_A]: 0 } },
      ),
    );
    expect(result.findings).toEqual([]);
  });

  it('is not fooled by a password that names a property of Object', async () => {
    const result = await run(input([login({ id: 'a', password: 'constructor' })], { pwned: {} }));
    expect(result.findings.some((finding) => finding.kind === 'exposed')).toBe(false);
  });
});

describe('reused', () => {
  it('makes one finding for a group, ids sorted', async () => {
    const result = await run(
      input([
        login({ id: 'l7', password: STRONG_A }),
        login({ id: 'l1', password: STRONG_A }),
        login({ id: 'l3', password: STRONG_B }),
      ]),
    );
    const reused = result.findings.filter((finding) => finding.kind === 'reused');
    expect(reused).toEqual([
      { kind: 'reused', severity: 'high', itemIds: ['l1', 'l7'], context: '', id: 'reused:l1,l7', detail: { size: 2 } },
    ]);
  });

  it('leaves out a hidden password on both sides', async () => {
    const result = await run(
      input([login({ id: 'a', password: STRONG_A }), login({ id: 'b', password: null, hiddenPassword: true })]),
    );
    expect(result.findings.filter((finding) => finding.kind === 'reused')).toEqual([]);
  });

  it('is dismissed only when every login of the group carries the matching entry', async () => {
    const entry = { at: NOW, context: 'a,b' };
    const both = await run(
      input([
        login({ id: 'a', password: STRONG_A, healthIgnore: { reused: entry } }),
        login({ id: 'b', password: STRONG_A, healthIgnore: { reused: entry } }),
      ]),
    );
    expect(both.dismissed).toEqual(['reused:a,b']);
    expect(both.counts.reused).toBeUndefined();
    const one = await run(
      input([
        login({ id: 'a', password: STRONG_A, healthIgnore: { reused: entry } }),
        login({ id: 'b', password: STRONG_A }),
      ]),
    );
    expect(one.counts.reused).toBe(1);
    // A third login that joins the group alerts again.
    const grown = await run(
      input([
        login({ id: 'a', password: STRONG_A, healthIgnore: { reused: entry } }),
        login({ id: 'b', password: STRONG_A, healthIgnore: { reused: entry } }),
        login({ id: 'c', password: STRONG_A }),
      ]),
    );
    expect(grown.counts.reused).toBe(1);
  });
});

describe('weak', () => {
  it('flags a password under score 3 and gives the score', async () => {
    const result = await run(input([login({ id: 'a', password: 'password' })]));
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]).toMatchObject({ kind: 'weak', severity: 'high', detail: { score: 0 } });
  });

  it('hands the domains over sorted by code unit, whatever order they were stored in', () => {
    const inputs = (domains: string[]) => userInputsOf(login({ id: 'a', domains }));
    expect(inputs(['zeta.org', 'Beta.org', 'alpha.org'])).toEqual(['Beta.org', 'Beta', 'alpha.org', 'alpha', 'zeta.org', 'zeta']);
    expect(inputs(['alpha.org', 'zeta.org', 'Beta.org'])).toEqual(inputs(['zeta.org', 'Beta.org', 'alpha.org']));
  });

  it('gives a domain with no dot again as its own first label', () => {
    expect(userInputsOf(login({ id: 'a', domains: ['intranet', '.hidden'] }))).toEqual(['.hidden', '.hidden', 'intranet', 'intranet']);
  });

  it('uses the login own words as inputs', () => {
    expect(userInputsOf(login({ id: 'a', name: 'Larkspur Mail', username: 'Alex@Larkspur.example', domains: ['larkspur.example'] }))).toEqual([
      'larkspur mail',
      'alex@larkspur.example',
      'alex',
      'larkspur.example',
      'larkspur',
    ]);
  });

  it('is dismissed until the password changes after the dismissal', async () => {
    const entry = { at: 100, context: '' };
    const kept = await run(input([login({ id: 'a', password: 'password', passwordChangedAt: 50, healthIgnore: { weak: entry } })]));
    expect(kept.counts.weak).toBeUndefined();
    const changed = await run(input([login({ id: 'a', password: 'password', passwordChangedAt: 150, healthIgnore: { weak: entry } })]));
    expect(changed.counts.weak).toBe(1);
  });
});

describe('device-local dismissals', () => {
  const entry = (at: number, context = '') => ({ at, context });

  it('dismiss a finding on their own, as the union with the synced ones', async () => {
    const result = await run(input([login({ id: 'a', password: 'password', localIgnore: { weak: entry(100) } })]));
    expect(result.counts.weak).toBeUndefined();
    expect(result.dismissed).toEqual(['weak:a']);
  });

  it('never let a newer local entry that no longer holds hide an older synced one that does', async () => {
    const pair = (healthIgnore: Record<string, ReturnType<typeof entry>>, localIgnore: Record<string, ReturnType<typeof entry>>) =>
      input([
        login({ id: 'a', password: STRONG_A, healthIgnore, localIgnore }),
        login({ id: 'b', password: STRONG_A, healthIgnore, localIgnore }),
      ]);
    // The synced entry names this group; the later local one names an older group.
    const held = await run(pair({ reused: entry(5, 'a,b') }, { reused: entry(9, 'a') }));
    expect(held.counts.reused).toBeUndefined();
    // And the other way round.
    const heldLocal = await run(pair({ reused: entry(9, 'a') }, { reused: entry(5, 'a,b') }));
    expect(heldLocal.counts.reused).toBeUndefined();
    const neither = await run(pair({ reused: entry(5, 'a') }, { reused: entry(9, 'b') }));
    expect(neither.counts.reused).toBe(1);
  });

  it('are retired by a password changed after them, like the synced ones', async () => {
    const result = await run(input([login({ id: 'a', password: 'password', passwordChangedAt: 150, localIgnore: { weak: entry(100) } })]));
    expect(result.counts.weak).toBe(1);
  });
});

describe('unsecured', () => {
  const uris = (...list: Array<[string, number | null]>) => list.map(([uri, match]) => ({ uri, match }));

  it('flags an http address on a public host and names it', async () => {
    const result = await run(input([login({ id: 'a', uris: uris(['http://Example.com/login', null], ['https://ok.example', null]) })]));
    const found = result.findings.filter((finding) => finding.kind === 'unsecured');
    expect(found).toHaveLength(1);
    expect(found[0]?.detail).toEqual({ uris: ['http://Example.com/login'] });
  });

  it('skips local hosts, regular expressions, never and bare hosts', () => {
    const skipped = login({
      id: 'a',
      uris: uris(
        ['http://localhost:3000', null],
        ['http://app.localhost', null],
        ['http://nas.local/', null],
        ['http://127.0.0.1/', null],
        ['http://10.1.2.3', null],
        ['http://172.16.0.1', null],
        ['http://192.168.1.1', null],
        ['http://169.254.1.1', null],
        ['http://[::1]/', null],
        ['http://[fe80::1]/', null],
        ['http://[fd12::1]/', null],
        ['http://example.com', 4],
        ['http://example.com', 5],
        ['example.com', null],
      ),
    });
    expect(unsecuredUris(skipped)).toEqual([]);
  });

  it('reads a bracketed host as core does', () => {
    const flagged = (uri: string) => unsecuredUris(login({ id: 'a', uris: uris([uri, null]) })).length === 1;
    // An empty address is no host: never flagged.
    expect(flagged('http://[]')).toBe(false);
    expect(flagged('http://[]/path')).toBe(false);
    expect(flagged('http://[%eth0]/')).toBe(false);
    expect(flagged('http://[')).toBe(false);
    expect(flagged('http://[::1')).toBe(false);
    // A public IPv6 address is flagged, a local one is not, a zone is dropped.
    expect(flagged('http://[2001:db8::1]:8080/')).toBe(true);
    expect(flagged('http://[::1%lo]/')).toBe(false);
    expect(flagged('http://[FD00::1]/')).toBe(false);
    // Between brackets nothing else is a local name or an IPv4 address.
    expect(flagged('http://[192.168.1.1]/')).toBe(true);
    expect(flagged('http://[localhost]/')).toBe(true);
  });

  it('reads the host after user info, port, a final dot and a backslash', () => {
    const flagged = (uri: string) => unsecuredUris(login({ id: 'a', uris: uris([uri, null]) })).length === 1;
    expect(flagged('  HTTP://User:pw@Example.com.:80/x ')).toBe(true);
    expect(flagged('http://example.com\\@localhost')).toBe(true);
    expect(flagged('http://evil.com@localhost/')).toBe(false);
    expect(flagged('http://localhost./')).toBe(false);
    expect(flagged('http://')).toBe(false);
    expect(flagged('http://:80/')).toBe(false);
    expect(flagged('https://example.com')).toBe(false);
  });

  it('flags the neighbours of the private ranges', () => {
    const flagged = login({ id: 'a', uris: uris(['http://172.32.0.1', null], ['http://11.0.0.1', null], ['http://192.169.0.1', null]) });
    expect(unsecuredUris(flagged)).toHaveLength(3);
  });
});

describe('noTwoStep', () => {
  const data: ReportData = {
    ...EMPTY_DATA,
    twoFactor: { 'github.com': { documentation: 'https://docs.github.com/2fa' }, 'example.org': { documentation: 'http://x' } },
  };

  it('flags a login on a site that takes codes, with the documentation', async () => {
    const result = await run(input([login({ id: 'a', domains: ['github.com'] })], { data }));
    expect(result.findings.find((finding) => finding.kind === 'noTwoStep')).toMatchObject({
      severity: 'medium',
      detail: { domain: 'github.com', documentation: 'https://docs.github.com/2fa' },
    });
  });

  it('drops a documentation address that is not https', async () => {
    const result = await run(input([login({ id: 'a', domains: ['example.org'] })], { data }));
    expect(result.findings.find((finding) => finding.kind === 'noTwoStep')?.detail).toEqual({ domain: 'example.org', documentation: null });
  });

  it('is quiet with a linked code, or a linked passkey for the same site', async () => {
    const withCode = await run(input([login({ id: 'a', domains: ['github.com'], hasCode: true })], { data }));
    expect(withCode.counts.noTwoStep).toBeUndefined();
    const withPasskey = await run(
      input([login({ id: 'a', domains: ['github.com'], linkedPasskeyIds: ['p1'] })], {
        data,
        passkeys: [{ id: 'p1', rpId: 'github.com', domains: ['github.com'] }],
      }),
    );
    expect(withPasskey.counts.noTwoStep).toBeUndefined();
    const otherSite = await run(
      input([login({ id: 'a', domains: ['github.com'], linkedPasskeyIds: ['p1'] })], {
        data,
        passkeys: [{ id: 'p1', rpId: 'other.com', domains: ['other.com'] }],
      }),
    );
    expect(otherSite.counts.noTwoStep).toBe(1);
  });

  it('is dismissed by an entry, whatever the password did', async () => {
    const result = await run(
      input([login({ id: 'a', domains: ['github.com'], passwordChangedAt: NOW, healthIgnore: { noTwoStep: { at: 0, context: '' } } })], { data }),
    );
    expect(result.counts.noTwoStep).toBeUndefined();
    expect(result.dismissed).toEqual(['noTwoStep:a']);
  });
});

describe('compromisedSite', () => {
  const row = (name: string, date: string, passwords = 1, domain = 'example.com'): BreachRow => [name, name, domain, date, date, 1000, passwords];
  const data = (...rows: BreachRow[]): ReportData => ({ ...EMPTY_DATA, breaches: rows });
  const day = (date: string) => Date.parse(`${date}T00:00:00Z`);

  it('flags a password older than the breach, naming every breach and the newest date', async () => {
    const result = await run(
      input([login({ id: 'a', domains: ['example.com'], passwordChangedAt: day('2020-01-01') })], {
        data: data(row('Zed', '2021-05-05'), row('Alpha', '2022-06-06'), row('NoPasswords', '2023-01-01', 0)),
      }),
    );
    const found = result.findings.find((finding) => finding.kind === 'compromisedSite');
    expect(found).toMatchObject({
      severity: 'critical',
      context: '2022-06-06',
      id: 'compromisedSite:a@2022-06-06',
      detail: { breaches: ['Alpha', 'Zed'], breachDate: '2022-06-06' },
    });
  });

  it('is quiet when the password is newer than the breach', async () => {
    const result = await run(
      input([login({ id: 'a', domains: ['example.com'], passwordChangedAt: day('2022-06-07') })], { data: data(row('Alpha', '2022-06-06')) }),
    );
    expect(result.counts.compromisedSite).toBeUndefined();
  });

  it('uses addedAt for a login made here, and counts every breach for an import with no date', async () => {
    const made = await run(
      input([login({ id: 'a', domains: ['example.com'], addedAt: day('2023-01-01') })], { data: data(row('Alpha', '2022-06-06')) }),
    );
    expect(made.counts.compromisedSite).toBeUndefined();
    const imported = await run(
      input([login({ id: 'a', domains: ['example.com'], addedAt: day('2023-01-01'), imported: true })], {
        data: data(row('Alpha', '2022-06-06')),
      }),
    );
    expect(imported.counts.compromisedSite).toBe(1);
  });

  it('alerts again for a newer breach after a dismissal', async () => {
    const entry = { at: day('2024-01-01'), context: '2022-06-06' };
    const logins = [login({ id: 'a', domains: ['example.com'], passwordChangedAt: day('2020-01-01'), healthIgnore: { compromisedSite: entry } })];
    const same = await run(input(logins, { data: data(row('Alpha', '2022-06-06')) }));
    expect(same.counts.compromisedSite).toBeUndefined();
    const newer = await run(input(logins, { data: data(row('Alpha', '2022-06-06'), row('Beta', '2023-02-02')) }));
    expect(newer.counts.compromisedSite).toBe(1);
  });
});

describe('order', () => {
  it('sorts by severity, then kind, then id, and counts by kind', async () => {
    const result = await run(
      input(
        [
          login({ id: 'b', password: 'password', uris: [{ uri: 'http://example.com', match: null }], domains: ['example.com'] }),
          login({ id: 'a', password: STRONG_A }),
          login({ id: 'c', password: STRONG_A }),
        ],
        { pwned: { [STRONG_A]: 3 } },
      ),
    );
    expect(result.findings.map((finding) => finding.id)).toEqual(['exposed:a', 'exposed:c', 'reused:a,c', 'weak:b', 'unsecured:b']);
    expect(result.counts).toEqual({ exposed: 2, reused: 1, weak: 1, unsecured: 1 });
    expect(result.score).toBeNull();
  });
});
