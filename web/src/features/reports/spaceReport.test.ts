import { describe, expect, it } from 'vitest';
import { NO_SITE, groupSpaceReport, spaceReport, worstSeverity } from './spaceReport';
import { estimate, input, login } from './testing';
import { type Finding, type FindingKind, SEVERITY_OF, type ReportResult } from './types';

const STRONG = 'kL9#mQ2$vR7!zx';

function finding(kind: FindingKind, itemIds: string[], extra: Partial<Finding> = {}): Finding {
  return { kind, severity: SEVERITY_OF[kind], itemIds, context: '', id: `${kind}:${itemIds.join(',')}`, detail: {}, ...extra };
}

function resultOf(findings: Finding[], over: Partial<ReportResult> = {}): ReportResult {
  const counts: ReportResult['counts'] = {};
  for (const f of findings) counts[f.kind] = (counts[f.kind] ?? 0) + 1;
  return { findings, counts, dismissed: [], score: 70, ...over };
}

describe('grouping the findings by site', () => {
  const logins = [
    login({ id: 'l1', domains: ['bank.example'] }),
    login({ id: 'l9', domains: ['bank.example'] }),
    login({ id: 'l2', domains: ['mail.example'] }),
    login({ id: 'both', domains: ['bank.example', 'mail.example'] }),
    login({ id: 'nosite', domains: [] }),
  ];
  const base = input(logins);

  it('puts each finding in its site with the items that have it, sorted, once each', () => {
    const grouped = groupSpaceReport(base, resultOf([finding('weak', ['l9']), finding('weak', ['l1']), finding('old', ['l9', 'l1'])]));
    expect(grouped.bySite).toHaveLength(1);
    const [site] = grouped.bySite;
    expect(site?.domain).toBe('bank.example');
    expect(site?.itemIds).toEqual(['l1', 'l9']);
    expect(site?.findings.map((f) => f.id)).toEqual(['weak:l9', 'weak:l1', 'old:l9,l1']);
  });

  it('puts a finding that names items of two sites in both groups, whole, each listing only its own item', () => {
    const reused = finding('reused', ['l1', 'l2'], { detail: { size: 2 } });
    const grouped = groupSpaceReport(base, resultOf([reused]));
    const byDomain = new Map(grouped.bySite.map((site) => [site.domain, site]));
    expect([...byDomain.keys()].sort()).toEqual(['bank.example', 'mail.example']);
    expect(byDomain.get('bank.example')?.findings).toEqual([reused]);
    expect(byDomain.get('mail.example')?.findings).toEqual([reused]);
    expect(byDomain.get('bank.example')?.itemIds).toEqual(['l1']);
    expect(byDomain.get('mail.example')?.itemIds).toEqual(['l2']);
  });

  it('adds a finding once to a site even when several of its items share it', () => {
    const grouped = groupSpaceReport(base, resultOf([finding('reused', ['l1', 'l9'])]));
    expect(grouped.bySite[0]?.findings).toHaveLength(1);
    expect(grouped.bySite[0]?.itemIds).toEqual(['l1', 'l9']);
  });

  it('puts a login on two sites in both of them', () => {
    const grouped = groupSpaceReport(base, resultOf([finding('weak', ['both'])]));
    expect(grouped.bySite.map((site) => site.domain)).toEqual(['bank.example', 'mail.example']);
    expect(grouped.bySite.every((site) => site.itemIds.join() === 'both')).toBe(true);
  });

  it('puts items with no site, a login with no website and a card, under the empty domain', () => {
    const card = finding('expiring', ['card1']);
    const grouped = groupSpaceReport(base, resultOf([finding('missingFields', ['nosite']), card]));
    expect(grouped.bySite).toHaveLength(1);
    expect(grouped.bySite[0]).toMatchObject({ domain: NO_SITE, critical: false, itemIds: ['card1', 'nosite'] });
  });

  it('orders sites by worst severity, then by how many findings, then by domain, and the no-site group after its ties', () => {
    const grouped = groupSpaceReport(
      input([
        login({ id: 'a', domains: ['a.example'] }),
        login({ id: 'b', domains: ['b.example'] }),
        login({ id: 'c', domains: ['c.example'] }),
        login({ id: 'd', domains: ['d.example'] }),
        login({ id: 'n', domains: [] }),
      ]),
      resultOf([
        finding('weak', ['d']), // high, 1
        finding('weak', ['b']), // high, 2 with the next one
        finding('old', ['b']),
        finding('exposed', ['c']), // critical
        finding('weak', ['a']), // high, 1: ties with d by count, a before d
        finding('weak', ['n']), // high, 1: no-site after its ties
      ]),
    );
    expect(grouped.bySite.map((site) => site.domain)).toEqual(['c.example', 'b.example', 'a.example', 'd.example', NO_SITE]);
  });

  it('puts critical sites first, whatever their severity, in the order of the rule among themselves', () => {
    const grouped = groupSpaceReport(
      input([login({ id: 'a', domains: ['a.example'] }), login({ id: 'b', domains: ['b.example'] }), login({ id: 'c', domains: ['c.example'] })]),
      resultOf([finding('exposed', ['a']), finding('passkeyAvailable', ['b']), finding('missingFields', ['c'])]),
      ['C.example ', 'b.example'],
    );
    expect(grouped.bySite.map((site) => [site.domain, site.critical])).toEqual([
      ['b.example', true],
      ['c.example', true],
      ['a.example', false],
    ]);
  });

  it('does not list a critical site with no finding, and the empty domain is never critical', () => {
    const grouped = groupSpaceReport(base, resultOf([finding('missingFields', ['nosite'])]), ['bank.example', '', NO_SITE]);
    expect(grouped.bySite.map((site) => site.domain)).toEqual([NO_SITE]);
    expect(grouped.bySite[0]?.critical).toBe(false);
  });

  it('carries the engine\'s score and counts over the whole input', () => {
    const grouped = groupSpaceReport(base, resultOf([finding('weak', ['l1']), finding('weak', ['l2']), finding('old', ['l1'])], { score: 41 }));
    expect(grouped.score).toBe(41);
    expect(grouped.counts).toEqual({ weak: 2, old: 1 });
  });

  it('is empty, with the score null, for a space with no logins and nothing to report', () => {
    const grouped = groupSpaceReport(input([]), resultOf([], { score: null }));
    expect(grouped).toEqual({ score: null, bySite: [], counts: {} });
  });

  it('says the worst severity of a group', () => {
    expect(worstSeverity([])).toBe('info');
    expect(worstSeverity([finding('passkeyAvailable', ['a']), finding('old', ['a']), finding('weak', ['a'])])).toBe('high');
  });
});

describe('the engine over a space', () => {
  it('finds two logins with one password reused, in both of their sites', async () => {
    const grouped = await spaceReport(
      input([
        login({ id: 'a', domains: ['a.example'], password: STRONG, uris: [{ uri: 'https://a.example', match: null }] }),
        login({ id: 'b', domains: ['b.example'], password: STRONG, uris: [{ uri: 'https://b.example', match: null }] }),
      ]),
      { estimate },
    );
    const reused = grouped.bySite.map((site) => [site.domain, site.findings.filter((f) => f.kind === 'reused').map((f) => f.itemIds), site.itemIds]);
    expect(reused).toEqual([
      ['a.example', [['a', 'b']], ['a']],
      ['b.example', [['a', 'b']], ['b']],
    ]);
    expect(grouped.counts.reused).toBe(1);
    expect(grouped.score).not.toBeNull();
  });

  it('skips the password checks for a login whose password is hidden, and still checks its site', async () => {
    const grouped = await spaceReport(
      input([
        login({ id: 'a', domains: ['a.example'], password: STRONG, uris: [{ uri: 'https://a.example', match: null }] }),
        login({ id: 'b', domains: ['b.example'], password: null, hiddenPassword: true, uris: [{ uri: 'http://b.example', match: null }] }),
      ]),
      { estimate },
    );
    const kinds = grouped.bySite.flatMap((site) => site.findings.map((f) => f.kind));
    expect(kinds).not.toContain('reused');
    expect(kinds).not.toContain('weak');
    expect(grouped.bySite.find((site) => site.domain === 'b.example')?.findings.map((f) => f.kind)).toContain('unsecured');
  });

  it('marks the critical sites of its groups', async () => {
    const grouped = await spaceReport(
      input([login({ id: 'a', domains: ['a.example'], password: '123456' }), login({ id: 'b', domains: ['b.example'], password: '123456' })]),
      { estimate },
      ['b.example'],
    );
    expect(grouped.bySite[0]).toMatchObject({ domain: 'b.example', critical: true });
  });
});
