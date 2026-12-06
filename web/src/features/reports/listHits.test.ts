import { describe, expect, it } from 'vitest';
import { type HitStorage, hitIdsOf, hitsStorable, planHits, readHitIds, writeHitIds } from './listHits';
import type { Finding, ReportResult } from './types';

function memory(initial: Record<string, string> = {}): HitStorage & { data: Record<string, string> } {
  const data = { ...initial };
  return { data, getItem: (key) => data[key] ?? null, setItem: (key, value) => void (data[key] = value) };
}

const hit = (login: string, date = '2022-01-01'): Finding => ({
  kind: 'compromisedSite',
  severity: 'critical',
  itemIds: [login],
  context: date,
  id: `compromisedSite:${login}@${date}`,
  detail: {},
});

const result = (findings: Finding[], dismissed: string[] = []): ReportResult => ({ findings, counts: {}, dismissed, score: null });

describe('stored hit ids', () => {
  it('are none before the first write, and are kept per account', () => {
    const storage = memory();
    expect(readHitIds('u1', storage)).toBeUndefined();
    writeHitIds('u1', ['b', 'a'], storage);
    expect(readHitIds('u1', storage)).toEqual(['a', 'b']);
    expect(readHitIds('u2', storage)).toBeUndefined();
  });

  it('hold ids only, nothing else of the report', () => {
    const storage = memory();
    writeHitIds('u1', hitIdsOf(result([hit('l1')])), storage);
    expect(Object.values(storage.data)).toEqual(['["compromisedSite:l1@2022-01-01"]']);
  });

  it('read as none when what is stored is not a list, and a write that fails is dropped', () => {
    expect(readHitIds('u1', memory({ 'kemlock.reports.hits.u1': '{"a":1}' }))).toBeUndefined();
    expect(readHitIds('u1', memory({ 'kemlock.reports.hits.u1': 'nope' }))).toBeUndefined();
    expect(readHitIds('u1', memory({ 'kemlock.reports.hits.u1': '["a", 3, "b"]' }))).toEqual(['a', 'b']);
    const full: HitStorage = {
      getItem: () => null,
      setItem: () => {
        throw new Error('quota');
      },
    };
    expect(() => writeHitIds('u1', ['a'], full)).not.toThrow();
    expect(readHitIds('u1', undefined)).toBeUndefined();
  });
});

describe('hitIdsOf', () => {
  it('lists the compromisedSite findings and the dismissed ones of that kind', () => {
    const weak: Finding = { ...hit('l9'), kind: 'weak', id: 'weak:l9' };
    expect(hitIdsOf(result([hit('l2'), weak, hit('l1')], ['compromisedSite:l3@2022-01-01', 'weak:l4']))).toEqual([
      'compromisedSite:l1@2022-01-01',
      'compromisedSite:l2@2022-01-01',
      'compromisedSite:l3@2022-01-01',
    ]);
  });
});

describe('planHits', () => {
  it('finds nothing new on the first run, and stores the ids', () => {
    const plan = planHits(undefined, result([hit('l1'), hit('l2')]));
    expect(plan.fresh).toEqual([]);
    expect(plan.store).toEqual(['compromisedSite:l1@2022-01-01', 'compromisedSite:l2@2022-01-01']);
  });

  it('finds the logins a refreshed list newly hits', () => {
    const plan = planHits(['compromisedSite:l1@2022-01-01'], result([hit('l1'), hit('l2')]));
    expect(plan.fresh.map((finding) => finding.itemIds[0])).toEqual(['l2']);
  });

  it('finds a login a newer breach moved to a new id', () => {
    const plan = planHits(['compromisedSite:l1@2022-01-01'], result([hit('l1', '2026-06-01')]));
    expect(plan.fresh.map((finding) => finding.id)).toEqual(['compromisedSite:l1@2026-06-01']);
  });

  it('finds nothing when nothing changed, or a hit went away', () => {
    expect(planHits(['compromisedSite:l1@2022-01-01'], result([hit('l1')])).fresh).toEqual([]);
    expect(planHits(['compromisedSite:l1@2022-01-01', 'compromisedSite:l2@2022-01-01'], result([hit('l1')])).fresh).toEqual([]);
  });

  it('does not announce a dismissed finding that is brought back', () => {
    const before = hitIdsOf(result([], ['compromisedSite:l1@2022-01-01']));
    expect(planHits(before, result([hit('l1')])).fresh).toEqual([]);
  });
});

describe('hitsStorable', () => {
  it('is true with the refresh off, whatever list is in use', () => {
    expect(hitsStorable(false, 'bundled')).toBe(true);
    expect(hitsStorable(false, undefined)).toBe(true);
  });

  it('is true with the refresh on once the server list is in use', () => {
    expect(hitsStorable(true, 'server')).toBe(true);
  });

  it('is false with the refresh on while the bundled list is in use: loading, failed or unusable', () => {
    expect(hitsStorable(true, 'bundled')).toBe(false);
    expect(hitsStorable(true, undefined)).toBe(false);
  });
});
