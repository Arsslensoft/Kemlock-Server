import { describe, expect, it } from 'vitest';
import {
  SPACE_REPORT_FORMAT,
  SpaceReportFormatError,
  emptyMeta,
  isCritical,
  makeMeta,
  metaToText,
  normalizeCriticalSites,
  parseMeta,
  sameMeta,
  withSite,
  withoutSite,
} from './spaceReportMeta';

describe('the critical sites list', () => {
  it('is kept trimmed, lower case, once each and sorted by code unit', () => {
    expect(normalizeCriticalSites([' Mail.Example ', 'bank.example', 'BANK.example', '', '  ', 'a.example'])).toEqual([
      'a.example',
      'bank.example',
      'mail.example',
    ]);
    // Code unit order, not locale order: upper case would sort before lower, but the list is lower case.
    expect(normalizeCriticalSites(['é.example', 'z.example'])).toEqual(['z.example', 'é.example']);
  });

  it('is an empty meta at time 0 with no site', () => {
    expect(emptyMeta()).toEqual({ criticalSites: [], changedAt: 0, extra: [] });
  });

  it('writes the label, the list, the time and then the unknown keys, in that order, compact', () => {
    const meta = makeMeta({
      criticalSites: ['b.example', 'a.example'],
      changedAt: 12,
      extra: [
        ['z', '1'],
        ['nested', '{"k":[1,2]}'],
      ],
    });
    expect(metaToText(meta)).toBe(
      `{"format":"${SPACE_REPORT_FORMAT}","criticalSites":["a.example","b.example"],"changedAt":12,"z":1,"nested":{"k":[1,2]}}`,
    );
  });

  it('keeps keys it does not know, nested ones too, through a read and a write', () => {
    const text = `{"format":"${SPACE_REPORT_FORMAT}","criticalSites":["a.example"],"changedAt":3,"later":{"x":[1,{"y":null}]},"flag":true}`;
    expect(metaToText(parseMeta(text))).toBe(text);
  });

  it('keeps them in the order they were read, even a key that is a whole number, which an object would put first', () => {
    const text = `{"format":"${SPACE_REPORT_FORMAT}","criticalSites":[],"changedAt":0,"b":1,"1":2,"a":3,"0":4}`;
    const meta = parseMeta(text);
    expect(meta.extra.map(([key]) => key)).toEqual(['b', '1', 'a', '0']);
    expect(metaToText(meta)).toBe(text);
  });

  it('keeps a number past 2^53, and one with a fraction or an exponent, as written', () => {
    const text = `{"format":"${SPACE_REPORT_FORMAT}","criticalSites":[],"changedAt":0,"big":12345678901234567890,"neg":-9007199254740993,"f":1.50,"e":1E+2,"nest":[18446744073709551615,{"k":0.1000000000000000055511151231257827}]}`;
    expect(metaToText(parseMeta(text))).toBe(text);
  });

  it('writes the values it did not read as it read them, with the space between tokens left out', () => {
    const text = `{ "format" : "${SPACE_REPORT_FORMAT}",\n "criticalSites" : [ "a.example" ], "changedAt":5,\n "later" : { "a b" : [ 1 , "x y" , null ] },"s":"a \\" } ] , { b" }`;
    const meta = parseMeta(text);
    expect(meta.extra).toEqual([
      ['later', '{"a b":[1,"x y",null]}'],
      ['s', '"a \\" } ] , { b"'],
    ]);
    expect(metaToText(meta)).toBe(
      `{"format":"${SPACE_REPORT_FORMAT}","criticalSites":["a.example"],"changedAt":5,"later":{"a b":[1,"x y",null]},"s":"a \\" } ] , { b"}`,
    );
  });

  it('keeps a key written twice in its first place with its last value', () => {
    const meta = parseMeta(`{"format":"${SPACE_REPORT_FORMAT}","x":1,"y":2,"x":3}`);
    expect(meta.extra).toEqual([
      ['x', '3'],
      ['y', '2'],
    ]);
  });

  it('does not let a key named __proto__ change a prototype, and keeps it as a key', () => {
    const text = `{"format":"${SPACE_REPORT_FORMAT}","criticalSites":[],"changedAt":0,"__proto__":{"polluted":true}}`;
    const meta = parseMeta(text);
    expect(({} as Record<string, unknown>)['polluted']).toBeUndefined();
    expect(meta.extra).toEqual([['__proto__', '{"polluted":true}']]);
    expect(metaToText(meta)).toBe(text);
  });
});

describe('reading', () => {
  it('refuses another format, and a blob with no label', () => {
    expect(() => parseMeta('{"format":"kemlock-space-report-v2","criticalSites":[]}')).toThrow(SpaceReportFormatError);
    expect(() => parseMeta('{"criticalSites":["a.example"]}')).toThrow(SpaceReportFormatError);
  });

  it('refuses what is not a JSON object', () => {
    for (const text of ['nope', '[]', '"x"', 'null', '3']) expect(() => parseMeta(text), text).toThrow(SpaceReportFormatError);
  });

  it('reads a list that is not a list as none, drops entries that are not strings, and a missing time as 0', () => {
    const base = `"format":"${SPACE_REPORT_FORMAT}"`;
    expect(parseMeta(`{${base},"criticalSites":"bank.example"}`).criticalSites).toEqual([]);
    expect(parseMeta(`{${base},"criticalSites":["a.example",3,null,{"x":1},"b.example"]}`).criticalSites).toEqual(['a.example', 'b.example']);
    expect(parseMeta(`{${base}}`).changedAt).toBe(0);
    expect(parseMeta(`{${base},"changedAt":"soon"}`).changedAt).toBe(0);
    expect(parseMeta(`{${base},"changedAt":30.0}`).changedAt).toBe(30);
  });

  it('puts a list written unsorted or with repeats by another client in the kept form', () => {
    const meta = parseMeta(`{"format":"${SPACE_REPORT_FORMAT}","criticalSites":["Z.example","a.example","a.example"," b.example"]}`);
    expect(meta.criticalSites).toEqual(['a.example', 'b.example', 'z.example']);
  });
});

describe('marking', () => {
  const base = makeMeta({ criticalSites: ['bank.example'], changedAt: 100, extra: [['keep', '1']] });

  it('adds a site and stamps the change', () => {
    const next = withSite(base, ' Mail.Example', 200);
    expect(next.criticalSites).toEqual(['bank.example', 'mail.example']);
    expect(next.changedAt).toBe(200);
    expect(next.extra).toEqual([['keep', '1']]);
  });

  it('changes nothing, not even the time, for a site that is marked or empty', () => {
    expect(withSite(base, 'BANK.example', 300)).toBe(base);
    expect(withSite(base, '  ', 300)).toBe(base);
  });

  it('removes a site and stamps the change; one that is not there changes nothing', () => {
    const next = withoutSite(base, 'Bank.Example', 400);
    expect(next.criticalSites).toEqual([]);
    expect(next.changedAt).toBe(400);
    expect(withoutSite(base, 'other.example', 400)).toBe(base);
  });

  it('compares as the list is kept', () => {
    expect(isCritical(base, ' BANK.example ')).toBe(true);
    expect(isCritical(base, 'mail.example')).toBe(false);
  });

  it('says two metas hold the same data, and a changed time is not the same', () => {
    expect(sameMeta(base, makeMeta({ criticalSites: ['bank.example'], changedAt: 100, extra: [['keep', '1']] }))).toBe(true);
    expect(sameMeta(base, makeMeta({ criticalSites: ['bank.example'], changedAt: 101, extra: [['keep', '1']] }))).toBe(false);
  });

  it('does not change the meta it was given', () => {
    withSite(base, 'mail.example', 5);
    withoutSite(base, 'bank.example', 5);
    expect(base.criticalSites).toEqual(['bank.example']);
    expect(() => (base.criticalSites as string[]).push('x')).toThrow();
  });
});
