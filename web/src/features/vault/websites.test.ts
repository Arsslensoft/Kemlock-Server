import { describe, expect, it } from 'vitest';
import {
  hintOf,
  isRisky,
  phoneDomains,
  readWebsites,
  writeWebsites,
  type WebsiteRule,
} from './websites';
import { newSiteRow, siteRowsOf, sitesFields } from './forms/siteRows';
import { hostsText, websiteFields } from './linkedSites';

describe('readWebsites', () => {
  it('reads the app\'s uris with rule numbers', () => {
    const rules = readWebsites({
      uris: [
        { uri: 'example.co' },
        { uri: 'accounts.example.co', match: 0 },
        { uri: 'okta.example.co', match: 1 },
        { uri: 'https://intranet.example.co/login', match: 2 },
        { uri: 'https://intranet.example.co/home', match: 3 },
        { uri: '^https://x', match: 4 },
        { uri: 'wiki.example.co', match: 5 },
        { uri: 'later.example.co', match: 9 },
      ],
    });
    expect(rules.map((r) => r.match)).toEqual([
      'default',
      'domain',
      'host',
      'startsWith',
      'exact',
      'regex',
      'never',
      'default',
    ]);
  });

  it('falls back to the web vault\'s urls, then the app\'s websites', () => {
    expect(readWebsites({ urls: ['https://a.example', 'b.example'] })).toEqual([
      { uri: 'https://a.example', match: 'default' },
      { uri: 'b.example', match: 'default' },
    ]);
    expect(readWebsites({ websites: ['c.example'] })).toEqual([{ uri: 'c.example', match: 'default' }]);
    expect(readWebsites(null)).toEqual([]);
  });

  it('follows `websites` when the apps changed it and left `urls` or `uris` behind', () => {
    expect(
      readWebsites({ urls: ['https://old.example/login', 'https://kept.example/in'], websites: ['kept.example', 'new.example'] }),
    ).toEqual([
      { uri: 'https://kept.example/in', match: 'default' },
      { uri: 'new.example', match: 'default' },
    ]);
    expect(
      readWebsites({
        uris: [{ uri: 'old.example', match: 1 }, { uri: '^https://x', match: 4 }, { uri: 'wiki.example', match: 5 }],
        websites: ['new.example'],
      }).map((rule) => rule.uri),
    ).toEqual(['^https://x', 'wiki.example', 'new.example']);
  });
});

describe('writeWebsites', () => {
  const rules: WebsiteRule[] = [
    { uri: 'example.co', match: 'default' },
    { uri: ' https://intranet.example.co/login ', match: 'startsWith' },
    { uri: '^https://([a-z]+\\.)?example\\.co/', match: 'regex' },
    { uri: '', match: 'default' },
  ];

  it('writes the three forms in step and drops a blank website', () => {
    const out = writeWebsites(rules);
    expect(out.uris).toEqual([
      { uri: 'example.co' },
      { uri: 'https://intranet.example.co/login', match: 2 },
      { uri: '^https://([a-z]+\\.)?example\\.co/', match: 4 },
    ]);
    // A regular expression is no host, so older readers get only the real addresses.
    expect(out.urls).toEqual(['example.co', 'https://intranet.example.co/login']);
    expect(out.websites).toEqual(['example.co', 'intranet.example.co']);
  });

  it('leaves a Never website out of the hosts, as it does a regular expression, and keeps it in uris and urls', () => {
    const out = writeWebsites([
      { uri: 'example.co', match: 'domain' },
      { uri: 'wiki.example.co', match: 'never' },
      { uri: '^x$', match: 'regex' },
    ]);
    expect(out.websites).toEqual(['example.co']);
    expect(out.urls).toEqual(['example.co', 'wiki.example.co']);
    expect(out.uris).toEqual([{ uri: 'example.co', match: 0 }, { uri: 'wiki.example.co', match: 5 }, { uri: '^x$', match: 4 }]);
    expect(writeWebsites([{ uri: 'wiki.example.co', match: 'never' }]).websites).toEqual([]);
  });

  it('lists hosts as core spells them, so core keeps the rule', () => {
    const out = writeWebsites([
      { uri: 'https://www.bank.example/login', match: 'exact' },
      { uri: 'https://bücher.example', match: 'host' },
      { uri: 'http://nas:5000', match: 'default' },
    ]);
    expect(out.websites).toEqual(['bank.example', 'xn--bcher-kva.example']);
    // The addresses and their rules stay whole, the one core reads no host from included.
    expect(out.uris).toEqual([
      { uri: 'https://www.bank.example/login', match: 3 },
      { uri: 'https://bücher.example', match: 1 },
      { uri: 'http://nas:5000' },
    ]);
  });

  it('writes back a later version\'s rule and the members it does not know', () => {
    const uris = [
      { uri: 'a.example', match: 9 },
      { uri: 'b.example', match: 1, label: 'work' },
    ];
    const rules = readWebsites({ uris });
    const out = writeWebsites(rules);
    expect(out.uris).toEqual(uris);
    // Core fills nowhere on a rule it doesn't know, so its host is not listed.
    expect(out.websites).toEqual(['b.example']);
    // Picking a rule replaces the unknown one.
    expect(writeWebsites([{ ...rules[0]!, match: 'host' }]).uris).toEqual([{ uri: 'a.example', match: 1 }]);
  });

  it('round-trips through readWebsites', () => {
    const out = writeWebsites(rules);
    expect(readWebsites({ ...out })).toEqual(rules.slice(0, 3).map((r) => ({ ...r, uri: r.uri.trim() })));
  });
});

describe('hintOf and phoneDomains', () => {
  it('says what each rule does', () => {
    expect(hintOf({ uri: 'accounts.example.co', match: 'domain' })).toEqual({
      id: 'sites.hint.domain',
      values: { domain: 'example.co' },
    });
    expect(hintOf({ uri: 'https://a.example.co/x', match: 'host' }).values).toEqual({ host: 'a.example.co' });
    expect(hintOf({ uri: '', match: 'default' }).id).toBe('sites.hint.empty');
    expect(hintOf({ uri: '', match: 'regex' }).id).toBe('sites.hint.regex');
    expect(hintOf({ uri: 'x.example', match: 'never' }).id).toBe('sites.hint.never');
  });

  it('flags the rules that are dangerous', () => {
    expect(isRisky('startsWith')).toBe(true);
    expect(isRisky('regex')).toBe(true);
    expect(isRisky('host')).toBe(false);
  });

  it('lists where phones fill: hosts only, never for regex or never', () => {
    expect(
      phoneDomains([
        { uri: 'example.co', match: 'default' },
        { uri: 'www.example.co', match: 'domain' },
        { uri: 'okta.example.co', match: 'host' },
        { uri: 'https://i.example.co/login', match: 'startsWith' },
        { uri: '^x', match: 'regex' },
        { uri: 'wiki.example.co', match: 'never' },
      ]),
    ).toEqual(['example.co', 'okta.example.co', 'i.example.co']);
  });
});

// `websites` never lists `localhost`: the apps keep such an address from `uris` alone, so no edit
// on the web may drop it from there.
describe('a localhost address through every edit', () => {
  const uris = [{ uri: 'example.co' }, { uri: 'http://localhost:3000', match: 2 }, { uri: 'localhost' }];
  const data = { uris, websites: ['example.co'] };
  const addresses = (written: Record<string, unknown>) =>
    (written['uris'] as Array<{ uri: string }> | undefined)?.map((entry) => entry.uri);

  it('stays through a read and write, the form, and the websites of a code', () => {
    expect(addresses(writeWebsites(readWebsites(data)))).toEqual(uris.map((entry) => entry.uri));
    expect(addresses(sitesFields(siteRowsOf(data), data))).toEqual(uris.map((entry) => entry.uri));
    // A code's field shows the host and writes back the rule it had.
    expect(hostsText(data)).toBe('example.co, localhost');
    expect(addresses(websiteFields('other.example, localhost', data))).toContain('http://localhost:3000');
  });

  it('goes into `uris` for a login that had `websites` and only `urls` beside it', () => {
    const old = { urls: ['example.co'], websites: ['example.co'] };
    const rows = [...siteRowsOf(old), newSiteRow('localhost', 'default')];
    expect(addresses(sitesFields(rows, old))).toEqual(['example.co', 'localhost']);
    // With no list beside them the apps read `urls`, which is all that is written.
    expect(sitesFields(rows, { urls: ['example.co'] })).toEqual({ urls: ['example.co', 'localhost'], websites: undefined });
  });
});
