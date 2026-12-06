import { createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { bigEnough, loadBundled, parseBreaches, parseSites, refreshed } from './data';

// SHA-256 of the copies of kemlock-core's data/reports files at the pinned commit (fixtures/README.md).
const SHA256 = {
  'breaches.json': '771cf795b4efabb2adc9d23d8f3a31f73623faf2610dafba0562fe2d3fa5cbc1',
  'two_factor.json': '9aaeae407154eedf0350324d093527ed43a55f7dd2297982fa6860e7f850af5a',
  'passkeys.json': 'c639a5b7e66ab533e2d2f2beec96d09b60678db278f357243cc5b10e53e5379a',
};

// The files are read as text through Vite (their import.meta.url is not a file path in the test runner).
const raw = import.meta.glob<string>('./data/*.json', { query: '?raw', import: 'default', eager: true });

describe('the bundled lists', () => {
  it('are the files of the pinned core commit', () => {
    for (const [file, sha] of Object.entries(SHA256)) {
      const text = raw[`./data/${file}`];
      expect(text, file).toBeTypeOf('string');
      expect(createHash('sha256').update(text ?? '', 'utf8').digest('hex'), file).toBe(sha);
    }
  });

  it('load with their rows and sites', async () => {
    const loaded = await loadBundled();
    expect(loaded.data.breaches.length).toBeGreaterThan(500);
    expect(Object.keys(loaded.data.twoFactor).length).toBeGreaterThan(1000);
    expect(Object.keys(loaded.data.passkeySites).length).toBeGreaterThan(200);
    expect(loaded.breaches).toEqual({ generated: '2026-12-05', from: 'bundled' });
    // Every address kept is https.
    for (const entry of Object.values(loaded.data.twoFactor)) {
      if (entry.documentation) expect(entry.documentation.startsWith('https://')).toBe(true);
    }
  });
});

describe('parseBreaches', () => {
  it('reads core rows, and drops a row that is not one', () => {
    const rows = parseBreaches({ rows: [['A', 'A Title', 'A.com', '2020-01-02', '2020-02-03', 5, 1], ['bad'], ['B', '', 'b.com', '2020-13-45', '2020-02-03', 5, 0]] });
    expect(rows).toEqual([['A', 'A Title', 'a.com', '2020-01-02', '2020-02-03', 5, 1]]);
  });

  it("reads HIBP's own answer the way core's list does", () => {
    const rows = parseBreaches([
      { Name: 'Keep', Title: 'Keep', Domain: 'Keep.com', BreachDate: '2021-05-05', AddedDate: '2021-06-06T10:00:00Z', PwnCount: 10, DataClasses: ['Email addresses', 'Passwords'], IsVerified: true },
      { Name: 'NoPw', Title: 'NoPw', Domain: 'nopw.com', BreachDate: '2021-05-05', AddedDate: '2021-06-06T10:00:00Z', PwnCount: 10, DataClasses: ['Email addresses'], IsVerified: true },
      { Name: 'Unverified', Title: 'U', Domain: 'u.com', BreachDate: '2021-05-05', AddedDate: '2021-06-06T10:00:00Z', PwnCount: 10, DataClasses: ['Passwords'], IsVerified: false },
      { Name: 'Spam', Title: 'S', Domain: 's.com', BreachDate: '2021-05-05', AddedDate: '2021-06-06T10:00:00Z', PwnCount: 10, DataClasses: ['Passwords'], IsVerified: true, IsSpamList: true },
    ]);
    expect(rows).toEqual([
      ['Keep', 'Keep', 'keep.com', '2021-05-05', '2021-06-06', 10, 1],
      ['NoPw', 'NoPw', 'nopw.com', '2021-05-05', '2021-06-06', 10, 0],
    ]);
  });

  it('is undefined for something that is not a list of breaches', () => {
    expect(parseBreaches({})).toBeUndefined();
    expect(parseBreaches('x')).toBeUndefined();
    expect(parseBreaches([])).toBeUndefined();
  });
});

describe('parseSites', () => {
  it('keys the sites by registrable domain and keeps https documentation only', () => {
    const sites = parseSites({
      sites: {
        'accounts.example.co.uk': { documentation: 'https://docs.example/2fa' },
        'plain.test': { documentation: 'http://docs.example/2fa' },
        'script.test': { documentation: 'javascript:alert(1)' },
      },
    });
    expect(sites).toEqual({
      'example.co.uk': { documentation: 'https://docs.example/2fa' },
      'plain.test': {},
      'script.test': {},
    });
  });

  it("reads the 2FA Directory's v4 pairs, with their additional domains", () => {
    const sites = parseSites([
      ['github.com', { documentation: 'https://docs.github.com/2fa', 'additional-domains': ['github.io'] }],
      ['broken'],
    ]);
    expect(sites).toEqual({
      'github.com': { documentation: 'https://docs.github.com/2fa' },
      'github.io': { documentation: 'https://docs.github.com/2fa' },
    });
  });

  it('prefers the key with a documentation address when two fall on one domain, as core does', () => {
    const docs = { documentation: 'https://docs.example/2fa' };
    // Whichever order the file lists them in.
    expect(parseSites({ sites: { 'www.example.com': {}, 'login.example.com': docs, 'mail.example.com': { documentation: 'https://other/' } } })).toEqual({
      'example.com': docs,
    });
    expect(parseSites({ sites: { 'login.example.com': docs, 'www.example.com': {} } })).toEqual({ 'example.com': docs });
    // With both documented, the first stays.
    expect(
      parseSites({ sites: { 'b.example.com': { documentation: 'https://b/' }, 'a.example.com': { documentation: 'https://a/' } } }),
    ).toEqual({ 'example.com': { documentation: 'https://b/' } });
  });

  it('is undefined for something that is not a list of sites', () => {
    expect(parseSites(42)).toBeUndefined();
    expect(parseSites({ sites: {} })).toBeUndefined();
  });
});

describe('refreshed', () => {
  it('takes a list that passes its checks and keeps the bundled one that does not', async () => {
    const base = await loadBundled();
    const sites = Object.fromEntries(Object.keys(base.data.twoFactor).map((domain) => [domain, { documentation: 'https://x.example/2fa' }]));
    const result = await refreshed(base, async (name) => {
      if (name === 'two-factor') return { sites };
      if (name === 'breaches') return [{ Name: 'Tiny' }];
      throw new Error('offline');
    });
    expect(result.twoFactor.from).toBe('server');
    expect(result.data.twoFactor['github.com']?.documentation).toBe('https://x.example/2fa');
    expect(result.breaches.from).toBe('bundled');
    expect(result.passkeys.from).toBe('bundled');
    expect(result.data.breaches).toBe(base.data.breaches);
  });

  it('wants at least half the bundled entries', () => {
    expect(bigEnough(50, 100)).toBe(true);
    expect(bigEnough(49, 100)).toBe(false);
  });
});
