import { describe, expect, it } from 'vitest';
import { changePasswordUrl, newCompromisedSites, publicHostname, siteUrl } from './links';
import type { Finding } from './types';

describe('publicHostname', () => {
  it('gives a public host lower case and without a final dot', () => {
    expect(publicHostname('Example.COM')).toBe('example.com');
    expect(publicHostname('login.example.co.uk.')).toBe('login.example.co.uk');
    expect(publicHostname('xn--bcher-kva.example')).toBe('xn--bcher-kva.example');
    expect(publicHostname('a-b.c-d.org')).toBe('a-b.c-d.org');
  });

  it('lower-cases only A to Z', () => {
    expect(publicHostname('EXAMPLE.com')).toBe('example.com');
    // A capital outside ASCII is not a valid character, and is not lower-cased into one.
    expect(publicHostname('İ.example')).toBeNull();
  });

  it('refuses userinfo, a port, a path, a query, a fragment, a backslash, an IPv6 literal, a zone, a space and an underscore', () => {
    for (const host of [
      'user@example.com',
      'example.com:8080',
      'example.com/login',
      'example.com?x=1',
      'example.com#top',
      'example.com\\x',
      '[::1]',
      '[2001:db8::1]',
      'fe80::1%eth0',
      'exa mple.com',
      'my_site.example.com',
    ]) {
      expect(publicHostname(host), host).toBeNull();
    }
  });

  it('refuses a single label, an empty label and an empty host', () => {
    for (const host of ['', '.', 'intranet', 'example..com', '.example.com', 'example.com..']) {
      expect(publicHostname(host), host).toBeNull();
    }
  });

  it('refuses a label that starts or ends with a hyphen, or is over 63 characters', () => {
    expect(publicHostname('-a.example.com')).toBeNull();
    expect(publicHostname('a-.example.com')).toBeNull();
    expect(publicHostname(`${'a'.repeat(63)}.example.com`)).toBe(`${'a'.repeat(63)}.example.com`);
    expect(publicHostname(`${'a'.repeat(64)}.example.com`)).toBeNull();
  });

  it('refuses a name over 253 characters', () => {
    const label = 'a'.repeat(62);
    const ok = [label, label, label, 'com'].join('.');
    expect(ok.length).toBeLessThanOrEqual(253);
    expect(publicHostname(ok)).toBe(ok);
    expect(publicHostname([label, label, label, label, 'com'].join('.'))).toBeNull();
  });

  it('refuses every non-ASCII character: a name arrives as punycode', () => {
    expect(publicHostname('bücher.example')).toBeNull();
    expect(publicHostname('例え.jp')).toBeNull();
  });

  it('refuses an IP address in any form a browser reads', () => {
    for (const host of ['127.0.0.1', '10.1', '192.168.0.1', '0x7f.1', '0x7f.0x0.0x0.0x1', '1.2.3.4', '2130706433.1']) {
      expect(publicHostname(host), host).toBeNull();
    }
    // A name that only starts like a number is still a name.
    expect(publicHostname('1password.com')).toBe('1password.com');
    expect(publicHostname('0x.example')).toBe('0x.example');
  });

  it('refuses a private last label', () => {
    for (const suffix of ['local', 'localhost', 'internal', 'localdomain', 'lan', 'arpa', 'invalid', 'LOCAL']) {
      expect(publicHostname(`nas.${suffix}`), suffix).toBeNull();
    }
    expect(publicHostname('local.example')).toBe('local.example');
  });
});

describe('changePasswordUrl and siteUrl', () => {
  it('build the two addresses on the normalised host', () => {
    expect(changePasswordUrl('Example.com.')).toBe('https://example.com/.well-known/change-password');
    expect(siteUrl('Example.com.')).toBe('https://example.com/');
  });

  it('are null for a host that is not public', () => {
    for (const host of ['localhost', '192.168.1.1', 'user@example.com', 'example.com/x', '']) {
      expect(changePasswordUrl(host), host).toBeNull();
      expect(siteUrl(host), host).toBeNull();
    }
  });
});

describe('newCompromisedSites', () => {
  const hit = (id: string, kind: Finding['kind'] = 'compromisedSite'): Finding => ({
    kind,
    severity: 'critical',
    itemIds: [id],
    context: '',
    id: kind === 'compromisedSite' ? `compromisedSite:${id}@2022-01-01` : `${kind}:${id}`,
    detail: {},
  });

  it('gives the compromisedSite findings the earlier report lacked, in the order of the later one', () => {
    const before = [hit('a')];
    const after = [hit('c'), hit('a'), hit('b')];
    expect(newCompromisedSites(before, after).map((f) => f.itemIds[0])).toEqual(['c', 'b']);
  });

  it('counts a login a newer breach moved to a new id', () => {
    const moved = { ...hit('a'), id: 'compromisedSite:a@2026-06-01', context: '2026-06-01' };
    expect(newCompromisedSites([hit('a')], [moved])).toEqual([moved]);
  });

  it('ignores the other kinds, and nothing is new without a change', () => {
    expect(newCompromisedSites([], [hit('a', 'weak')])).toEqual([]);
    expect(newCompromisedSites([hit('a')], [hit('a')])).toEqual([]);
  });

  it('takes the ids of an earlier report as they are kept', () => {
    expect(newCompromisedSites([{ kind: 'compromisedSite', id: 'compromisedSite:a@2022-01-01' }], [hit('a'), hit('b')]).map((f) => f.itemIds[0])).toEqual([
      'b',
    ]);
  });
});
