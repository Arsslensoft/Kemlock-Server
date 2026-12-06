import { describe, expect, it } from 'vitest';
import { login as makeLogin, vaultItem } from '@/test/tools-fixtures';
import { buildInput, domainsOf, passkeysOf } from './mapper';
import { EMPTY_DATA, NOW } from './testing';

const base = { now: NOW, oldPasswordDays: 365, data: EMPTY_DATA };

describe('domainsOf', () => {
  it('gives the registrable domains of the sites a login fills on, once each', () => {
    expect(
      domainsOf([
        { uri: 'https://accounts.Example.com/login', match: 'default' },
        { uri: 'mail.example.com', match: 'host' },
        { uri: 'https://shop.example.co.uk', match: 'domain' },
        { uri: 'https://regex\\.example', match: 'regex' },
        { uri: 'https://never.example', match: 'never' },
        { uri: 'http://192.168.1.5', match: 'default' },
        { uri: 'localhost', match: 'default' },
      ]),
    ).toEqual(['192.168.1.5', 'example.co.uk', 'example.com']);
  });

  it('sorts the domains by UTF-16 code unit whatever order the sites are in', () => {
    const sites = ['https://zeta.org', 'https://Alpha.org', 'https://beta.org', 'https://a-b.org', 'https://a.b.org'];
    expect(domainsOf(sites.map((uri) => ({ uri, match: 'default' as const })))).toEqual([
      'a-b.org',
      'alpha.org',
      'b.org',
      'beta.org',
      'zeta.org',
    ]);
  });

  it('keeps an IPv4 address as its own domain and leaves out a lone label and an IPv6 literal', () => {
    const rules = ['http://10.0.0.7:8080/x', 'intranet', 'http://[::1]:3000', 'https://nas.local'].map((uri) => ({
      uri,
      match: 'default' as const,
    }));
    expect(domainsOf(rules)).toEqual(['10.0.0.7', 'nas.local']);
  });

  it('leaves a government host whole, as core does', () => {
    expect(domainsOf([{ uri: 'https://login.service.gov.uk', match: 'default' }])).toEqual(['login.service.gov.uk']);
  });
});

describe('buildInput', () => {
  it('maps a login with its sites, rules, dates and flags', () => {
    const item = makeLogin(
      'GitHub',
      'sam@example.org',
      'pw',
      [],
      {
        uris: [{ uri: 'http://github.com/login' }, { uri: 'https://regex.example', match: 4 }],
        passwordChangedAt: 1000,
        addedAt: 500,
        source: 'bitwarden',
        pinned: true,
        previousPasswords: [{ password: 'old1', until: 1 }, { nope: 1 }],
      },
      { id: 'l1' },
    );
    const input = buildInput([item], base);
    expect(input.now).toBe(NOW);
    expect(input.settings).toEqual({ oldPasswordDays: 365 });
    expect(input.expiring).toEqual([]);
    expect(input.logins).toEqual([
      {
        id: 'l1',
        name: 'GitHub',
        username: 'sam@example.org',
        password: 'pw',
        hiddenPassword: false,
        uris: [
          { uri: 'http://github.com/login', match: null },
          { uri: 'https://regex.example', match: 4 },
        ],
        domains: ['github.com'],
        passwordChangedAt: 1000,
        addedAt: 500,
        imported: true,
        hasCode: false,
        linkedPasskeyIds: [],
        previousPasswords: ['old1'],
        pinned: true,
        healthIgnore: {},
        localIgnore: {},
      },
    ]);
  });

  it('is imported only for a source other than autofill', () => {
    const [a, b, c] = ['autofill', undefined, ''].map((source, i) =>
      makeLogin(`L${i}`, 'u', 'p', ['https://a.example'], source === undefined ? {} : { source }),
    );
    const flags = buildInput([a!, b!, c!], base).logins.map((l) => l.imported);
    expect(flags).toEqual([false, false, false]);
  });

  it('reads a linked code, an account id, and a linked passkey', () => {
    const code = vaultItem('otp', { name: 'GitHub', links: [{ id: '00000000-0000-4000-8000-0000000000a1' }] }, { id: '00000000-0000-4000-8000-0000000000c1' });
    const passkey = vaultItem('passkey', { name: 'GitHub key', rpId: 'GitHub.com' }, { id: '00000000-0000-4000-8000-0000000000d1' });
    const linked = makeLogin(
      'Linked',
      'u',
      'p',
      [],
      { links: [{ id: '00000000-0000-4000-8000-0000000000d1' }] },
      { id: '00000000-0000-4000-8000-0000000000a1' },
    );
    const withAccount = makeLogin('Account', 'u', 'p', [], { accountId: 'acc-1' }, { id: '00000000-0000-4000-8000-0000000000a2' });
    const plain = makeLogin('Plain', 'u', 'p', [], {}, { id: '00000000-0000-4000-8000-0000000000a3' });
    const input = buildInput([code, passkey, linked, withAccount, plain], base);
    const byName = Object.fromEntries(input.logins.map((l) => [l.name, l]));
    expect(byName['Linked']?.hasCode).toBe(true);
    expect(byName['Linked']?.linkedPasskeyIds).toEqual(['00000000-0000-4000-8000-0000000000d1']);
    expect(byName['Account']?.hasCode).toBe(true);
    expect(byName['Plain']?.hasCode).toBe(false);
    expect(input.passkeys).toEqual([{ id: '00000000-0000-4000-8000-0000000000d1', rpId: 'github.com', domains: ['github.com'] }]);
  });

  it('passes a hidden password as null, and an empty one too', () => {
    const hidden = makeLogin('Hidden', 'u', 'secret', ['https://a.example'], {}, { id: 'h' });
    const empty = makeLogin('Empty', 'u', '', ['https://a.example'], {}, { id: 'e' });
    const input = buildInput([hidden, empty], { ...base, hidesPassword: (item) => item.id === 'h' });
    expect(input.logins.map((l) => [l.id, l.password, l.hiddenPassword])).toEqual([
      ['h', null, true],
      ['e', null, false],
    ]);
  });

  it('skips the Trash, other kinds and items that did not open', () => {
    const trashed = makeLogin('Trashed', 'u', 'p', [], { trashedAt: '2026-01-01T00:00:00Z' });
    const note = vaultItem('note', { name: 'N', text: 't' });
    const closed = vaultItem('login', null);
    expect(buildInput([trashed, note, closed], base).logins).toEqual([]);
  });

  it('reads the older codeWarning false as a dismissal, and passes the device-local ones apart', () => {
    const item = makeLogin('X', 'u', 'p', [], { codeWarning: false, healthIgnore: { weak: { at: 3, context: '' } } }, { id: 'x' });
    const local = new Map([['x', { reused: { at: 9, context: 'x,y' } }]]);
    const [login] = buildInput([item], { ...base, localDismissals: local }).logins;
    expect(login?.healthIgnore).toEqual({ weak: { at: 3, context: '' }, noTwoStep: { at: 0, context: '' } });
    expect(login?.localIgnore).toEqual({ reused: { at: 9, context: 'x,y' } });
  });

  it('takes ISO strings from older saves, and leaves a missing addedAt null (no updatedAt fallback)', () => {
    const item = makeLogin('X', 'u', 'p', [], { addedAt: '2026-01-02T00:00:00Z', passwordChangedAt: 7 });
    const [login] = buildInput([item], base).logins;
    expect(login?.addedAt).toBe(Date.parse('2026-01-02T00:00:00Z'));
    expect(login?.passwordChangedAt).toBe(7);
    const undated = makeLogin('Y', 'u', 'p', [], { updatedAt: Date.now() });
    expect(buildInput([undated], base).logins[0]).toMatchObject({ addedAt: null, passwordChangedAt: null });
  });

  it('carries the pwned counts and the data it was given', () => {
    const input = buildInput([], { ...base, pwned: { hunter2: 5 } });
    expect(input.pwned).toEqual({ hunter2: 5 });
    expect(input.data).toBe(EMPTY_DATA);
  });
});

describe('passkeysOf', () => {
  it('leaves out a passkey with no rpId', () => {
    expect(passkeysOf([vaultItem('passkey', { name: 'x' })])).toEqual([]);
  });
});
