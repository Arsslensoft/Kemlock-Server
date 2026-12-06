import { describe, expect, it } from 'vitest';
import { login as makeLogin, vaultItem } from '@/test/tools-fixtures';
import { buildInput, datedOf, domainsOf, passkeysOf, publicHostOf } from './mapper';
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

describe('the passkeys a login is linked to', () => {
  const L = '00000000-0000-4000-8000-0000000000a1';
  const P1 = '00000000-0000-4000-8000-0000000000b1';
  const P2 = '00000000-0000-4000-8000-0000000000b2';
  const P3 = '00000000-0000-4000-8000-0000000000b3';

  it('count when either side names the other, each once and sorted', () => {
    const loginItem = makeLogin('GitHub', 'u', 'p', [], { links: [{ id: P2 }, { id: P3 }] }, { id: L });
    // P1 names the login and the login doesn't name it; P2 is named both ways; P3 only by the login.
    const p1 = vaultItem('passkey', { name: 'one', rpId: 'github.com', links: [{ id: L }] }, { id: P1 });
    const p2 = vaultItem('passkey', { name: 'two', rpId: 'github.com', links: [{ id: L }] }, { id: P2 });
    const p3 = vaultItem('passkey', { name: 'three', rpId: 'github.com' }, { id: P3 });
    const [login] = buildInput([loginItem, p3, p2, p1], base).logins;
    expect(login?.linkedPasskeyIds).toEqual([P1, P2, P3]);
  });

  it('ignore a passkey in the Trash and a link to something else', () => {
    const loginItem = makeLogin('GitHub', 'u', 'p', [], {}, { id: L });
    const other = vaultItem('login', { name: 'Other' }, { id: '00000000-0000-4000-8000-0000000000c1' });
    const away = vaultItem('passkey', { rpId: 'github.com', links: [{ id: L }], trashedAt: '2026-01-01T00:00:00Z' }, { id: P1 });
    const elsewhere = vaultItem('passkey', { rpId: 'github.com', links: [{ id: other.id }] }, { id: P2 });
    const [login] = buildInput([loginItem, other, away, elsewhere], base).logins;
    expect(login?.linkedPasskeyIds).toEqual([]);
  });
});

describe('a login whose password a space rule hides', () => {
  it('passes no previous passwords either', () => {
    const item = makeLogin('X', 'u', 'p', [], { previousPasswords: [{ password: 'old1', until: 1 }] }, { id: 'x' });
    const shown = buildInput([item], base).logins[0];
    expect(shown?.previousPasswords).toEqual(['old1']);
    const hidden = buildInput([item], { ...base, hidesPassword: () => true }).logins[0];
    expect(hidden).toMatchObject({ password: null, hiddenPassword: true, previousPasswords: [] });
  });
});

describe('passkeysOf', () => {
  it('leaves out a passkey with no rpId', () => {
    expect(passkeysOf([vaultItem('passkey', { name: 'x' })])).toEqual([]);
  });
});

describe('datedOf', () => {
  const end = (year: number, month: number, day: number) => Date.UTC(year, month - 1, day + 1) - 1;

  it('makes an entry of each card, identity and key that has an expiry', () => {
    const card = vaultItem('card', { name: 'Visa', expMonth: 2, expYear: 2027, pinned: true }, { id: 'c1' });
    const identity = vaultItem(
      'identity',
      { name: 'Me', documents: [{ id: 'd', type: 'passport', number: '1', expiresOn: '2030-01-01' }] },
      { id: 'i1' },
    );
    const ssh = vaultItem('ssh-key', { name: 'Deploy', expiresOn: '2027-03-04' }, { id: 'k1' });
    const cert = vaultItem('certificate', { name: 'VPN', expiresOn: '2027-04-05' }, { id: 'k2' });
    const pgp = vaultItem('pgp-key', { name: 'Mail', expiresAt: '2027-01-05' }, { id: 'k3' });
    const other = vaultItem('key', { name: 'Token', expiresOn: '2027-05-06' }, { id: 'k4' });
    expect(datedOf([card, identity, ssh, cert, pgp, other])).toEqual([
      { id: 'c1', type: 'card', expiresAt: end(2027, 2, 28), pinned: true, healthIgnore: {}, localIgnore: {} },
      { id: 'i1', type: 'passport', expiresAt: end(2030, 1, 1), pinned: false, healthIgnore: {}, localIgnore: {} },
      { id: 'k1', type: 'sshKey', expiresAt: end(2027, 3, 4), pinned: false, healthIgnore: {}, localIgnore: {} },
      { id: 'k2', type: 'sshKey', expiresAt: end(2027, 4, 5), pinned: false, healthIgnore: {}, localIgnore: {} },
      { id: 'k3', type: 'pgpKey', expiresAt: end(2027, 1, 5), pinned: false, healthIgnore: {}, localIgnore: {} },
      { id: 'k4', type: 'sshKey', expiresAt: end(2027, 5, 6), pinned: false, healthIgnore: {}, localIgnore: {} },
    ]);
  });

  it('leaves out an item with no expiry, one in the Trash, other kinds and a key of another shape', () => {
    const items = [
      vaultItem('card', { name: 'No date' }),
      vaultItem('card', { name: 'Trashed', expMonth: 2, expYear: 2027, trashedAt: '2026-01-01T00:00:00Z' }),
      vaultItem('note', { name: 'Note', expiresOn: '2027-03-04' }),
      vaultItem('ssh-key', { name: 'Odd', expiresOn: 7 }),
      vaultItem('pgp-key', { name: 'Forever' }),
    ];
    expect(datedOf(items)).toEqual([]);
  });

  it('carries the dismissals of the item and of this device', () => {
    const card = vaultItem(
      'card',
      { name: 'Visa', expMonth: 2, expYear: 2027, healthIgnore: { expiring: { at: 5, context: '2027-02-28' } } },
      { id: 'c1' },
    );
    const local = new Map([['c1', { expired: { at: 9, context: '2027-02-28' } }]]);
    expect(datedOf([card], local)).toMatchObject([
      { id: 'c1', healthIgnore: { expiring: { at: 5, context: '2027-02-28' } }, localIgnore: { expired: { at: 9, context: '2027-02-28' } } },
    ]);
  });

  it('is what buildInput passes as expiring', () => {
    const card = vaultItem('card', { name: 'Visa', expMonth: 2, expYear: 2027 }, { id: 'c1' });
    expect(buildInput([card], base).expiring).toMatchObject([{ id: 'c1', type: 'card' }]);
  });
});

describe('publicHostOf', () => {
  it('is the first website of a login that is a public hostname', () => {
    const item = makeLogin('X', 'u', 'p', [], {
      uris: [{ uri: 'http://192.168.1.5' }, { uri: 'https://nas.local' }, { uri: 'https://www.Example.com/login' }, { uri: 'https://other.example' }],
    });
    expect(publicHostOf(item.data)).toBe('example.com');
  });

  it('is null with none, and skips a regular expression and a Never rule', () => {
    expect(publicHostOf(makeLogin('X', 'u', 'p', ['http://10.0.0.1', 'localhost']).data)).toBeNull();
    expect(publicHostOf(makeLogin('X', 'u', 'p', [], { uris: [{ uri: 'https://a.example', match: 4 }, { uri: 'https://b.example', match: 5 }] }).data)).toBeNull();
    expect(publicHostOf(null)).toBeNull();
  });
});
