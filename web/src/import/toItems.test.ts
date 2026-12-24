import { describe, expect, it } from 'vitest';
import type { BatchLogin, BatchMeta, ImportBatch } from './contract';
import { batchToItems, sourceOf } from './toItems';

const META: BatchMeta = {
  folder: null,
  spaces: [],
  favorite: false,
  created_ms: null,
  modified_ms: null,
  source_id: null,
  tags: [],
};

function batch(partial: Partial<ImportBatch>): ImportBatch {
  return {
    format: 'bitwarden-json',
    folders: [],
    spaces: [],
    logins: [],
    codes: [],
    notes: [],
    cards: [],
    identities: [],
    ssh_keys: [],
    files: [],
    skipped: [],
    ...partial,
  };
}

function login(over: Partial<BatchLogin>): BatchLogin {
  return {
    name: 'GitHub',
    uris: [],
    username: null,
    password: null,
    totp: null,
    notes: null,
    fields: [],
    previous_passwords: [],
    passkeys: [],
    meta: { ...META },
    ...over,
  };
}

function ids() {
  let n = 0;
  return () => `00000000-0000-4000-8000-${String(++n).padStart(12, '0')}`;
}

const NOW = new Date('2026-11-22T10:00:00Z');

describe('batchToItems', () => {
  it('turns a login into the item the app and the web vault both read', () => {
    const { items } = batchToItems(
      batch({
        folders: [{ name: 'Work', parent: null, path: 'Work' }],
        logins: [
          login({
            username: 'sam',
            password: 'pw',
            notes: 'note',
            uris: [
              { uri: 'https://github.com', match_rule: null },
              { uri: 'https://intranet.example.co/login', match_rule: 'starts-with' },
              { uri: '^x', match_rule: 'regular-expression' },
            ],
            previous_passwords: [{ password: 'old', until_ms: Date.UTC(2026, 7, 12) }],
            meta: { ...META, folder: 0, favorite: true, modified_ms: Date.UTC(2026, 10, 1), tags: ['dev'] },
          }),
        ],
      }),
      ids(),
      NOW,
    );
    expect(items).toHaveLength(1);
    const item = items[0];
    expect(item?.kind).toBe('login');
    expect(item?.data).toMatchObject({
      name: 'GitHub',
      username: 'sam',
      password: 'pw',
      note: 'note',
      folder: 'Work',
      pinned: true,
      tags: ['dev', 'Work'],
      updatedAt: '2026-11-01T00:00:00.000Z',
      uris: [{ uri: 'https://github.com' }, { uri: 'https://intranet.example.co/login', match: 2 }, { uri: '^x', match: 4 }],
      urls: ['https://github.com', 'https://intranet.example.co/login'],
      websites: ['github.com', 'intranet.example.co'],
      previousPasswords: [{ password: 'old', until: Date.UTC(2026, 7, 12) }],
      addedAt: Date.UTC(2026, 10, 1),
    });
    // The names nothing reads are not written.
    for (const name of ['notes', 'favorite', 'passwordHistory']) expect(item?.data).not.toHaveProperty(name);
  });

  it('makes a login\'s TOTP a code of its own, linked to it', () => {
    const { items } = batchToItems(batch({ logins: [login({ username: 'sam', totp: 'JBSWY3DP' })] }), ids(), NOW);
    expect(items.map((i) => i.kind)).toEqual(['login', 'otp']);
    expect(items[1]?.data).toMatchObject({ secret: 'JBSWY3DP', linkedLoginId: items[0]?.id, label: 'sam' });
  });

  it('maps codes, notes, cards, identities and keys', () => {
    const { items } = batchToItems(
      batch({
        codes: [{ name: 'AWS', value: 'JBSWY3DP', notes: null, meta: { ...META } }],
        notes: [{ name: 'Wi-Fi', text: 'pw', fields: [{ name: 'a', value: 'b', kind: 'hidden' }], meta: { ...META } }],
        cards: [
          {
            name: 'Visa',
            cardholder: 'Ada',
            number: '4111111111111111',
            brand: 'Visa',
            exp_month: 5,
            exp_year: 2029,
            code: '123',
            pin: null,
            valid_from_month: null,
            valid_from_year: null,
            notes: null,
            fields: [],
            meta: { ...META },
          },
        ],
        identities: [
          {
            name: 'Home',
            title: null,
            given_name: 'Ada',
            middle_name: null,
            family_name: 'Lovelace',
            company: null,
            email: 'ada@example.org',
            phone: null,
            username: null,
            birth_date: null,
            address: { lines: ['1 Main St'], city: 'London', region: null, postal_code: null, country: 'UK' },
            documents: [],
            notes: null,
            fields: [],
            meta: { ...META },
          },
        ],
        ssh_keys: [
          { name: 'router', private_key: 'PEM', public_key: 'ssh-ed25519 AAA', fingerprint: 'SHA256:x', notes: null, fields: [], meta: { ...META } },
        ],
      }),
      ids(),
      NOW,
      [{ algorithm: 'ed25519', private: 'PKCS8', public: 'SPKI' }],
    );
    expect(items.map((i) => i.kind)).toEqual(['otp', 'note', 'card', 'identity', 'ssh-key']);
    expect(items[0]?.data).toMatchObject({ name: 'AWS', secret: 'JBSWY3DP' });
    expect(items[1]?.data).toMatchObject({ title: 'Wi-Fi', name: 'Wi-Fi', text: 'pw', fields: [{ name: 'a', value: 'b', kind: 'hidden' }] });
    expect(items[2]?.data).toMatchObject({ number: '4111111111111111', expMonth: 5, expYear: 2029, code: '123' });
    expect(items[2]?.data).not.toHaveProperty('pin');
    expect(items[3]?.data).toMatchObject({ givenName: 'Ada', familyName: 'Lovelace', email: 'ada@example.org' });
    expect(items[4]?.data).toMatchObject({ kind: 'ssh', algorithm: 'ed25519', private: 'PKCS8', public: 'SPKI' });
    // Every item has its own id.
    expect(new Set(items.map((i) => i.id)).size).toBe(5);
  });

  it('warns about files, skipped entries and shared vaults', () => {
    const { warnings } = batchToItems(
      batch({
        files: [{ name: 'a.txt', media_type: null, data: 'AA', owner: null }],
        skipped: [
          { name: 'x', reason: 'trashed', detail: null, count: 1 },
          { name: null, reason: 'over-limit', detail: null, count: 40 },
        ],
        spaces: [{ name: 'Team', kind: 'vault', source_id: null }],
      }),
    );
    expect(warnings).toEqual([
      { code: 'files', count: 1 },
      { code: 'skipped', count: 1 },
      { code: 'limit', count: 40 },
      { code: 'spaces', count: 1 },
    ]);
  });
});

describe('the source of a login', () => {
  it('is csv for a CSV file and the name of the app for another format, and is never autofill', () => {
    expect(sourceOf('chrome-csv')).toBe('csv');
    expect(sourceOf('last-pass-csv')).toBe('csv');
    expect(sourceOf('dashlane-csv')).toBe('csv');
    expect(sourceOf('bitwarden-json')).toBe('Bitwarden');
    expect(sourceOf('kdbx')).toBe('KeePass');
    expect(sourceOf('one-password-pux')).toBe('1Password');
    expect(sourceOf('proton-pass-pgp')).toBe('Proton Pass');
    for (const format of ['chrome-csv', 'bitwarden-json', 'kdbx', 'dashlane-zip', 'enpass-json'] as const) {
      expect(sourceOf(format).toLowerCase()).not.toBe('autofill');
    }
  });

  it('is written on every login of a batch, and not on the other kinds', () => {
    const { items } = batchToItems(
      batch({ format: 'chrome-csv', logins: [login({ name: 'A', totp: 'JBSWY3DP' }), login({ name: 'B' })] }),
      ids(),
      NOW,
    );
    expect(items.filter((item) => item.kind === 'login').map((item) => item.data['source'])).toEqual(['csv', 'csv']);
    expect(items.find((item) => item.kind === 'otp')?.data).not.toHaveProperty('source');
    const keePass = batchToItems(batch({ format: 'kdbx', logins: [login({})] }), ids(), NOW).items[0];
    expect(keePass?.data['source']).toBe('KeePass');
  });
});

describe('what an export holds is stored where every client reads it', () => {
  it('splits a code link into the seed and its settings', () => {
    const link = 'otpauth://totp/Mail%3Aada?secret=jbsw y3dp&issuer=Mail&digits=8&period=60&algorithm=sha256';
    const { items, left } = batchToItems(batch({ codes: [{ name: 'Mail', value: link, notes: 'n', meta: { ...META } }] }), ids(), NOW);
    expect(items[0]?.data).toMatchObject({
      secret: 'JBSWY3DP',
      type: 'totp',
      algorithm: 'SHA256',
      digits: 8,
      period: 60,
      issuer: 'Mail',
      label: 'ada',
      note: 'n',
    });
    expect(left).toBeUndefined();
  });

  it('keeps a code it cannot read, and names it', () => {
    const value = 'otpauth://totp/x?secret=JBSWY3DP&algorithm=MD5';
    const { items, left, warnings } = batchToItems(
      batch({ codes: [{ name: 'Old', value, notes: null, meta: { ...META } }] }),
      ids(),
      NOW,
    );
    expect(items[0]?.data['secret']).toBe(value);
    expect(warnings).toEqual([{ code: 'codes', count: 1 }]);
    expect(left).toEqual([{ name: 'Old', reason: 'code' }]);
  });

  it('makes each passkey an item of its own, linked to its login both ways', () => {
    const passkey = {
      credential_id: 'Y3JlZA',
      rp_id: 'example.org',
      rp_name: null,
      user_handle: 'dXNlcg',
      user_name: 'ada',
      user_display_name: 'Ada',
      private_key: 'AAAA',
      algorithm: -7,
      created_ms: 1000,
    };
    const { items } = batchToItems(batch({ logins: [login({ passkeys: [passkey] })] }), ids(), NOW);
    expect(items.map((i) => i.kind)).toEqual(['login', 'passkey']);
    expect(items[0]?.data).not.toHaveProperty('passkeys');
    expect(items[0]?.data['links']).toEqual([{ id: items[1]?.id }]);
    expect(items[1]?.data).toMatchObject({
      credentialId: 'Y3JlZA',
      rpId: 'example.org',
      userHandle: 'dXNlcg',
      userName: 'ada',
      privateKey: 'AAAA',
      algorithm: -7,
      addedAt: 1000,
      links: [{ id: items[0]?.id }],
    });
  });

  it('keeps an SSH key it cannot read as a note with its text, and names it', () => {
    const key = { name: 'locked', private_key: 'PEM', public_key: null, fingerprint: 'SHA256:x', notes: 'n', fields: [], meta: { ...META } };
    const { items, left } = batchToItems(batch({ ssh_keys: [key] }), ids(), NOW);
    expect(items[0]?.kind).toBe('note');
    expect(items[0]?.data).toMatchObject({
      title: 'locked',
      text: 'n',
      fields: [
        { name: 'Private key', value: 'PEM', kind: 'hidden' },
        { name: 'Fingerprint', value: 'SHA256:x', kind: 'text' },
      ],
    });
    expect(left).toEqual([{ name: 'locked', reason: 'key' }]);
  });

  it('names what the reader and the page leave out', () => {
    const { left, warnings } = batchToItems(
      batch({
        files: [{ name: 'a.txt', media_type: null, data: 'AA', owner: null }],
        skipped: [
          { name: 'Gone', reason: 'trashed', detail: null, count: 1 },
          { name: 'Copy', reason: 'unresolved-reference', detail: null, count: 1 },
        ],
      }),
    );
    expect(left).toEqual([
      { name: 'a.txt', reason: 'file' },
      { name: 'Gone', reason: 'trashed' },
      { name: 'Copy', reason: 'unresolved-reference' },
    ]);
    expect(warnings).toEqual([
      { code: 'files', count: 1 },
      { code: 'skipped', count: 1 },
      { code: 'references', count: 1 },
    ]);
  });

  it('restores the items of a Klavidor export whole, under new ids that still name each other', () => {
    const loginId = '11111111-1111-4111-8111-111111111111';
    const codeId = '22222222-2222-4222-8222-222222222222';
    const { items, left } = batchToItems(
      batch({
        kemlock: [
          { id: loginId, kind: 'login', data: { id: loginId, name: 'Mail', accountId: codeId, links: [{ id: codeId }] } },
          { id: codeId, kind: 'otp', data: { id: codeId, secret: 'JBSWY3DP', digits: 8, linkedLoginId: loginId } },
          { id: 'f', kind: 'file', data: { name: 'Scan', notes: 'front', file: { name: 'scan.pdf', key: 'k' } } },
          { id: 's', kind: 'settings', data: {} },
        ],
      }),
      ids(),
      NOW,
    );
    expect(items.map((i) => i.kind)).toEqual(['login', 'otp', 'note']);
    const [mail, code, file] = items;
    expect(mail?.data).toMatchObject({ id: mail?.id, accountId: code?.id, links: [{ id: code?.id }] });
    expect(code?.data).toMatchObject({ id: code?.id, digits: 8, linkedLoginId: mail?.id });
    expect(mail?.id).not.toBe(loginId);
    expect(file?.data).toMatchObject({ title: 'Scan', text: 'front\n\nscan.pdf' });
    expect(file?.data).not.toHaveProperty('file');
    expect(left).toEqual([{ name: 'scan.pdf', reason: 'file' }]);
  });

  it('names what the server would refuse, and the entries over the limit, each by itself', () => {
    const big = 'x'.repeat(1024 * 1024);
    const { items, warnings, left } = batchToItems(
      batch({
        notes: [{ name: 'Huge', text: big, fields: [], meta: { ...META } }],
        skipped: [{ name: null, reason: 'over-limit', detail: null, count: 40 }],
      }),
      ids(),
      NOW,
    );
    expect(items).toEqual([]);
    expect(left).toContainEqual({ name: 'Huge', reason: 'large' });
    expect(warnings).toContainEqual({ code: 'limit', count: 40 });
    expect(warnings).toContainEqual({ code: 'large', count: 1 });
    expect(warnings.map((warning) => warning.code)).not.toContain('skipped');
  });
});
