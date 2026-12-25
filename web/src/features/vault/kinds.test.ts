import { describe, expect, it } from 'vitest';
import { messages } from '@/i18n';
import { vaultItem } from '@/test/tools-fixtures';
import {
  EDITABLE_KINDS,
  KIND_ORDER,
  SENDABLE_KIND_ORDER,
  findShownItem,
  isEditable,
  isKnownKind,
  kindIcon,
  kindLabel,
  kindPluralLabel,
  mediumDate,
  webAddress,
} from './kinds';

describe('the kinds of item', () => {
  it('come in the owner order, with the file and the passkey', () => {
    expect([...KIND_ORDER]).toEqual([
      'login',
      'note',
      'file',
      'otp',
      'backup-codes',
      'passkey',
      'card',
      'identity',
      'contact',
      'certificate',
      'ssh-key',
      'pgp-key',
    ]);
  });

  it('are named in the singular and the plural, the MFA code included', () => {
    const names = KIND_ORDER.map((kind) => messages[kindLabel(kind)]);
    expect(names).toEqual([
      'Login',
      'Note',
      'File',
      'MFA code',
      'Recovery codes',
      'Passkey',
      'Card',
      'Identity',
      'Contact',
      'Certificate',
      'SSH key',
      'PGP key',
    ]);
    const plurals = KIND_ORDER.map((kind) => messages[kindPluralLabel(kind)]);
    expect(plurals).toEqual([
      'Logins',
      'Notes',
      'Files',
      'MFA codes',
      'Recovery codes',
      'Passkeys',
      'Cards',
      'Identities',
      'Contacts',
      'Certificates',
      'SSH keys',
      'PGP keys',
    ]);
  });

  it('keep the stored id otp for the MFA code', () => {
    expect(isKnownKind('otp')).toBe(true);
    expect(isKnownKind('mfa')).toBe(false);
  });

  it('have an icon each, and an unknown kind is an Item', () => {
    expect(new Set(KIND_ORDER.map((kind) => kindIcon(kind))).size).toBe(KIND_ORDER.length);
    expect(kindIcon('from-a-newer-app')).toBe('items');
    expect(kindLabel('from-a-newer-app')).toBe('kind.other');
    expect(kindPluralLabel('from-a-newer-app')).toBe('kind.plural.other');
  });

  it('are editable except the passkey, which a website makes', () => {
    expect(isEditable('file')).toBe(true);
    expect(isEditable('contact')).toBe(true);
    expect(isEditable('passkey')).toBe(false);
    expect(isEditable('nope')).toBe(false);
    expect(EDITABLE_KINDS).toHaveLength(KIND_ORDER.length - 1);
  });

  it('can all be sent as an item except the file', () => {
    expect(SENDABLE_KIND_ORDER).not.toContain('file');
    expect(SENDABLE_KIND_ORDER).not.toContain('passkey');
    expect(SENDABLE_KIND_ORDER).toHaveLength(KIND_ORDER.length - 2);
  });
});

describe('findShownItem', () => {
  const login = vaultItem('login', { name: 'A' }, { id: 'a' });
  const settings = vaultItem('settings', { leakCheck: { value: true, changedAt: 1 } }, { id: 's' });

  it('finds an item by id, and never the settings item', () => {
    expect(findShownItem([login, settings], 'a')).toBe(login);
    expect(findShownItem([login, settings], 's')).toBeUndefined();
    expect(findShownItem([login, settings], 'missing')).toBeUndefined();
    // The apps' other internal items are not shown either, so nobody deletes them.
    for (const kind of ['space-anchors', 'space-bridge', 'space-bridge-closed']) {
      expect(findShownItem([vaultItem(kind, {}, { id: kind })], kind)).toBeUndefined();
    }
    expect([kindLabel('key'), kindLabel('key-otp')]).toEqual(['kind.key', 'kind.keyOtp']);
    expect(findShownItem(undefined, 'a')).toBeUndefined();
    expect(findShownItem([login], undefined)).toBeUndefined();
  });
});

describe('webAddress', () => {
  it('is the address itself, or a bare host as a secure one', () => {
    expect(webAddress('http://example.com/a')).toBe('http://example.com/a');
    expect(webAddress('github.com')).toBe('https://github.com');
    expect(webAddress('gist.github.com/sam')).toBe('https://gist.github.com/sam');
  });

  it('is nothing for what a browser should not be sent to', () => {
    for (const url of ['javascript:alert(1)', 'androidapp://com.example', 'two words.com', 'localhost', ''])
      expect(webAddress(url), url).toBeUndefined();
  });
});

describe('mediumDate', () => {
  it('names the month and the year, whatever the browser is set to', () => {
    expect(mediumDate(new Date(2026, 11, 31))).toBe('Dec 31, 2026');
  });
});
