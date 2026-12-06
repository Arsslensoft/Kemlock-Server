import { describe, expect, it } from 'vitest';
import { vaultItem } from '@/test/tools-fixtures';
import { expiresOnDefault, expiresOnFields, expiresOnShape } from './keyExpiry';
import { sshKeyDefaults, sshKeyFields } from './SshKeyForm';
import { certificateDefaults, certificateFields } from './CertificateForm';
import { sealedData } from '../vault';

describe('the expiresOn box', () => {
  it('starts with the date the key has, and with nothing for a value of another shape', () => {
    expect(expiresOnDefault()).toBe('');
    expect(expiresOnDefault(vaultItem('ssh-key', { expiresOn: '2027-03-04' }))).toBe('2027-03-04');
    expect(expiresOnDefault(vaultItem('ssh-key', { expiresOn: 20270304 }))).toBe('');
    expect(expiresOnDefault(vaultItem('ssh-key', { expiresOn: 'next year' }))).toBe('');
    expect(expiresOnDefault(vaultItem('ssh-key', { expiresOn: '2027-02-30' }))).toBe('');
  });

  it('accepts a real date or none', () => {
    const ok = (value: string) => expiresOnShape.expiresOn.safeParse(value).success;
    expect(ok('')).toBe(true);
    expect(ok(' 2027-03-04 ')).toBe(true);
    expect(ok('2027-02-30')).toBe(false);
    expect(ok('04/03/2027')).toBe(false);
  });

  it('writes a date as typed, removes one the item had when cleared, and leaves other values alone', () => {
    expect(expiresOnFields('2027-03-04', undefined)).toEqual({ expiresOn: '2027-03-04' });
    expect(expiresOnFields('', undefined)).toEqual({});
    expect(expiresOnFields('', vaultItem('ssh-key', { expiresOn: '2027-03-04' }))).toEqual({ expiresOn: undefined });
    expect(expiresOnFields('', vaultItem('ssh-key', { expiresOn: { later: 'version' } }))).toEqual({});
    expect(expiresOnFields('', vaultItem('ssh-key', { expiresOn: 7 }))).toEqual({});
  });
});

describe('the key forms', () => {
  const NOW = new Date('2026-12-05T00:00:00Z');

  it('keep a date through an edit, change it, and clear it', () => {
    const item = vaultItem('ssh-key', { name: 'Deploy', private: 'p', public: 'q', expiresOn: '2027-03-04', future: { x: 1 } }, { id: 'k1' });
    const defaults = sshKeyDefaults(item);
    expect(defaults.expiresOn).toBe('2027-03-04');
    const kept = sealedData(item, 'k1', sshKeyFields(defaults, item), NOW);
    expect(kept).toMatchObject({ expiresOn: '2027-03-04', private: 'p', public: 'q', future: { x: 1 } });
    const changed = sealedData(item, 'k1', sshKeyFields({ ...defaults, expiresOn: '2028-01-01' }, item), NOW);
    expect(changed['expiresOn']).toBe('2028-01-01');
    const cleared = sealedData(item, 'k1', sshKeyFields({ ...defaults, expiresOn: '' }, item), NOW);
    expect(cleared).not.toHaveProperty('expiresOn');
    expect(cleared).toMatchObject({ future: { x: 1 } });
  });

  it('round-trip an expiresOn of another shape untouched', () => {
    const item = vaultItem('certificate', { name: 'VPN', certificate: 'pem', expiresOn: { later: 'version' } }, { id: 'k2' });
    const defaults = certificateDefaults(item);
    expect(defaults.expiresOn).toBe('');
    const saved = sealedData(item, 'k2', certificateFields(defaults, item) ?? {}, NOW);
    expect(saved['expiresOn']).toEqual({ later: 'version' });
  });

  it('write the date into a certificate', () => {
    const item = vaultItem('certificate', { name: 'VPN', certificate: 'pem' }, { id: 'k2' });
    const saved = sealedData(item, 'k2', certificateFields({ ...certificateDefaults(item), expiresOn: '2027-03-04' }, item) ?? {}, NOW);
    expect(saved['expiresOn']).toBe('2027-03-04');
  });
});
