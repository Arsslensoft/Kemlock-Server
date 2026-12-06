import { describe, expect, it } from 'vitest';
import { vaultItem } from '@/test/tools-fixtures';
import { expiresOnDefault, expiresOnFields, expiresOnShape } from './keyExpiry';
import { sshKeyDefaults, sshKeyFields } from './SshKeyForm';
import { certificateDefaults, certificateFields } from './CertificateForm';
import { certificateEndingAt } from './certFixture';
import { certificateEndDate } from '../keyWarnings';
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

describe('the end date of a certificate', () => {
  const NOW = new Date('2026-12-05T00:00:00Z');
  const key = { algorithm: 'ed25519' as const, private: 'p', public: 'q' };

  it('is read from notAfter, as a UTCTime or a GeneralizedTime', () => {
    expect(certificateEndDate(certificateEndingAt('270304235959Z'))).toBe('2027-03-04');
    expect(certificateEndDate(certificateEndingAt('490101000000Z'))).toBe('2049-01-01');
    expect(certificateEndDate(certificateEndingAt('500101000000Z'))).toBe('1950-01-01');
    expect(certificateEndDate(certificateEndingAt('20510102030405Z'))).toBe('2051-01-02');
  });

  it('is null for text that is no certificate, or whose date is not real', () => {
    expect(certificateEndDate('')).toBeNull();
    expect(certificateEndDate('-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----')).toBeNull();
    expect(certificateEndDate(certificateEndingAt('270230000000Z'))).toBeNull();
  });

  it('is the expiresOn a new certificate is saved with, whatever was typed', () => {
    const values = { ...certificateDefaults(), name: 'VPN', certificate: certificateEndingAt('270304235959Z'), expiresOn: '2030-01-01' };
    expect(certificateFields(values, undefined, key)).toMatchObject({ expiresOn: '2027-03-04' });
  });

  it('replaces the date an item has with the certificate\'s, and fills one it lacks', () => {
    const pem = certificateEndingAt('270304235959Z');
    const stale = vaultItem('certificate', { name: 'VPN', certificate: pem, expiresOn: '2030-01-01' }, { id: 'c1' });
    expect(certificateDefaults(stale).expiresOn).toBe('2027-03-04');
    expect(sealedData(stale, 'c1', certificateFields({ ...certificateDefaults(stale), expiresOn: '2031-01-01' }, stale) ?? {}, NOW)['expiresOn']).toBe('2027-03-04');
    const none = vaultItem('certificate', { name: 'VPN', certificate: pem }, { id: 'c2' });
    expect(sealedData(none, 'c2', certificateFields(certificateDefaults(none), none) ?? {}, NOW)['expiresOn']).toBe('2027-03-04');
  });

  it('keeps a date another client set when the certificate can not be read, and takes a typed one when there is none', () => {
    const set = vaultItem('certificate', { name: 'VPN', certificate: 'pem', expiresOn: '2027-03-04' }, { id: 'c3' });
    const kept = sealedData(set, 'c3', certificateFields({ ...certificateDefaults(set), expiresOn: '2031-01-01' }, set) ?? {}, NOW);
    expect(kept['expiresOn']).toBe('2027-03-04');
    const clearedTry = sealedData(set, 'c3', certificateFields({ ...certificateDefaults(set), expiresOn: '' }, set) ?? {}, NOW);
    expect(clearedTry['expiresOn']).toBe('2027-03-04');
    const none = vaultItem('certificate', { name: 'VPN', certificate: 'pem' }, { id: 'c4' });
    expect(sealedData(none, 'c4', certificateFields({ ...certificateDefaults(none), expiresOn: '2031-01-01' }, none) ?? {}, NOW)['expiresOn']).toBe('2031-01-01');
  });
});
