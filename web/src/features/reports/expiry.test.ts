import { describe, expect, it } from 'vitest';
import { cardExpiresAt, expiresAtOfDate, identityExpiry, keyExpiry, utcDateOf } from './expiry';

/** The last millisecond of a UTC day. */
const endOf = (year: number, month: number, day: number) => Date.UTC(year, month - 1, day + 1) - 1;

describe('utcDateOf', () => {
  it('is the UTC day that holds the instant', () => {
    expect(utcDateOf(endOf(2026, 12, 31))).toBe('2026-12-31');
    expect(utcDateOf(Date.UTC(2027, 0, 1))).toBe('2027-01-01');
  });
});

describe('expiresAtOfDate', () => {
  it('is the last millisecond of the UTC day', () => {
    expect(expiresAtOfDate('2026-12-31')).toBe(Date.UTC(2026, 11, 31, 23, 59, 59, 999));
    expect(expiresAtOfDate('2028-02-29')).toBe(Date.UTC(2028, 1, 29, 23, 59, 59, 999));
  });

  it('reads yyyy-mm-dd strictly and a real calendar day only', () => {
    for (const text of ['2026-02-29', '2026-13-01', '2026-00-10', '2026-04-31', '2026-1-5', '20261231', '2026-12-31T00:00:00Z', ' 2026-12-31', '26-12-31', '']) {
      expect(expiresAtOfDate(text), text).toBeNull();
    }
    for (const other of [null, undefined, 5, {}, ['2026-12-31']]) expect(expiresAtOfDate(other)).toBeNull();
  });
});

describe('cardExpiresAt', () => {
  it('is the end of the expMonth, UTC', () => {
    expect(cardExpiresAt({ expMonth: 2, expYear: 2027 })).toBe(endOf(2027, 2, 28));
    expect(cardExpiresAt({ expMonth: 12, expYear: 2026 })).toBe(Date.UTC(2026, 11, 31, 23, 59, 59, 999));
    expect(cardExpiresAt({ expMonth: 1, expYear: 2028 })).toBe(endOf(2028, 1, 31));
  });

  it('means December for a card with no month', () => {
    expect(cardExpiresAt({ expYear: 2027 })).toBe(endOf(2027, 12, 31));
    expect(cardExpiresAt({ expMonth: null, expYear: 2027 })).toBe(endOf(2027, 12, 31));
  });

  it('reads a year of one or two digits as 2000 plus it', () => {
    expect(cardExpiresAt({ expMonth: 5, expYear: 29 })).toBe(endOf(2029, 5, 31));
    expect(cardExpiresAt({ expMonth: 5, expYear: 0 })).toBe(endOf(2000, 5, 31));
    expect(cardExpiresAt({ expMonth: 5, expYear: 99 })).toBe(endOf(2099, 5, 31));
  });

  it('is none for a year or month that can not be read', () => {
    expect(cardExpiresAt({ expMonth: 5 })).toBeNull();
    expect(cardExpiresAt({ expMonth: 5, expYear: 100 })).toBeNull();
    expect(cardExpiresAt({ expMonth: 5, expYear: 999 })).toBeNull();
    expect(cardExpiresAt({ expMonth: 5, expYear: 10000 })).toBeNull();
    expect(cardExpiresAt({ expMonth: 5, expYear: -1 })).toBeNull();
    expect(cardExpiresAt({ expMonth: 5, expYear: '2027' })).toBeNull();
    expect(cardExpiresAt({ expMonth: 0, expYear: 2027 })).toBeNull();
    expect(cardExpiresAt({ expMonth: 13, expYear: 2027 })).toBeNull();
    expect(cardExpiresAt(null)).toBeNull();
  });
});

describe('identityExpiry', () => {
  const doc = (type: string, expiresOn?: unknown) => ({ id: type, type, number: '1', expiresOn });

  it('is none without a document that has a readable expiresOn', () => {
    expect(identityExpiry(null)).toBeNull();
    expect(identityExpiry({})).toBeNull();
    expect(identityExpiry({ documents: [] })).toBeNull();
    expect(identityExpiry({ documents: [doc('passport'), doc('idCard', 'soon'), doc('idCard', 7), 'x', null] })).toBeNull();
  });

  it('calls a passport a passport and any other document an identity', () => {
    expect(identityExpiry({ documents: [doc('passport', '2030-01-01')] })).toEqual({ type: 'passport', expiresAt: endOf(2030, 1, 1) });
    expect(identityExpiry({ documents: [doc('driversLicence', '2030-01-01')] })).toEqual({ type: 'identity', expiresAt: endOf(2030, 1, 1) });
    expect(identityExpiry({ documents: [doc('some later type', '2030-01-01')] })).toEqual({ type: 'identity', expiresAt: endOf(2030, 1, 1) });
  });

  it('drops a document that a later one of the same type replaces', () => {
    const result = identityExpiry({ documents: [doc('passport', '2026-03-01'), doc('passport', '2031-03-01')] });
    expect(result).toEqual({ type: 'passport', expiresAt: endOf(2031, 3, 1) });
  });

  it('uses the document whose alert window opens first', () => {
    // An ID card (183 days) ending 2027-06-01 opens before a passport (274 days) ending 2028-01-01.
    const result = identityExpiry({ documents: [doc('passport', '2028-01-01'), doc('idCard', '2027-06-01')] });
    expect(result).toEqual({ type: 'identity', expiresAt: endOf(2027, 6, 1) });
    // A passport ending 2027-06-01 opens 91 days earlier than an ID card ending the same day.
    const passport = identityExpiry({ documents: [doc('idCard', '2027-06-01'), doc('passport', '2027-06-01')] });
    expect(passport).toEqual({ type: 'passport', expiresAt: endOf(2027, 6, 1) });
  });

  it('keeps the earlier document of a tie, and two that end the same day are neither replaced', () => {
    const result = identityExpiry({ documents: [doc('idCard', '2027-06-01'), doc('taxNumber', '2027-06-01')] });
    expect(result?.type).toBe('identity');
    expect(identityExpiry({ documents: [doc('passport', '2027-06-01'), doc('passport', '2027-06-01')] })?.type).toBe('passport');
  });

  it('reads a document with no type as other', () => {
    expect(identityExpiry({ documents: [{ id: 'x', number: '1', expiresOn: '2030-01-01' }] })).toEqual({ type: 'identity', expiresAt: endOf(2030, 1, 1) });
  });
});

describe('keyExpiry', () => {
  it('dates an SSH key and a certificate by their expiresOn', () => {
    expect(keyExpiry('ssh-key', { expiresOn: '2027-03-04' })).toEqual({ type: 'sshKey', expiresAt: endOf(2027, 3, 4) });
    expect(keyExpiry('certificate', { expiresOn: '2027-03-04' })).toEqual({ type: 'sshKey', expiresAt: endOf(2027, 3, 4) });
  });

  it('dates a key of the server kind `key` (any other key) the same way', () => {
    expect(keyExpiry('key', { expiresOn: '2027-03-04' })).toEqual({ type: 'sshKey', expiresAt: endOf(2027, 3, 4) });
    expect(keyExpiry('key', { expiresOn: 'next year' })).toBeNull();
    expect(keyExpiry('key', {})).toBeNull();
  });

  it('has no expiry for a key with none, or with a value that is not a date string', () => {
    expect(keyExpiry('ssh-key', {})).toBeNull();
    expect(keyExpiry('ssh-key', { expiresOn: 20270304 })).toBeNull();
    expect(keyExpiry('certificate', { expiresOn: 'next year' })).toBeNull();
    expect(keyExpiry('ssh-key', null)).toBeNull();
  });

  it('reads a PGP key from the expiresAt or expires date of its body, as the 60-day check always has', () => {
    expect(keyExpiry('pgp-key', { expiresAt: '2027-01-05T10:00:00Z' })).toEqual({ type: 'pgpKey', expiresAt: Date.UTC(2027, 0, 5, 10) });
    expect(keyExpiry('pgp-key', { expires: '2027-01-05T10:00:00Z' })).toEqual({ type: 'pgpKey', expiresAt: Date.UTC(2027, 0, 5, 10) });
    // A date with no time is valid through the end of that UTC day.
    expect(keyExpiry('pgp-key', { expiresAt: '2027-01-05' })).toEqual({ type: 'pgpKey', expiresAt: endOf(2027, 1, 5) });
  });

  it('reads a date and time with an offset, and refuses one that names no zone', () => {
    expect(keyExpiry('pgp-key', { expiresAt: '2027-01-05T10:00:00+02:00' })).toEqual({ type: 'pgpKey', expiresAt: Date.UTC(2027, 0, 5, 8) });
    expect(keyExpiry('pgp-key', { expiresAt: '2027-01-05T10:00Z' })).toEqual({ type: 'pgpKey', expiresAt: Date.UTC(2027, 0, 5, 10) });
    expect(keyExpiry('pgp-key', { expiresAt: '2027-01-05T10:00:00' })).toBeNull();
    expect(keyExpiry('pgp-key', { expiresAt: '2027-01-05 10:00:00' })).toBeNull();
    expect(keyExpiry('pgp-key', { expiresAt: 'Jan 5, 2027' })).toBeNull();
    expect(keyExpiry('pgp-key', { expiresAt: '2027-13-45T10:00:00Z' })).toBeNull();
  });

  it('has no expiry for a PGP key whose date can not be read, and ignores expiresOn on it', () => {
    expect(keyExpiry('pgp-key', { expiresAt: 'never' })).toBeNull();
    expect(keyExpiry('pgp-key', { expiresAt: 1798761599 })).toBeNull();
    expect(keyExpiry('pgp-key', { expiresOn: '2027-03-04' })).toBeNull();
  });

  it('is none for another kind', () => {
    expect(keyExpiry('login', { expiresOn: '2027-03-04' })).toBeNull();
  });
});
