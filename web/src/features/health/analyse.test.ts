import { describe, expect, it } from 'vitest';
import { vaultItem } from '@/test/tools-fixtures';
import { analyse, countByKind, issueId } from './analyse';

const NOW = new Date('2026-11-21T12:00:00Z');

describe('analyse', () => {
  it('warns about a key that expires within 60 days, and one that has expired', () => {
    const soon = vaultItem('pgp-key', { name: 'Sam work', expiresAt: '2026-12-12T00:00:00Z' });
    const far = vaultItem('pgp-key', { name: 'Far', expiresAt: '2030-01-01T00:00:00Z' });
    const past = vaultItem('pgp-key', { name: 'Old', expiresAt: '2026-11-01T00:00:00Z' });
    const issues = analyse([soon, far, past], NOW);
    const expiring = issues.filter((i) => i.kind === 'expiring');
    expect(expiring.map((i) => i.title).sort()).toEqual(['Old', 'Sam work']);
    expect(expiring.find((i) => i.title === 'Sam work')?.detail).toEqual({
      id: 'health.expiring.detail',
      values: { date: '2026-12-12', days: 21 },
    });
    expect(expiring.find((i) => i.title === 'Old')?.detail.id).toBe('health.expired.detail');
  });

  it('gives an issue the same id on every run, so "dealt with" sticks', () => {
    expect(issueId('weakCrypto', ['b', 'a'])).toBe(issueId('weakCrypto', ['a', 'b']));
    expect(issueId('weakCrypto', ['a'])).not.toBe(issueId('expiring', ['a']));
  });

  it('flags weak keys as weakCrypto and classical keys as notPostQuantum while accepting PQ keys', () => {
    const rsaWeak = vaultItem('ssh-key', { name: 'Old Bastion', algorithm: 'rsa', bits: 2048 });
    const edClassical = vaultItem('ssh-key', { name: 'Laptop Ed25519', algorithm: 'ed25519' });
    const pqSsh = vaultItem('ssh-key', { name: 'Prod PQ SSH', algorithm: 'mldsa44-ed25519' });
    const issues = analyse([rsaWeak, edClassical, pqSsh], NOW);

    expect(issues.find((i) => i.kind === 'weakCrypto')).toMatchObject({
      title: 'Old Bastion',
      severity: 'bad',
      itemIds: [rsaWeak.id],
      detail: { id: 'health.weakCrypto.detail', values: { detail: 'RSA 2048' } },
    });
    expect(issues.find((i) => i.kind === 'notPostQuantum')).toMatchObject({
      title: 'Laptop Ed25519',
      severity: 'warn',
      itemIds: [edClassical.id],
      detail: { id: 'health.notPostQuantum.detail', values: { detail: 'Ed25519' } },
    });
    expect(issues.some((i) => i.itemIds.includes(pqSsh.id))).toBe(false);
    expect(countByKind(issues)).toMatchObject({ weakCrypto: 1, notPostQuantum: 1 });
  });
});
