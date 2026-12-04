import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { renderWithIntl } from '@/test/render';
import { KindDetails } from '../details/KindDetails';
import { pgpInfo, sshInfo } from '../details/keyInfo';
import { warningsForCertificatePem, warningsForPgpBase64, warningsForSshKey } from '../keyWarnings';
import type { VaultItem } from '../vault';
import { PgpKeyForm, pgpKeyDefaults, pgpKeyFields } from './PgpKeyForm';
import { SshKeyForm, sshKeyDefaults } from './SshKeyForm';
import { generateSshKey, pgpSecretProtected, readPastedSshKey, toB64 } from './keyMaterial';
import { generatePqPgpKey } from './pqCrypto';

function item(kind: string, data: Record<string, unknown>): VaultItem {
  return { id: 'i1', owner: 'user:u1', kind, revision: 1, keyVersion: 1, data, sizes: { ciphertext: 0, itemKey: 0 } };
}

describe('post-quantum keys and warnings in web vault', () => {
  it('generates hybrid post-quantum ssh-mldsa44-ed25519, ssh-mldsa-87 and ssh-mldsa-65 keys and reads them back', async () => {
    for (const [alg, wire] of [
      ['mldsa44-ed25519', 'ssh-mldsa44-ed25519 '],
      ['ml-dsa-87', 'ssh-mldsa-87 '],
      ['ml-dsa-65', 'ssh-mldsa-65 '],
    ] as const) {
      const made = await generateSshKey(alg);
      expect(made.algorithm).toBe(alg);
      expect(warningsForSshKey(made.algorithm)).toEqual([]);
      const info = await sshInfo(made.algorithm, made.public);
      expect(info?.line.startsWith(wire)).toBe(true);
      expect(info?.fingerprint.startsWith('SHA256:')).toBe(true);
      const pem = `-----BEGIN PRIVATE KEY-----\n${made.private}\n-----END PRIVATE KEY-----`;
      const reparsed = await readPastedSshKey(pem);
      expect(reparsed).toEqual(made);
    }
  });

  it('generates RFC 9980 Category 5 (ML-DSA-87+Ed448 / ML-KEM-1024+X448) and Category 3 OpenPGP keys with zero warnings', async () => {
    const cat5 = await generatePqPgpKey({ name: 'Ada Lovelace', email: 'ada@example.org', type: 'pqCat5', expiresInYears: 2 });
    expect(pgpSecretProtected(cat5.private)).toBe(false);
    expect(warningsForPgpBase64(cat5.private)).toEqual([]);
    const info5 = await pgpInfo(cat5.public);
    expect(info5.algorithm).toBe('ML-DSA-87 + Ed448');
    expect(info5.userIds).toEqual(['Ada Lovelace <ada@example.org>']);
    expect(info5.subkeys).toBe(1);
    expect(info5.fingerprint?.replace(/\s/g, '')).toHaveLength(64);

    const cat3 = await generatePqPgpKey({ name: 'Grace Hopper', email: 'grace@example.org', type: 'pqStandard', expiresInYears: null });
    expect(warningsForPgpBase64(cat3.private)).toEqual([]);
    const info3 = await pgpInfo(cat3.public);
    expect(info3.algorithm).toBe('ML-DSA-65 + Ed25519');
    expect(info3.userIds).toEqual(['Grace Hopper <grace@example.org>']);
  });

  it('flags weak RSA, legacy DSA, weak PGP S2K/ciphers/hashes, classical keys, and SHA-1 certificates', () => {
    expect(warningsForSshKey('rsa', 2048)).toEqual([{ severity: 'weak', kind: 'weakRsa', detail: 'RSA 2048' }]);
    expect(warningsForSshKey('ed25519')).toEqual([{ severity: 'notPostQuantum', kind: 'notPostQuantum', detail: 'Ed25519' }]);

    // v4 RSA 1024 secret key encrypted with CAST5 (cipher 3) + Simple S2K (type 0) + SHA-1 self-sig
    const rsa1024Pub = [4, 0, 0, 0, 1, 1, 0x04, 0x00, ...new Array(128).fill(0xaa), 0, 17, 1, 0, 1];
    const secretBody = Uint8Array.from([...rsa1024Pub, 254, 3, 0, 2, 0]);
    const sigBody = Uint8Array.from([4, 0x13, 1, 2, 0, 0, 0, 0, 0, 0]);
    const pkt = (tag: number, body: Uint8Array) =>
      body.length < 192
        ? Uint8Array.from([0xc0 | tag, body.length, ...body])
        : Uint8Array.from([0xc0 | tag, 255, 0, 0, (body.length >> 8) & 0xff, body.length & 0xff, ...body]);
    const pgp = toB64(Uint8Array.from([...pkt(5, secretBody), ...pkt(2, sigBody)]));
    const pgpWarns = warningsForPgpBase64(pgp);
    expect(pgpWarns).toContainEqual({ severity: 'weak', kind: 'weakRsa', detail: 'RSA 1024' });
    expect(pgpWarns).toContainEqual({ severity: 'weak', kind: 'weakCipher', detail: 'CAST5' });
    expect(pgpWarns).toContainEqual({ severity: 'weak', kind: 'weakKdf', detail: 'Simple S2K' });
    expect(pgpWarns).toContainEqual({ severity: 'weak', kind: 'weakHash', detail: 'SHA-1' });

    // Minimal X.509 certificate signed with sha1WithRSAEncryption (1.2.840.113549.1.1.5) and Ed25519 SPKI
    const tlv = (tag: number, v: number[]) => [tag, v.length, ...v];
    const sha1RsaAlg = tlv(0x30, [0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x05, 0x05, 0x00]);
    const edSpki = tlv(0x30, [...tlv(0x30, [0x06, 0x03, 0x2b, 0x65, 0x70]), 0x03, 0x21, 0x00, ...new Array(32).fill(1)]);
    const emptySeq = tlv(0x30, []);
    const tbs = tlv(0x30, [0x02, 0x01, 0x01, ...sha1RsaAlg, ...emptySeq, ...emptySeq, ...emptySeq, ...edSpki]);
    const certDer = Uint8Array.from(tlv(0x30, [...tbs, ...sha1RsaAlg, 0x03, 0x01, 0x00]));
    const certPem = `-----BEGIN CERTIFICATE-----\n${toB64(certDer)}\n-----END CERTIFICATE-----`;
    const certWarns = warningsForCertificatePem(certPem);
    expect(certWarns).toContainEqual({ severity: 'weak', kind: 'weakHash', detail: 'SHA-1' });
    expect(certWarns).toContainEqual({ severity: 'notPostQuantum', kind: 'notPostQuantum', detail: 'Ed25519' });
  });

  it('generates a default hybrid PQ SSH key in SshKeyForm and warns when switching to Ed25519', async () => {
    const onSubmit = vi.fn();
    renderWithIntl(<SshKeyForm initial={sshKeyDefaults()} onSubmit={onSubmit} onCancel={vi.fn()} submitLabel="Save" />);
    expect(screen.queryByText(/Not quantum-resistant/)).not.toBeInTheDocument();

    const user = userEvent.setup({ delay: null });
    await user.click(screen.getByRole('radio', { name: /^Ed25519/ }));
    expect(await screen.findByText(/Not quantum-resistant \(Ed25519\)/)).toBeInTheDocument();

    await user.click(screen.getByRole('radio', { name: /ML-DSA-44 \+ Ed25519/ }));
    expect(screen.queryByText(/Not quantum-resistant/)).not.toBeInTheDocument();

    await user.type(screen.getByLabelText('Name'), 'Bastion');
    await user.click(screen.getByRole('button', { name: 'Generate key' }));
    expect(await screen.findByText(/A new ML-DSA-44 \+ Ed25519 key was made/)).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(onSubmit).toHaveBeenCalledOnce());
    expect(onSubmit.mock.calls[0]?.[1]?.algorithm).toBe('mldsa44-ed25519');
  });

  it('generates a Category 5 PQ OpenPGP key in PgpKeyForm and renders warnings in KindDetails for weak keys', async () => {
    const onSubmit = vi.fn();
    renderWithIntl(<PgpKeyForm initial={pgpKeyDefaults()} onSubmit={onSubmit} onCancel={vi.fn()} submitLabel="Save" />);
    const user = userEvent.setup({ delay: null });
    await user.type(screen.getByLabelText('Name'), 'Ada Lovelace');
    await user.type(screen.getByLabelText(/Email address/), 'ada@example.org');
    await user.click(screen.getByRole('button', { name: /Generate post-quantum PGP key/ }));
    expect(await screen.findByText(/A new post-quantum OpenPGP key was made/)).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(onSubmit).toHaveBeenCalledOnce());
    const saved = pgpKeyFields(onSubmit.mock.calls[0]![0]);
    expect(saved).toMatchObject({ kind: 'pgp', algorithm: 'pgp', origin: 'generated' });

    renderWithIntl(<KindDetails item={item('ssh-key', { algorithm: 'rsa', bits: 2048, private: 'AA==', public: 'AA==' })} />);
    expect(screen.getByText(/Weak key \(RSA 2048\)/)).toBeInTheDocument();
  });
});
