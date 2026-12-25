import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { renderWithIntl } from '@/test/render';
import { KindDetails } from '../details/KindDetails';
import { pgpInfo, sshInfo } from '../details/keyInfo';
import { warningsForCertificatePem, warningsForPgpBase64, warningsForPgpKeyType, warningsForSshKey } from '../keyWarnings';
import type { VaultItem } from '../vault';
import { PgpKeyForm, pgpKeyDefaults, pgpKeyFields } from './PgpKeyForm';
import { SshKeyForm, sshKeyDefaults } from './SshKeyForm';
import { fromB64, generateSshKey, pgpSecretProtected, readPastedSshKey, toB64 } from './keyMaterial';
import { generatePqPgpKey } from './pqCrypto';

// ---- OpenPGP v4 key checks: parse what the generator wrote and verify its self-signatures with WebCrypto ----

const cat = (...parts: ArrayLike<number>[]): Uint8Array<ArrayBuffer> => Uint8Array.from(parts.flatMap((p) => Array.from(p)));
const be32 = (v: number): number[] => [(v >>> 24) & 0xff, (v >>> 16) & 0xff, (v >>> 8) & 0xff, v & 0xff];
const hexOf = (b: Uint8Array): string => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
const digestOf = async (name: 'SHA-1' | 'SHA-512', data: Uint8Array): Promise<Uint8Array> => new Uint8Array(await crypto.subtle.digest(name, cat(data)));
const b64url = (b: Uint8Array): string => btoa(String.fromCharCode(...b)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const bigOf = (b: Uint8Array): bigint => b.reduce((n, x) => (n << 8n) | BigInt(x), 0n);
const padTo = (b: Uint8Array, n: number): Uint8Array => cat(new Uint8Array(n - b.length), b);

/** The packets of a key written in the old header format, as GnuPG writes them. */
function oldPackets(b: Uint8Array): { tag: number; body: Uint8Array }[] {
  const out: { tag: number; body: Uint8Array }[] = [];
  let i = 0;
  while (i < b.length) {
    const head = b[i]!;
    expect(head & 0xc0).toBe(0x80);
    const size = [1, 2, 4][head & 3]!;
    let length = 0;
    for (let k = 0; k < size; k += 1) length = length * 256 + b[i + 1 + k]!;
    out.push({ tag: (head >> 2) & 0xf, body: b.subarray(i + 1 + size, i + 1 + size + length) });
    i += 1 + size + length;
  }
  return out;
}

const mpiAt = (b: Uint8Array, at: number): { value: Uint8Array; next: number } => {
  const bytes = Math.ceil(((b[at]! << 8) | b[at + 1]!) / 8);
  return { value: b.subarray(at + 2, at + 2 + bytes), next: at + 2 + bytes };
};

const hashedKeyOf = (body: Uint8Array): Uint8Array =>
  body[0] === 4 ? cat([0x99, body.length >> 8, body.length & 0xff], body) : cat([0x9a], be32(body.length), body);

/** Ed25519 and X25519 public keys of a raw secret, through WebCrypto's JWK export. */
async function publicOf(kind: 'Ed25519' | 'X25519', secret: Uint8Array): Promise<Uint8Array> {
  const oid = kind === 'Ed25519' ? [0x70] : [0x6e];
  const der = cat([0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65], oid, [0x04, 0x22, 0x04, 0x20], secret);
  const key = await crypto.subtle.importKey('pkcs8', der, { name: kind }, true, kind === 'Ed25519' ? ['sign'] : ['deriveBits']);
  const jwk = await crypto.subtle.exportKey('jwk', key);
  return Uint8Array.from(atob(jwk.x!.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));
}

/**
 * Checks a generated v4 key: the packet layout, the user ID certification and the subkey binding
 * (rebuilt from the packets and verified against the primary key), the issuer subpackets, and the
 * unprotected secret packets with their checksums and the secrets that belong to the public keys.
 */
async function expectV4Key(made: { private: string; public: string }, type: 'ed25519' | 'rsa4096' | 'pqGnupg', uid: string) {
  const pub = oldPackets(fromB64(made.public));
  expect(pub.map((p) => p.tag)).toEqual([6, 13, 2, 14, 2]);
  const [primary, uidPacket, cert, sub, bind] = pub as [(typeof pub)[0], (typeof pub)[0], (typeof pub)[0], (typeof pub)[0], (typeof pub)[0]];
  expect(new TextDecoder().decode(uidPacket.body)).toBe(uid);
  expect(primary.body[0]).toBe(4);
  expect(sub.body[0]).toBe(type === 'pqGnupg' ? 5 : 4);
  expect(sub.body[5]).toBe(type === 'rsa4096' ? 1 : type === 'ed25519' ? 18 : 8);
  const alg = primary.body[5]!;
  expect(alg).toBe(type === 'rsa4096' ? 1 : 22);
  const fingerprint = await digestOf('SHA-1', hashedKeyOf(primary.body));

  // The key that verifies the signatures.
  let verify: (signature: Uint8Array, data: Uint8Array, digest: Uint8Array) => Promise<boolean>;
  if (alg === 22) {
    const point = mpiAt(primary.body, 7 + primary.body[6]!).value;
    expect(point[0]).toBe(0x40);
    const key = await crypto.subtle.importKey('raw', cat(point.subarray(1)), { name: 'Ed25519' }, false, ['verify']);
    verify = async (signature, _data, digest) => {
      const r = mpiAt(signature, 0);
      const s = mpiAt(signature, r.next);
      return crypto.subtle.verify({ name: 'Ed25519' }, key, cat(padTo(r.value, 32), padTo(s.value, 32)), cat(digest));
    };
  } else {
    const n = mpiAt(primary.body, 6);
    const e = mpiAt(primary.body, n.next);
    expect((n.value.length - 1) * 8 + (32 - Math.clz32(n.value[0]!))).toBe(4096);
    const key = await crypto.subtle.importKey(
      'jwk',
      { kty: 'RSA', n: b64url(n.value), e: b64url(e.value), alg: 'RS512', ext: true },
      { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-512' },
      false,
      ['verify'],
    );
    verify = async (signature, data) =>
      crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, cat(padTo(mpiAt(signature, 0).value, 512)), cat(data));
  }

  const check = async (signature: Uint8Array, covered: Uint8Array, sigType: number, flags: number) => {
    expect([signature[0], signature[1], signature[2], signature[3]]).toEqual([4, sigType, alg, 10]);
    const hashedLength = (signature[4]! << 8) | signature[5]!;
    const hashedPart = signature.subarray(0, 6 + hashedLength);
    const unhashedLength = (signature[6 + hashedLength]! << 8) | signature[7 + hashedLength]!;
    const unhashed = signature.subarray(8 + hashedLength, 8 + hashedLength + unhashedLength);
    // Issuer fingerprint first in the hashed area, the key ID alone in the unhashed one.
    expect(hexOf(hashedPart.subarray(6, 6 + 23))).toBe(`162104${hexOf(fingerprint)}`);
    expect(hexOf(unhashed)).toBe(`0910${hexOf(fingerprint.subarray(12))}`);
    // Then the creation time, and the key flags.
    expect(hexOf(hashedPart.subarray(29, 35))).toMatch(/^0502[0-9a-f]{8}$/);
    expect(hexOf(hashedPart)).toContain(`021b${hexOf(Uint8Array.of(flags))}`);
    const at = 8 + hashedLength + unhashedLength;
    const data = cat(covered, hashedPart, [4, 0xff], be32(hashedPart.length));
    const digest = await digestOf('SHA-512', data);
    expect(hexOf(signature.subarray(at, at + 2))).toBe(hexOf(digest.subarray(0, 2)));
    expect(await verify(signature.subarray(at + 2), data, digest)).toBe(true);
  };
  await check(cert.body, cat(hashedKeyOf(primary.body), [0xb4], be32(uidPacket.body.length), uidPacket.body), 0x13, 0x03);
  await check(bind.body, cat(hashedKeyOf(primary.body), hashedKeyOf(sub.body)), 0x18, 0x0c);

  // The secret key: the same public packets, unprotected, with checksums.
  const sec = oldPackets(fromB64(made.private));
  expect(sec.map((p) => p.tag)).toEqual([5, 13, 2, 7, 2]);
  expect(sec[2]!.body).toEqual(cert.body);
  expect(sec[4]!.body).toEqual(bind.body);
  const primarySecret = sec[0]!.body;
  expect(primarySecret.subarray(0, primary.body.length)).toEqual(primary.body);
  expect(primarySecret[primary.body.length]).toBe(0);
  const primaryMaterial = primarySecret.subarray(primary.body.length + 1, primarySecret.length - 2);
  const sum = (b: Uint8Array) => b.reduce((n, x) => (n + x) & 0xffff, 0);
  expect(sum(primaryMaterial)).toBe((primarySecret[primarySecret.length - 2]! << 8) | primarySecret[primarySecret.length - 1]!);
  const subSecret = sec[3]!.body;
  expect(subSecret.subarray(0, sub.body.length)).toEqual(sub.body);

  if (type === 'rsa4096') {
    const n = bigOf(mpiAt(primary.body, 6).value);
    const d = mpiAt(primaryMaterial, 0);
    const p = mpiAt(primaryMaterial, d.next);
    const q = mpiAt(primaryMaterial, p.next);
    const u = mpiAt(primaryMaterial, q.next);
    expect(bigOf(p.value) < bigOf(q.value)).toBe(true);
    expect(bigOf(p.value) * bigOf(q.value)).toBe(n);
    expect((bigOf(u.value) * bigOf(p.value)) % bigOf(q.value)).toBe(1n);
    expect(u.next).toBe(primaryMaterial.length);
    // The subkey has its own RSA key with the same layout.
    const subN = mpiAt(sub.body, 6);
    expect(subN.value.length).toBe(512);
    expect(bigOf(subN.value)).not.toBe(n);
    const subMaterial = subSecret.subarray(sub.body.length + 1, subSecret.length - 2);
    expect(sum(subMaterial)).toBe((subSecret[subSecret.length - 2]! << 8) | subSecret[subSecret.length - 1]!);
    return;
  }

  // Ed25519: the seed in the secret MPI is the one behind the public key.
  const seed = padTo(mpiAt(primaryMaterial, 0).value, 32);
  const point = mpiAt(primary.body, 7 + primary.body[6]!).value;
  expect(hexOf(await publicOf('Ed25519', seed))).toBe(hexOf(point.subarray(1)));

  const oidLength = sub.body[6]!;
  if (type === 'ed25519') {
    const subMaterial = subSecret.subarray(sub.body.length + 1, subSecret.length - 2);
    expect(sum(subMaterial)).toBe((subSecret[subSecret.length - 2]! << 8) | subSecret[subSecret.length - 1]!);
    expect(hexOf(sub.body.subarray(7, 7 + oidLength))).toBe('2b060104019755010501');
    const subPoint = mpiAt(sub.body, 7 + oidLength);
    expect(hexOf(sub.body.subarray(subPoint.next))).toBe('03010807'); // KDF: SHA-256, AES-128
    // The secret is big-endian, the clamped scalar reversed: reverse it back and it gives the public point.
    const scalar = padTo(mpiAt(subMaterial, 0).value, 32).slice().reverse();
    expect(scalar[0]! & 7).toBe(0);
    expect(scalar[31]! & 0xc0).toBe(0x40);
    expect(hexOf(await publicOf('X25519', scalar))).toBe(hexOf(subPoint.value.subarray(1)));
    return;
  }

  // pqGnupg: a v5 Kyber-768 + X25519 subkey with the secret as gpg-agent keeps it.
  expect(sub.body[5]).toBe(8);
  const materialLength = (sub.body[6]! << 24) | (sub.body[7]! << 16) | (sub.body[8]! << 8) | sub.body[9]!;
  expect(sub.body.length).toBe(10 + materialLength);
  expect(hexOf(sub.body.subarray(10, 14))).toBe('032b656e'); // OID 1.3.101.110
  const x = mpiAt(sub.body, 14);
  expect(x.value.length).toBe(33);
  const kyberLength = (sub.body[x.next]! << 24) | (sub.body[x.next + 1]! << 16) | (sub.body[x.next + 2]! << 8) | sub.body[x.next + 3]!;
  expect(kyberLength).toBe(1184);
  expect(sub.body.length).toBe(x.next + 4 + 1184);
  // Usage 255, the count of S2K fields, no cipher, GNU mode 1003, then the agent key with its length.
  const tail = subSecret.subarray(sub.body.length);
  expect(hexOf(tail.subarray(0, 9))).toBe('ff07006500474e5503');
  const agentLength = (tail[9]! << 24) | (tail[10]! << 16) | (tail[11]! << 8) | tail[12]!;
  expect(tail.length).toBe(13 + agentLength);
  const agent = Array.from(tail.subarray(13), (c) => String.fromCharCode(c)).join('');
  expect(agent.startsWith('(13:composite-key(11:private-key(3:ecc(5:curve10:Curve25519)(5:flags9:djb-tweak)(1:q33:')).toBe(true);
  expect(agent).toContain('(8:kyber768(1:p1184:');
  expect(agent).toContain('(1:s2400:');
  expect(agent).toContain('(4:seed64:');
  // The ECC half's d is the reversed clamped scalar of the public point.
  const dAt = agent.indexOf('(1:d32:') + '(1:d32:'.length;
  const scalar = tail.subarray(13 + dAt, 13 + dAt + 32).slice().reverse();
  expect(hexOf(await publicOf('X25519', scalar))).toBe(hexOf(x.value.subarray(1)));
}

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

  it('generates classical ECDSA P-256 and RSA SSH keys, reads them back, and flags them as not post-quantum', async () => {
    for (const [choice, algorithm, bits, wire, label] of [
      ['ecdsa-p256', 'ecdsa-p256', undefined, 'ecdsa-sha2-nistp256 ', 'ECDSA P-256'],
      ['rsa-3072', 'rsa', 3072, 'ssh-rsa ', 'RSA 3072'],
      ['rsa-4096', 'rsa', 4096, 'ssh-rsa ', 'RSA 4096'],
    ] as const) {
      const made = await generateSshKey(choice);
      expect(made.algorithm).toBe(algorithm);
      expect(made.bits).toBe(bits);
      expect(warningsForSshKey(made.algorithm, made.bits)).toEqual([{ severity: 'notPostQuantum', kind: 'notPostQuantum', detail: label }]);
      const info = await sshInfo(made.algorithm, made.public);
      expect(info?.line.startsWith(wire)).toBe(true);
      expect(info?.fingerprint.startsWith('SHA256:')).toBe(true);
      const pem = `-----BEGIN PRIVATE KEY-----\n${made.private}\n-----END PRIVATE KEY-----`;
      expect(await readPastedSshKey(pem)).toEqual(made);
    }
  }, 60_000);

  it('generates RFC 9580 Category 5 (ML-DSA-87+Ed448 / ML-KEM-1024+X448) and Category 3 OpenPGP keys with zero warnings', async () => {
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
    expect(await screen.findByText(/Not quantum-safe \(Ed25519\)/)).toBeInTheDocument();

    await user.click(screen.getByRole('radio', { name: /ML-DSA-44 \+ Ed25519/ }));
    expect(screen.queryByText(/Not quantum-resistant/)).not.toBeInTheDocument();

    await user.type(screen.getByLabelText('Name'), 'Bastion');
    await user.click(screen.getByRole('button', { name: 'Generate key' }));
    expect(await screen.findByText(/A new ML-DSA-44 \+ Ed25519 key was made/)).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(onSubmit).toHaveBeenCalledOnce());
    expect(onSubmit.mock.calls[0]?.[1]?.algorithm).toBe('mldsa44-ed25519');
  });

  it('shows the not-post-quantum notice as soon as a classical SSH radio card is picked, and names RSA 4096 once generated', async () => {
    const onSubmit = vi.fn();
    renderWithIntl(<SshKeyForm initial={sshKeyDefaults()} onSubmit={onSubmit} onCancel={vi.fn()} submitLabel="Save" />);
    const user = userEvent.setup({ delay: null });
    await user.click(screen.getByRole('radio', { name: /^ECDSA P-256/ }));
    expect(await screen.findByText(/Not quantum-safe \(ECDSA P-256\)/)).toBeInTheDocument();
    await user.click(screen.getByRole('radio', { name: /^RSA 3072/ }));
    expect(await screen.findByText(/Not quantum-safe \(RSA 3072\)/)).toBeInTheDocument();
    await user.click(screen.getByRole('radio', { name: /^RSA 4096/ }));
    expect(await screen.findByText(/Not quantum-safe \(RSA 4096\)/)).toBeInTheDocument();

    await user.type(screen.getByLabelText('Name'), 'Legacy host');
    await user.click(screen.getByRole('button', { name: 'Generate key' }));
    expect(await screen.findByText(/A new RSA 4096 key was made/, undefined, { timeout: 30_000 })).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(onSubmit).toHaveBeenCalledOnce());
    expect(onSubmit.mock.calls[0]?.[1]).toMatchObject({ algorithm: 'rsa', bits: 4096 });
  }, 60_000);

  it('generates a Category 5 PQ OpenPGP key in PgpKeyForm and renders warnings in KindDetails for weak keys', async () => {
    const onSubmit = vi.fn();
    renderWithIntl(<PgpKeyForm initial={pgpKeyDefaults()} onSubmit={onSubmit} onCancel={vi.fn()} submitLabel="Save" />);
    const user = userEvent.setup({ delay: null });
    await user.type(screen.getByLabelText('Name'), 'Ada Lovelace');
    await user.type(screen.getByLabelText(/Email address/), 'ada@example.org');
    expect(screen.queryByText(/Not quantum-resistant|Only partly ready/)).not.toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Generate PGP key' }));
    expect(await screen.findByText(/A new OpenPGP key was made in this browser: ready for quantum computers \(ML-DSA-87 \+ Ed448\)/)).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(onSubmit).toHaveBeenCalledOnce());
    const saved = pgpKeyFields(onSubmit.mock.calls[0]![0]);
    expect(saved).toMatchObject({ kind: 'pgp', algorithm: 'pgp', origin: 'generated' });

    renderWithIntl(<KindDetails item={item('ssh-key', { algorithm: 'rsa', bits: 2048, private: 'AA==', public: 'AA==' })} />);
    expect(screen.getByText(/Weak key \(RSA 2048\)/)).toBeInTheDocument();
  });

  it('generates v4 Ed25519 + Curve25519 and RSA 4096 OpenPGP keys whose self-signatures verify, flagged as not post-quantum', async () => {
    for (const [type, algorithm, label] of [
      ['ed25519', 'ed25519', 'Ed25519'],
      ['rsa4096', 'RSA', 'RSA 4096'],
    ] as const) {
      const made = await generatePqPgpKey({ name: 'Ada Lovelace', email: 'ada@example.org', type, expiresInYears: 2 });
      await expectV4Key(made, type, 'Ada Lovelace <ada@example.org>');
      expect(pgpSecretProtected(made.private)).toBe(false);
      const expected = [{ severity: 'notPostQuantum', kind: 'notPostQuantum', detail: label }];
      expect(warningsForPgpBase64(made.private)).toEqual(expected);
      expect(warningsForPgpBase64(made.public)).toEqual(expected);
      expect(warningsForPgpKeyType(type)).toEqual(expected);
      for (const half of [made.private, made.public]) {
        const info = await pgpInfo(half);
        expect(info.algorithm).toBe(algorithm);
        expect(info.userIds).toEqual(['Ada Lovelace <ada@example.org>']);
        expect(info.subkeys).toBe(1);
        // A v4 fingerprint is SHA-1: 40 hex digits.
        expect(info.fingerprint?.replace(/\s/g, '')).toMatch(/^[0-9A-F]{40}$/);
      }
      expect((await pgpInfo(made.private)).fingerprint).toBe((await pgpInfo(made.public)).fingerprint);
    }
  }, 120_000);

  it('generates a GnuPG 2.5 key: Ed25519 primary, v5 Kyber-768 + X25519 subkey in the agent form, partly post-quantum', async () => {
    const made = await generatePqPgpKey({ name: 'Grace Hopper', email: 'grace@example.org', type: 'pqGnupg', expiresInYears: null });
    await expectV4Key(made, 'pqGnupg', 'Grace Hopper <grace@example.org>');
    expect(pgpSecretProtected(made.private)).toBe(false);
    const expected = [{ severity: 'notPostQuantum', kind: 'pgpPartialPostQuantum', detail: 'Ed25519' }];
    expect(warningsForPgpBase64(made.private)).toEqual(expected);
    expect(warningsForPgpBase64(made.public)).toEqual(expected);
    expect(warningsForPgpKeyType('pqGnupg')).toEqual(expected);
    const info = await pgpInfo(made.private);
    expect(info.algorithm).toBe('ed25519');
    expect(info.userIds).toEqual(['Grace Hopper <grace@example.org>']);
    expect(info.subkeys).toBe(1);
    expect(info.fingerprint?.replace(/\s/g, '')).toMatch(/^[0-9A-F]{40}$/);
  });

  it('keeps the post-quantum PGP types free of warnings and on v6 (64-hex SHA-256 fingerprints)', async () => {
    expect(warningsForPgpKeyType('pqCat5')).toEqual([]);
    expect(warningsForPgpKeyType('pqStandard')).toEqual([]);
    const made = await generatePqPgpKey({ name: 'Ada', email: 'ada@example.org', type: 'pqStandard', expiresInYears: 2 });
    expect(pgpSecretProtected(made.private)).toBe(false);
    expect(warningsForPgpBase64(made.private)).toEqual([]);
    const info = await pgpInfo(made.private);
    expect(info.subkeys).toBe(1);
    expect(info.fingerprint?.replace(/\s/g, '')).toHaveLength(64);
  });

  it('warns in PgpKeyForm as soon as a classical or partly post-quantum card is picked, and names the type once generated', async () => {
    const onSubmit = vi.fn();
    renderWithIntl(<PgpKeyForm initial={pgpKeyDefaults()} onSubmit={onSubmit} onCancel={vi.fn()} submitLabel="Save" />);
    const user = userEvent.setup({ delay: null });
    expect(screen.queryByText(/Not quantum-resistant|Only partly ready/)).not.toBeInTheDocument();
    await user.click(screen.getByRole('radio', { name: /^Ready for quantum computers, for GnuPG 2\.5/ }));
    expect(await screen.findByText(/Only partly ready for quantum computers.*Ed25519/)).toBeInTheDocument();
    await user.click(screen.getByRole('radio', { name: /^RSA 4096/ }));
    expect(await screen.findByText(/Not quantum-safe \(RSA 4096\)/)).toBeInTheDocument();
    await user.click(screen.getByRole('radio', { name: /^Ed25519 \+ Curve25519/ }));
    expect(await screen.findByText(/Not quantum-safe \(Ed25519\)/)).toBeInTheDocument();
    expect(screen.queryByText(/RSA 4096\)/)).not.toBeInTheDocument();
    await user.click(screen.getByRole('radio', { name: /^Ready for quantum computers, strongest/ }));
    expect(screen.queryByText(/Not quantum-resistant|Only partly ready/)).not.toBeInTheDocument();

    await user.click(screen.getByRole('radio', { name: /^Ed25519 \+ Curve25519/ }));
    await user.type(screen.getByLabelText('Name'), 'Legacy host');
    await user.type(screen.getByLabelText(/Email address/), 'ops@example.org');
    await user.click(screen.getByRole('button', { name: 'Generate PGP key' }));
    expect(await screen.findByText(/A new OpenPGP key was made in this browser: Ed25519/)).toBeInTheDocument();
    expect(screen.getByText(/Not quantum-safe \(Ed25519\)/)).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(onSubmit).toHaveBeenCalledOnce());
    expect(onSubmit.mock.calls[0]![0].pgpType).toBe('ed25519');
  });
});
