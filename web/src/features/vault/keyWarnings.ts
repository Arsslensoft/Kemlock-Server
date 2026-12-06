// Assessing weak or quantum-vulnerable algorithms, ciphers, hashes and key derivations across SSH
// keys, OpenPGP keys and X.509 certificates in the web vault.
import { expiresAtOfDate } from '@/features/reports/expiry';
import { fromB64, pemBlocks, publicLength } from './forms/keyMaterial';
import type { WebPgpKeyType } from './forms/pqCrypto';
import type { VaultItem } from './vault';

export type CryptoWarningSeverity = 'weak' | 'notPostQuantum';
export type CryptoWarningKind =
  | 'weakRsa'
  | 'legacyAlgorithm'
  | 'notPostQuantum'
  | 'pgpPartialPostQuantum'
  | 'weakCipher'
  | 'weakKdf'
  | 'weakHash';

export interface CryptoWarning {
  severity: CryptoWarningSeverity;
  kind: CryptoWarningKind;
  detail: string;
}

const MIN_STRONG_RSA_BITS = 3072;
const MIN_STRONG_S2K_BYTES = 1048576;

const PQ_SSH_ALGORITHMS = new Set(['mldsa44-ed25519', 'ml-dsa-87', 'ml-dsa-65', 'ml-kem-1024', 'ml-kem-768']);

export function displayKeyAlgorithm(algorithm: string, bits?: number): string {
  switch (algorithm) {
    case 'mldsa44-ed25519':
      return 'ML-DSA-44 + Ed25519';
    case 'ml-dsa-87':
      return 'ML-DSA-87';
    case 'ml-dsa-65':
      return 'ML-DSA-65';
    case 'ml-kem-1024':
      return 'ML-KEM-1024';
    case 'ml-kem-768':
      return 'ML-KEM-768';
    case 'ed25519':
      return 'Ed25519';
    case 'ecdsa-p256':
      return 'ECDSA P-256';
    case 'ecdsa-p384':
      return 'ECDSA P-384';
    case 'x25519':
      return 'X25519';
    case 'rsa':
      return bits ? `RSA ${bits}` : 'RSA';
    default:
      return algorithm;
  }
}

/** Warnings for an SSH or signing key given its stored algorithm name and optional RSA bit count. */
export function warningsForSshKey(algorithm: string, bits?: number): CryptoWarning[] {
  if (!algorithm || PQ_SSH_ALGORITHMS.has(algorithm)) return [];
  const label = displayKeyAlgorithm(algorithm, bits);
  if (algorithm === 'rsa' && bits !== undefined && bits > 0 && bits < MIN_STRONG_RSA_BITS) {
    return [{ severity: 'weak', kind: 'weakRsa', detail: label }];
  }
  if (algorithm.startsWith('dsa') || algorithm === 'ssh-dss') {
    return [{ severity: 'weak', kind: 'legacyAlgorithm', detail: label }];
  }
  return [{ severity: 'notPostQuantum', kind: 'notPostQuantum', detail: label }];
}

// ─── Minimal DER helpers for SPKI / X.509 inspection ─────────────────────────

interface Tlv {
  tag: number;
  value: Uint8Array;
}

function readDer(b: Uint8Array, at: number): { tlv: Tlv; next: number } | undefined {
  const tag = b[at];
  let length = b[at + 1];
  if (tag === undefined || length === undefined) return undefined;
  let start = at + 2;
  if (length & 0x80) {
    const n = length & 0x7f;
    if (n === 0 || n > 4) return undefined;
    length = 0;
    for (let k = 0; k < n; k += 1) length = length * 256 + (b[at + 2 + k] ?? 0);
    start = at + 2 + n;
  }
  if (start + length > b.length) return undefined;
  return { tlv: { tag, value: b.subarray(start, start + length) }, next: start + length };
}

function derChildren(value: Uint8Array): Tlv[] {
  const out: Tlv[] = [];
  let at = 0;
  while (at < value.length) {
    const r = readDer(value, at);
    if (!r) break;
    out.push(r.tlv);
    at = r.next;
  }
  return out;
}

function decodeOid(value: Uint8Array): string {
  const parts: number[] = [];
  let n = 0;
  for (const byte of value) {
    n = n * 128 + (byte & 0x7f);
    if ((byte & 0x80) === 0) {
      parts.push(n);
      n = 0;
    }
  }
  const first = parts.shift() ?? 0;
  return [first < 80 ? Math.floor(first / 40) : 2, first < 80 ? first % 40 : first - 80, ...parts].join('.');
}

function integerBitLength(bytes: Uint8Array): number {
  let i = 0;
  while (i < bytes.length && bytes[i] === 0) i += 1;
  if (i >= bytes.length) return 0;
  const first = bytes[i]!;
  return (bytes.length - i - 1) * 8 + (32 - Math.clz32(first));
}

const WEAK_SIG_OIDS: Record<string, string> = {
  '1.2.840.113549.1.1.2': 'MD2',
  '1.2.840.113549.1.1.4': 'MD5',
  '1.2.840.113549.1.1.5': 'SHA-1',
  '1.2.840.10045.4.1': 'SHA-1',
  '1.2.840.10040.4.3': 'SHA-1',
};

const PQ_CERT_OIDS = new Set([
  '2.16.840.1.101.3.4.3.17', // ML-DSA-44
  '2.16.840.1.101.3.4.3.18', // ML-DSA-65
  '2.16.840.1.101.3.4.3.19', // ML-DSA-87
  '1.3.6.1.5.5.7.6.39', // ML-DSA-44 + Ed25519
]);

const CLASSICAL_CERT_KEY_NAMES: Record<string, string> = {
  '1.3.101.112': 'Ed25519',
  '1.3.101.113': 'Ed448',
  '1.2.840.10045.3.1.7': 'ECDSA P-256',
  '1.3.132.0.34': 'ECDSA P-384',
  '1.3.132.0.35': 'ECDSA P-521',
};

/**
 * The UTC day (`yyyy-mm-dd`) a PEM certificate's validity ends, its `notAfter`; null when the text
 * holds no certificate this can read. `notAfter` is a UTCTime (two-digit year, 1950 to 2049) or a
 * GeneralizedTime, both in UTC (`Z`) as RFC 5280 requires.
 */
export function certificateEndDate(pem: string): string | null {
  try {
    const block = pemBlocks(pem).find(
      (b) => b.label === 'CERTIFICATE' || b.label === 'TRUSTED CERTIFICATE' || b.label === 'X509 CERTIFICATE',
    );
    if (!block) return null;
    const cert = readDer(fromB64(block.body), 0)?.tlv;
    const tbs = cert ? derChildren(cert.value)[0] : undefined;
    if (!tbs) return null;
    let fields = derChildren(tbs.value);
    if (fields[0]?.tag === 0xa0) fields = fields.slice(1);
    const validity = fields[3];
    const notAfter = validity ? derChildren(validity.value)[1] : undefined;
    if (!notAfter || (notAfter.tag !== 0x17 && notAfter.tag !== 0x18)) return null;
    const text = String.fromCharCode(...notAfter.value);
    const found = (notAfter.tag === 0x17 ? /^(\d{2})(\d{2})(\d{2})\d{4}(?:\d{2})?Z$/ : /^(\d{4})(\d{2})(\d{2})\d{4}(?:\d{2})?Z$/).exec(text);
    if (!found) return null;
    const year = notAfter.tag === 0x17 ? (Number(found[1]) >= 50 ? 1900 : 2000) + Number(found[1]) : Number(found[1]);
    const day = `${String(year).padStart(4, '0')}-${found[2]}-${found[3]}`;
    return expiresAtOfDate(day) === null ? null : day;
  } catch {
    return null;
  }
}

/** Warnings for an X.509 PEM certificate: weak signature hash, weak RSA/DSA key, or classical key. */
export function warningsForCertificatePem(pem: string): CryptoWarning[] {
  const out: CryptoWarning[] = [];
  const add = (w: CryptoWarning) => {
    if (!out.some((x) => x.kind === w.kind && x.detail === w.detail)) out.push(w);
  };
  try {
    const block = pemBlocks(pem).find(
      (b) => b.label === 'CERTIFICATE' || b.label === 'TRUSTED CERTIFICATE' || b.label === 'X509 CERTIFICATE',
    );
    if (!block) return out;
    const der = fromB64(block.body);
    const cert = readDer(der, 0)?.tlv;
    if (!cert) return out;
    const [tbs, sigAlg] = derChildren(cert.value);
    if (sigAlg) {
      const sigOidNode = derChildren(sigAlg.value)[0];
      const sigOid = sigOidNode ? decodeOid(sigOidNode.value) : '';
      const weakHash = WEAK_SIG_OIDS[sigOid];
      if (weakHash) add({ severity: 'weak', kind: 'weakHash', detail: weakHash });
    }
    if (!tbs) return out;
    let fields = derChildren(tbs.value);
    if (fields[0]?.tag === 0xa0) fields = fields.slice(1);
    const spki = fields[5];
    if (!spki) return out;
    const [algSeq, pubBits] = derChildren(spki.value);
    if (!algSeq || !pubBits) return out;
    const algNodes = derChildren(algSeq.value);
    const keyOid = algNodes[0] ? decodeOid(algNodes[0].value) : '';
    if (PQ_CERT_OIDS.has(keyOid) || keyOid.startsWith('2.16.840.1.101.3.4.3.')) return out;
    if (keyOid === '1.2.840.10040.4.1') {
      add({ severity: 'weak', kind: 'legacyAlgorithm', detail: 'DSA' });
      return out;
    }
    if (keyOid === '1.2.840.113549.1.1.1') {
      const rsaSeq = readDer(pubBits.value.subarray(1), 0)?.tlv;
      const nNode = rsaSeq ? derChildren(rsaSeq.value)[0] : undefined;
      const bits = nNode ? integerBitLength(nNode.value) : 0;
      const label = bits > 0 ? `RSA ${bits}` : 'RSA';
      if (bits > 0 && bits < MIN_STRONG_RSA_BITS) add({ severity: 'weak', kind: 'weakRsa', detail: label });
      else add({ severity: 'notPostQuantum', kind: 'notPostQuantum', detail: label });
      return out;
    }
    if (keyOid === '1.2.840.10045.2.1') {
      const curveOid = algNodes[1] ? decodeOid(algNodes[1].value) : '';
      add({
        severity: 'notPostQuantum',
        kind: 'notPostQuantum',
        detail: CLASSICAL_CERT_KEY_NAMES[curveOid] ?? 'ECDSA',
      });
      return out;
    }
    add({
      severity: 'notPostQuantum',
      kind: 'notPostQuantum',
      detail: CLASSICAL_CERT_KEY_NAMES[keyOid] ?? keyOid,
    });
  } catch {
    // Unreadable certificates produce no extra warnings.
  }
  return out;
}

// ─── OpenPGP Transferable Key Warnings ───────────────────────────────────────

const PGP_CIPHERS: Record<number, string> = {
  1: 'IDEA',
  2: '3DES',
  3: 'CAST5',
  4: 'Blowfish',
  7: 'AES-128',
  8: 'AES-192',
  9: 'AES-256',
  10: 'Twofish',
};

const PGP_HASHES: Record<number, string> = {
  1: 'MD5',
  2: 'SHA-1',
  3: 'RIPEMD-160',
};

const PGP_CLASSICAL_NAMES: Record<number, string> = {
  1: 'RSA',
  2: 'RSA',
  3: 'RSA',
  18: 'ECDH',
  19: 'ECDSA',
  22: 'Ed25519',
  25: 'X25519',
  26: 'X448',
  27: 'Ed25519',
  28: 'Ed448',
};

interface PgpPacket {
  tag: number;
  body: Uint8Array;
}

function readPgpPackets(b: Uint8Array): PgpPacket[] {
  const out: PgpPacket[] = [];
  let i = 0;
  while (i < b.length) {
    const head = b[i] ?? 0;
    if ((head & 0x80) === 0) break;
    let tag: number;
    let length: number;
    let at: number;
    if ((head & 0x40) !== 0) {
      tag = head & 0x3f;
      const l = b[i + 1] ?? 0;
      if (l < 192) {
        length = l;
        at = i + 2;
      } else if (l < 224) {
        length = ((l - 192) << 8) + (b[i + 2] ?? 0) + 192;
        at = i + 3;
      } else if (l === 255) {
        length = new DataView(b.buffer, b.byteOffset + i + 2, 4).getUint32(0);
        at = i + 6;
      } else break;
    } else {
      tag = (head >> 2) & 0xf;
      const size = [1, 2, 4][head & 3];
      if (size === undefined) break;
      length = 0;
      for (let k = 0; k < size; k += 1) length = length * 256 + (b[i + 1 + k] ?? 0);
      at = i + 1 + size;
    }
    if (at + length > b.length) break;
    out.push({ tag, body: b.subarray(at, at + length) });
    i = at + length;
  }
  return out;
}

function inspectPgpSecretS2k(body: Uint8Array, pubEnd: number, add: (w: CryptoWarning) => void): void {
  const version = body[0] ?? 0;
  const usage = body[pubEnd];
  if (usage === undefined || usage === 0) return;
  let at = pubEnd + 1;
  if (version !== 4) at += 1;
  if (usage !== 253 && usage !== 254 && usage !== 255) {
    add({ severity: 'weak', kind: 'weakCipher', detail: PGP_CIPHERS[usage] ?? `cipher ${usage}` });
    add({ severity: 'weak', kind: 'weakKdf', detail: 'MD5 S2K' });
    return;
  }
  const cipher = body[at++] ?? 0;
  if (usage === 253) at += 1;
  if (version === 6 && usage !== 255) at += 1;
  const s2kType = body[at] ?? 0;
  const s2kHash = body[at + 1] ?? 0;
  if (s2kType === 101) return; // GNU stub
  if (usage === 255) add({ severity: 'weak', kind: 'weakCipher', detail: 'CFB (16-bit checksum)' });
  if (cipher !== 9 && cipher !== 8) {
    add({ severity: 'weak', kind: 'weakCipher', detail: PGP_CIPHERS[cipher] ?? `cipher ${cipher}` });
  }
  if (s2kType === 0) add({ severity: 'weak', kind: 'weakKdf', detail: 'Simple S2K' });
  else if (s2kType === 1) add({ severity: 'weak', kind: 'weakKdf', detail: 'Salted S2K (uniterated)' });
  else if (s2kType === 3) {
    if (PGP_HASHES[s2kHash]) add({ severity: 'weak', kind: 'weakKdf', detail: `${PGP_HASHES[s2kHash]} S2K` });
    const coded = body[at + 10];
    if (coded !== undefined) {
      const hashedBytes = (16 + (coded & 15)) << ((coded >> 4) + 6);
      if (hashedBytes < MIN_STRONG_S2K_BYTES) add({ severity: 'weak', kind: 'weakKdf', detail: 'low-iteration S2K' });
    }
  }
}

/** What a key type will be flagged with, known before it is made: the form shows it on the radio cards. */
export function warningsForPgpKeyType(type: WebPgpKeyType): CryptoWarning[] {
  switch (type) {
    case 'pqGnupg':
      return [{ severity: 'notPostQuantum', kind: 'pgpPartialPostQuantum', detail: 'Ed25519' }];
    case 'ed25519':
      return [{ severity: 'notPostQuantum', kind: 'notPostQuantum', detail: 'Ed25519' }];
    case 'rsa4096':
      return [{ severity: 'notPostQuantum', kind: 'notPostQuantum', detail: 'RSA 4096' }];
    default:
      return [];
  }
}

/** Warnings for a binary OpenPGP transferable key (base64, public or secret). */
export function warningsForPgpBase64(base64: string): CryptoWarning[] {
  const out: CryptoWarning[] = [];
  if (!base64) return out;
  const add = (w: CryptoWarning) => {
    if (!out.some((x) => x.kind === w.kind && x.detail === w.detail)) out.push(w);
  };
  try {
    const packets = readPgpPackets(fromB64(base64));
    let primaryAlg = 0;
    let primaryBits: number | undefined;
    let pqSigns = false;
    let pqEncrypts = false;
    let hasSubkey = false;
    let hasWeakAsymmetric = false;

    for (const pkt of packets) {
      if (pkt.tag === 5 || pkt.tag === 6 || pkt.tag === 7 || pkt.tag === 14) {
        const b = pkt.body;
        const ver = b[0] ?? 0;
        const alg = b[5] ?? 0;
        const matAt = ver === 6 ? 10 : 6;
        const bits = alg === 1 || alg === 2 || alg === 3 || alg === 16 || alg === 17 ? ((b[matAt] ?? 0) << 8) | (b[matAt + 1] ?? 0) : undefined;
        const isPrimary = pkt.tag === 5 || pkt.tag === 6;
        if (isPrimary && primaryAlg === 0) {
          primaryAlg = alg;
          primaryBits = bits;
        }
        if (!isPrimary) hasSubkey = true;
        if (alg === 30 || alg === 31) pqSigns = true;
        if (alg === 35 || alg === 36 || alg === 8) pqEncrypts = true;

        if (alg === 17) {
          hasWeakAsymmetric = true;
          add({ severity: 'weak', kind: 'legacyAlgorithm', detail: bits ? `DSA ${bits}` : 'DSA' });
        } else if (alg === 16) {
          hasWeakAsymmetric = true;
          add({ severity: 'weak', kind: 'legacyAlgorithm', detail: bits ? `Elgamal ${bits}` : 'Elgamal' });
        } else if ((alg === 1 || alg === 2 || alg === 3) && bits !== undefined && bits > 0 && bits < MIN_STRONG_RSA_BITS) {
          hasWeakAsymmetric = true;
          add({ severity: 'weak', kind: 'weakRsa', detail: `RSA ${bits}` });
        }

        if (pkt.tag === 5 || pkt.tag === 7) {
          const pubLen =
            ver === 4
              ? publicLength(alg, b, 6)
              : ver === 5 || ver === 6
                ? new DataView(b.buffer, b.byteOffset + 6, 4).getUint32(0)
                : undefined;
          // A v5 key (GnuPG's Kyber subkey) counts its public material in 4 bytes, like v6.
          const pubEnd = pubLen === undefined ? undefined : ver === 4 ? 6 + pubLen : 10 + pubLen;
          if (pubEnd !== undefined) inspectPgpSecretS2k(b, pubEnd, add);
        }
      } else if (pkt.tag === 2) {
        const sigVer = pkt.body[0] ?? 0;
        const hashAlg = sigVer === 4 || sigVer === 6 ? (pkt.body[3] ?? 0) : 0;
        if (PGP_HASHES[hashAlg]) add({ severity: 'weak', kind: 'weakHash', detail: PGP_HASHES[hashAlg] });
      }
    }

    if (primaryAlg !== 0) {
      const primaryLabel =
        (primaryAlg === 1 || primaryAlg === 2 || primaryAlg === 3) && primaryBits
          ? `RSA ${primaryBits}`
          : (PGP_CLASSICAL_NAMES[primaryAlg] ?? `algorithm ${primaryAlg}`);
      const effectivePqEnc = hasSubkey ? pqEncrypts : pqSigns;
      if (!pqSigns && !effectivePqEnc) {
        if (!hasWeakAsymmetric) add({ severity: 'notPostQuantum', kind: 'notPostQuantum', detail: primaryLabel });
      } else if (!pqSigns || !effectivePqEnc) {
        add({ severity: 'notPostQuantum', kind: 'pgpPartialPostQuantum', detail: primaryLabel });
      }
    }
  } catch {
    // Unreadable packets produce no extra warnings.
  }
  return out;
}

function stringField(data: Record<string, unknown> | null, key: string): string {
  const value = data?.[key];
  return typeof value === 'string' ? value : '';
}

/** Cryptographic warnings for any key, certificate, or contact item in the vault. */
export function warningsForVaultKeyItem(item: VaultItem): CryptoWarning[] {
  switch (item.kind) {
    case 'ssh-key': {
      const alg = stringField(item.data, 'algorithm');
      const bits = typeof item.data?.['bits'] === 'number' ? item.data['bits'] : undefined;
      return warningsForSshKey(alg, bits);
    }
    case 'pgp-key': {
      const source = stringField(item.data, 'private') || stringField(item.data, 'public');
      return source ? warningsForPgpBase64(source) : [];
    }
    case 'certificate': {
      const pem = stringField(item.data, 'certificate');
      return pem ? warningsForCertificatePem(pem) : [];
    }
    case 'contact': {
      const pub = stringField(item.data, 'public');
      return pub ? warningsForPgpBase64(pub) : [];
    }
    default:
      return [];
  }
}
