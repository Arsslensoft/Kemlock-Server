// Key material for the ssh-key, pgp-key, certificate and contact items. The shapes are the
// Klavidor app's `VaultKey` and `Contact` JSON (kemlock-core models): halves are standard base64,
// an SSH key's private half is PKCS#8 DER and its public half SPKI DER, a PGP key's halves are the
// binary transferable keys. No function here logs or keeps what it is given.

export function toB64(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i += 0x8000) binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(binary);
}

export function fromB64(text: string): Uint8Array {
  const binary = atob(text.replace(/-/g, '+').replace(/_/g, '/'));
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) out[i] = binary.charCodeAt(i);
  return out;
}

const B64_BODY = /^[A-Za-z0-9+/]+={0,2}$/;

export interface PemBlock {
  label: string;
  /** The body, base64 with no whitespace, and no armor headers or checksum line. */
  body: string;
}

/** Every `-----BEGIN X-----` block of a text, with armor headers and the `=CRC` line dropped. */
export function pemBlocks(text: string): PemBlock[] {
  const blocks: PemBlock[] = [];
  const re = /-----BEGIN ([A-Z0-9 ]+)-----([\s\S]*?)-----END \1-----/g;
  for (const match of text.matchAll(re)) {
    const lines = (match[2] ?? '').split(/\r?\n/).map((line) => line.trim());
    // Armor headers (`Version: ...`) run up to the first blank line.
    const blank = lines.findIndex((line, index) => index > 0 && line === '');
    const first = lines.findIndex((line) => line !== '');
    const start = first !== -1 && blank > first && /^[A-Za-z-]+: /.test(lines[first] ?? '') ? blank : 0;
    const body = lines
      .slice(start)
      .filter((line) => line !== '' && !line.startsWith('='))
      .join('');
    blocks.push({ label: match[1] ?? '', body });
  }
  return blocks;
}

function validBody(body: string): boolean {
  if (body === '' || body.length % 4 !== 0 || !B64_BODY.test(body)) return false;
  try {
    atob(body);
    return true;
  } catch {
    return false;
  }
}

export interface PgpHalves {
  private?: string;
  public?: string;
}

/** The private and public halves of pasted armor; undefined when a block is not OpenPGP. */
export function pgpHalves(text: string): PgpHalves | undefined {
  const out: PgpHalves = {};
  for (const block of pemBlocks(text)) {
    if (!validBody(block.body)) return undefined;
    // An OpenPGP packet starts with a byte whose top bit is set.
    if ((fromB64(block.body)[0] ?? 0) < 0x80) return undefined;
    if (block.label === 'PGP PRIVATE KEY BLOCK' && out.private === undefined) out.private = block.body;
    else if (block.label === 'PGP PUBLIC KEY BLOCK' && out.public === undefined) out.public = block.body;
    else return undefined;
  }
  return out.private === undefined && out.public === undefined ? undefined : out;
}

export type SshAlgorithm = 'mldsa44-ed25519' | 'ml-dsa-87' | 'ml-dsa-65' | 'ed25519' | 'ecdsa-p256' | 'rsa';

export interface SshMaterial {
  algorithm: SshAlgorithm;
  bits?: number;
  /** PKCS#8 DER, base64. */
  private: string;
  /** SPKI DER, base64. */
  public: string;
}

const ED25519_OID = [0x06, 0x03, 0x2b, 0x65, 0x70];
const P256_OID = [0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const RSA_OID = [0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
const MLDSA44_ED25519_OID = [0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x27];
const MLDSA65_OID = [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12];
const MLDSA87_OID = [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13];
const SPKI_ED25519 = Uint8Array.from([0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00]);
const SPKI_P256 = Uint8Array.from([
  0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48,
  0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04,
]);

function contains(bytes: Uint8Array, needle: number[]): boolean {
  outer: for (let i = 0; i + needle.length <= Math.min(bytes.length, 64); i += 1) {
    for (let j = 0; j < needle.length; j += 1) if (bytes[i + j] !== needle[j]) continue outer;
    return true;
  }
  return false;
}

function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, part) => n + part.length, 0));
  let at = 0;
  for (const part of parts) {
    out.set(part, at);
    at += part.length;
  }
  return out;
}

/** The algorithm a PKCS#8 DER names; undefined for any other. */
export function sshAlgorithmOf(der: Uint8Array): SshAlgorithm | undefined {
  if (contains(der, MLDSA44_ED25519_OID)) return 'mldsa44-ed25519';
  if (contains(der, MLDSA87_OID)) return 'ml-dsa-87';
  if (contains(der, MLDSA65_OID)) return 'ml-dsa-65';
  if (contains(der, ED25519_OID)) return 'ed25519';
  if (contains(der, P256_OID)) return 'ecdsa-p256';
  if (contains(der, RSA_OID)) return 'rsa';
  return undefined;
}

/** A new Ed25519 key pair made by the browser (WebCrypto); rejects where it is not supported. */
export async function generateEd25519(): Promise<SshMaterial> {
  const pair = (await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify'])) as CryptoKeyPair;
  const pkcs8 = new Uint8Array(await crypto.subtle.exportKey('pkcs8', pair.privateKey));
  const spki = new Uint8Array(await crypto.subtle.exportKey('spki', pair.publicKey));
  return { algorithm: 'ed25519', private: toB64(pkcs8), public: toB64(spki) };
}

export type GeneratableSshAlgorithm =
  | 'mldsa44-ed25519'
  | 'ml-dsa-87'
  | 'ml-dsa-65'
  | 'ed25519'
  | 'ecdsa-p256'
  | 'rsa-3072'
  | 'rsa-4096';

/** The stored algorithm (and RSA modulus size) a generatable choice becomes, e.g. `rsa-4096` is `rsa` with 4096 bits. */
export function sshChoiceAlgorithm(choice: GeneratableSshAlgorithm): { algorithm: SshAlgorithm; bits?: number } {
  if (choice === 'rsa-3072') return { algorithm: 'rsa', bits: 3072 };
  if (choice === 'rsa-4096') return { algorithm: 'rsa', bits: 4096 };
  return { algorithm: choice };
}

async function exportPair(pair: CryptoKeyPair): Promise<{ private: string; public: string }> {
  const pkcs8 = new Uint8Array(await crypto.subtle.exportKey('pkcs8', pair.privateKey));
  const spki = new Uint8Array(await crypto.subtle.exportKey('spki', pair.publicKey));
  return { private: toB64(pkcs8), public: toB64(spki) };
}

/** A new classical ECDSA P-256 key pair made by the browser (WebCrypto). */
export async function generateEcdsaP256(): Promise<SshMaterial> {
  const pair = (await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify'])) as CryptoKeyPair;
  return { algorithm: 'ecdsa-p256', ...(await exportPair(pair)) };
}

/** A new classical RSA key pair (e = 65537) made by the browser (WebCrypto). */
export async function generateRsa(bits: 3072 | 4096): Promise<SshMaterial> {
  const pair = (await crypto.subtle.generateKey(
    { name: 'RSASSA-PKCS1-v1_5', modulusLength: bits, publicExponent: Uint8Array.of(1, 0, 1), hash: 'SHA-256' },
    true,
    ['sign', 'verify'],
  )) as CryptoKeyPair;
  return { algorithm: 'rsa', bits, ...(await exportPair(pair)) };
}

/** Generates a post-quantum, Ed25519, ECDSA P-256 or RSA SSH key pair in the browser. */
export async function generateSshKey(algorithm: GeneratableSshAlgorithm): Promise<SshMaterial> {
  if (algorithm === 'ed25519') return generateEd25519();
  if (algorithm === 'ecdsa-p256') return generateEcdsaP256();
  if (algorithm === 'rsa-3072') return generateRsa(3072);
  if (algorithm === 'rsa-4096') return generateRsa(4096);
  const { generatePqSshKey } = await import('./pqCrypto');
  return generatePqSshKey(algorithm);
}

/** Reads a pasted PKCS#8 private key (PEM, or bare base64); undefined when it is not one this reads. */
export async function readPastedSshKey(text: string): Promise<SshMaterial | undefined> {
  const blocks = pemBlocks(text);
  const only = blocks.length === 1 ? blocks[0] : undefined;
  const body = blocks.length === 0 ? text.replace(/\s+/g, '') : only?.label === 'PRIVATE KEY' ? only.body : '';
  if (!validBody(body)) return undefined;
  const der = fromB64(body);
  const algorithm = sshAlgorithmOf(der);
  if (!algorithm) return undefined;
  try {
    if (algorithm === 'mldsa44-ed25519' || algorithm === 'ml-dsa-87' || algorithm === 'ml-dsa-65') {
      const { ML_DSA_44, ML_DSA_65, ML_DSA_87, mlDsaKeygen } = await import('./pqCrypto');
      if (algorithm === 'mldsa44-ed25519') {
        if (der.length < 64) return undefined;
        const compositeSeed = der.slice(-64);
        const ml = mlDsaKeygen(ML_DSA_44, compositeSeed.subarray(0, 32));
        const edPkcs8 = concat(
          Uint8Array.from([0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20]),
          compositeSeed.subarray(32, 64),
        );
        const edKey = await crypto.subtle.importKey('pkcs8', edPkcs8 as Uint8Array<ArrayBuffer>, { name: 'Ed25519' }, true, ['sign']);
        const edJwk = await crypto.subtle.exportKey('jwk', edKey);
        if (!edJwk.x) return undefined;
        const pub = concat(ml.publicKey, fromB64(edJwk.x));
        const spki = concat(
          Uint8Array.from([0x30, 0x82, 0x05, 0x51, 0x30, 0x0a, ...MLDSA44_ED25519_OID, 0x03, 0x82, 0x05, 0x41, 0x00]),
          pub,
        );
        return { algorithm, private: toB64(der), public: toB64(spki) };
      }
      const params = algorithm === 'ml-dsa-87' ? ML_DSA_87 : ML_DSA_65;
      // PKCS#8 seed form (ends in 32-byte seed) or both form (seed OCTET STRING at offset 26/28)
      const seedIdx = der.findIndex((b, idx) => idx >= 18 && idx <= 32 && b === 0x04 && der[idx + 1] === 0x20);
      const seed =
        seedIdx !== -1
          ? der.subarray(seedIdx + 2, seedIdx + 34)
          : der.length >= 34 && der[der.length - 34] === 0x80 && der[der.length - 33] === 0x20
            ? der.subarray(der.length - 32)
            : undefined;
      if (!seed || seed.length !== 32) return undefined;
      const ml = mlDsaKeygen(params, seed);
      const pubLen = ml.publicKey.length;
      const bitLen = pubLen + 1;
      const seqLen = 13 + 4 + bitLen;
      const spki = concat(
        Uint8Array.from([
          0x30, 0x82, (seqLen >> 8) & 0xff, seqLen & 0xff,
          0x30, 0x0b, ...params.oid,
          0x03, 0x82, (bitLen >> 8) & 0xff, bitLen & 0xff, 0x00,
        ]),
        ml.publicKey,
      );
      return { algorithm, private: toB64(der), public: toB64(spki) };
    }
    if (algorithm === 'rsa') {
      const key = await crypto.subtle.importKey(
        'pkcs8',
        der as Uint8Array<ArrayBuffer>,
        { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
        true,
        ['sign'],
      );
      const jwk = await crypto.subtle.exportKey('jwk', key);
      if (!jwk.n || !jwk.e) return undefined;
      const pubKey = await crypto.subtle.importKey(
        'jwk',
        { kty: 'RSA', n: jwk.n, e: jwk.e },
        { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
        true,
        ['verify'],
      );
      const spki = new Uint8Array(await crypto.subtle.exportKey('spki', pubKey));
      const nBytes = fromB64(jwk.n);
      let first = 0;
      while (first < nBytes.length && nBytes[first] === 0) first += 1;
      const bits = first < nBytes.length ? (nBytes.length - first - 1) * 8 + (32 - Math.clz32(nBytes[first]!)) : 0;
      return { algorithm, ...(bits > 0 ? { bits } : {}), private: toB64(der), public: toB64(spki) };
    }
    const params = algorithm === 'ed25519' ? { name: 'Ed25519' } : { name: 'ECDSA', namedCurve: 'P-256' };
    const key = await crypto.subtle.importKey('pkcs8', der as Uint8Array<ArrayBuffer>, params, true, ['sign']);
    const jwk = await crypto.subtle.exportKey('jwk', key);
    if (!jwk.x) return undefined;
    const x = fromB64(jwk.x);
    let spki: Uint8Array;
    if (algorithm === 'ed25519') spki = concat(SPKI_ED25519, x);
    else {
      if (!jwk.y) return undefined;
      spki = concat(SPKI_P256, x, fromB64(jwk.y));
    }
    return { algorithm, private: toB64(der), public: toB64(spki) };
  } catch {
    return undefined;
  }
}

/** Bytes of the public key material of a v4 key of this algorithm, from `at`; undefined if unknown. */
export function publicLength(algo: number, b: Uint8Array, at: number): number | undefined {
  const mpi = (p: number) => 2 + Math.ceil((((b[p] ?? 0) << 8) | (b[p + 1] ?? 0)) / 8);
  switch (algo) {
    case 1:
    case 2:
    case 3:
      return mpi(at) + mpi(at + mpi(at));
    case 16:
      return mpi(at) + mpi(at + mpi(at)) + mpi(at + mpi(at) + mpi(at + mpi(at)));
    case 17: {
      let n = 0;
      for (let i = 0; i < 4; i += 1) n += mpi(at + n);
      return n;
    }
    case 18: {
      const oid = 1 + (b[at] ?? 0);
      const m = mpi(at + oid);
      return oid + m + 1 + (b[at + oid + m] ?? 0);
    }
    case 19:
    case 22: {
      const oid = 1 + (b[at] ?? 0);
      return oid + mpi(at + oid);
    }
    case 25:
    case 27:
      return 32;
    case 26:
      return 56;
    case 28:
      return 57;
    case 30:
      return 32 + 1952;
    case 31:
      return 57 + 2592;
    case 35:
      return 32 + 1184;
    case 36:
      return 56 + 1568;
    default:
      return undefined;
  }
}

/**
 * Whether the secret key packet that opens a binary transferable secret key (base64) is locked by
 * a passphrase: its S2K usage octet is not zero. undefined when the packet cannot be read.
 */
export function pgpSecretProtected(base64: string): boolean | undefined {
  try {
    const b = fromB64(base64);
    const head = b[0] ?? 0;
    let tag: number;
    let at: number;
    if ((head & 0x40) !== 0) {
      tag = head & 0x3f;
      const l = b[1] ?? 0;
      at = l < 192 ? 2 : l < 224 ? 3 : l === 255 ? 6 : 2;
    } else {
      tag = (head >> 2) & 0xf;
      at = 1 + [1, 2, 4][head & 3]!;
    }
    if (tag !== 5) return undefined;
    const version = b[at];
    if (version === 4) {
      const algo = b[at + 5] ?? 0;
      const n = publicLength(algo, b, at + 6);
      const usage = n === undefined ? undefined : b[at + 6 + n];
      return usage === undefined ? undefined : usage !== 0;
    }
    if (version === 6) {
      const n = ((b[at + 6] ?? 0) * 2 ** 24) + ((b[at + 7] ?? 0) << 16) + ((b[at + 8] ?? 0) << 8) + (b[at + 9] ?? 0);
      const usage = b[at + 10 + n];
      return usage === undefined ? undefined : usage !== 0;
    }
    return undefined;
  } catch {
    return undefined;
  }
}
