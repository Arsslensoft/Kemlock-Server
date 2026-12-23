// An SSH private key as an export gives it (OpenSSH, PKCS#8 or PKCS#1) as the halves the vault and
// the apps hold: PKCS#8 DER and SPKI DER, both base64 (kemlock-core `VaultKey`). A key that is
// locked with its own passphrase, or of a kind the vault doesn't make facts for, gives undefined,
// and the caller keeps its text.
import { type SshMaterial, fromB64, pemBlocks, readPastedSshKey, toB64 } from '@/features/vault/forms/keyMaterial';
import type { ImportBatch } from './contract';

const MAGIC = 'openssh-key-v1\0';

class Reader {
  private at = 0;
  constructor(private readonly bytes: Uint8Array) {}

  uint32(): number {
    const part = this.take(4);
    return new DataView(part.buffer, part.byteOffset, 4).getUint32(0);
  }

  take(length: number): Uint8Array {
    if (length > this.bytes.length - this.at) throw new Error('short key');
    const part = this.bytes.subarray(this.at, this.at + length);
    this.at += length;
    return part;
  }

  string(): Uint8Array {
    return this.take(this.uint32());
  }

  text(): string {
    return new TextDecoder().decode(this.string());
  }
}

function url(bytes: Uint8Array): string {
  return toB64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/** An mpint's magnitude: the bytes without the leading zeros. */
function magnitude(bytes: Uint8Array): Uint8Array {
  let start = 0;
  while (start < bytes.length && bytes[start] === 0) start += 1;
  return bytes.subarray(start);
}

function bigint(bytes: Uint8Array): bigint {
  let value = 0n;
  for (const byte of bytes) value = (value << 8n) | BigInt(byte);
  return value;
}

function bytesOf(value: bigint): Uint8Array {
  const out: number[] = [];
  for (let rest = value; rest > 0n; rest >>= 8n) out.unshift(Number(rest & 0xffn));
  return Uint8Array.from(out);
}

async function pkcs8Of(jwk: JsonWebKey, algorithm: AlgorithmIdentifier | RsaHashedImportParams | EcKeyImportParams): Promise<string> {
  const key = await crypto.subtle.importKey('jwk', jwk, algorithm, true, ['sign']);
  return toB64(new Uint8Array(await crypto.subtle.exportKey('pkcs8', key)));
}

/** The PKCS#8 (base64) of an unencrypted `openssh-key-v1` body; undefined for any other. */
export async function opensshToPkcs8(body: Uint8Array): Promise<string | undefined> {
  if (new TextDecoder().decode(body.subarray(0, MAGIC.length)) !== MAGIC) return undefined;
  const outer = new Reader(body.subarray(MAGIC.length));
  const cipher = outer.text();
  outer.string(); // kdf name
  outer.string(); // kdf options
  if (cipher !== 'none' || outer.uint32() !== 1) return undefined;
  outer.string(); // public key
  const inner = new Reader(outer.string());
  if (inner.uint32() !== inner.uint32()) return undefined;
  const type = inner.text();
  if (type === 'ssh-ed25519') {
    const pub = inner.string();
    const priv = inner.string();
    if (pub.length !== 32 || priv.length !== 64) return undefined;
    return pkcs8Of({ kty: 'OKP', crv: 'Ed25519', x: url(pub), d: url(priv.subarray(0, 32)) }, { name: 'Ed25519' });
  }
  if (type === 'ecdsa-sha2-nistp256') {
    inner.string(); // curve
    const point = inner.string();
    const scalar = magnitude(inner.string());
    if (point.length !== 65 || point[0] !== 4 || scalar.length > 32) return undefined;
    const d = new Uint8Array(32);
    d.set(scalar, 32 - scalar.length);
    return pkcs8Of(
      { kty: 'EC', crv: 'P-256', x: url(point.subarray(1, 33)), y: url(point.subarray(33)), d: url(d) },
      { name: 'ECDSA', namedCurve: 'P-256' },
    );
  }
  if (type === 'ssh-rsa') {
    const [n, e, d, qi, p, q] = [0, 1, 2, 3, 4, 5].map(() => magnitude(inner.string()));
    if (!n || !e || !d || !qi || !p || !q || p.length === 0 || q.length === 0) return undefined;
    const dp = bytesOf(bigint(d) % (bigint(p) - 1n));
    const dq = bytesOf(bigint(d) % (bigint(q) - 1n));
    return pkcs8Of(
      { kty: 'RSA', n: url(n), e: url(e), d: url(d), p: url(p), q: url(q), dp: url(dp), dq: url(dq), qi: url(qi) },
      { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
    );
  }
  return undefined;
}

function der(tag: number, ...parts: Uint8Array[]): Uint8Array {
  const length = parts.reduce((sum, part) => sum + part.length, 0);
  const size = length < 128 ? [length] : length < 256 ? [0x81, length] : [0x82, length >> 8, length & 0xff];
  const out = new Uint8Array(1 + size.length + length);
  out.set([tag, ...size]);
  let at = 1 + size.length;
  for (const part of parts) {
    out.set(part, at);
    at += part.length;
  }
  return out;
}

/** A PKCS#1 RSA private key wrapped as PKCS#8 (base64). */
function pkcs1ToPkcs8(pkcs1: Uint8Array): string | undefined {
  if (pkcs1.length === 0 || pkcs1.length > 0xff00) return undefined;
  const version = Uint8Array.of(0x02, 0x01, 0x00);
  const algorithm = Uint8Array.of(0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00);
  return toB64(der(0x30, version, algorithm, der(0x04, pkcs1)));
}

/** The halves of an exported private key; undefined when this can't read it. */
export async function readImportedSshKey(text: string): Promise<SshMaterial | undefined> {
  try {
    const block = pemBlocks(text)[0];
    if (block?.label === 'OPENSSH PRIVATE KEY') {
      const pkcs8 = await opensshToPkcs8(fromB64(block.body));
      return pkcs8 ? await readPastedSshKey(pkcs8) : undefined;
    }
    if (block?.label === 'RSA PRIVATE KEY') {
      // An encrypted one has headers, which leave a body that isn't a key: nothing is read.
      const pkcs8 = pkcs1ToPkcs8(fromB64(block.body));
      return pkcs8 ? await readPastedSshKey(pkcs8) : undefined;
    }
    return await readPastedSshKey(text);
  } catch {
    return undefined;
  }
}

/** The halves of each SSH key of a batch, in the batch's order. */
export function readSshKeys(batch: ImportBatch): Promise<Array<SshMaterial | undefined>> {
  return Promise.all(batch.ssh_keys.map((key) => readImportedSshKey(key.private_key)));
}
