// Post-quantum key generation for the web vault (SSH and OpenPGP RFC 9580), with zero external
// dependencies: SHA-3 / SHAKE (FIPS 202), ML-KEM-768 / ML-KEM-1024 (FIPS 203), ML-DSA-44 /
// ML-DSA-65 / ML-DSA-87 (FIPS 204), and X448 / Ed448 (RFC 7748 / RFC 8032). Loaded dynamically by
// the vault forms so the sign-in bundle stays untouched.
import { toB64 } from './keyMaterial';

const randomBytes = (n: number): Uint8Array => crypto.getRandomValues(new Uint8Array(n));

function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((sum, p) => sum + p.length, 0));
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
}

const be32 = (v: number): Uint8Array => Uint8Array.of((v >>> 24) & 0xff, (v >>> 16) & 0xff, (v >>> 8) & 0xff, v & 0xff);
const mod = (a: number, q: number): number => ((a % q) + q) % q;

// ─── FIPS 202: SHA-3 & SHAKE over Keccak-f[1600] ─────────────────────────────

const MASK64 = 0xffffffffffffffffn;
const ROTATIONS = [1n, 3n, 6n, 10n, 15n, 21n, 28n, 36n, 45n, 55n, 2n, 14n, 27n, 41n, 56n, 8n, 25n, 43n, 62n, 18n, 39n, 61n, 20n, 44n];
const PI_LANES = [10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1];
const RC = [
  0x0000000000000001n, 0x0000000000008082n, 0x800000000000808an, 0x8000000080008000n,
  0x000000000000808bn, 0x0000000080000001n, 0x8000000080008081n, 0x8000000000008009n,
  0x000000000000008an, 0x0000000000000088n, 0x0000000080008009n, 0x000000008000000an,
  0x000000008000808bn, 0x800000000000008bn, 0x8000000000008089n, 0x8000000000008003n,
  0x8000000000008002n, 0x8000000000000080n, 0x000000000000800an, 0x800000008000000an,
  0x8000000080008081n, 0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n,
];
const rotl64 = (x: bigint, n: bigint): bigint => ((x << n) | ((x & MASK64) >> (64n - n))) & MASK64;

function permute(a: BigUint64Array, c: BigUint64Array): void {
  for (let round = 0; round < 24; round += 1) {
    for (let x = 0; x < 5; x += 1) c[x] = a[x]! ^ a[x + 5]! ^ a[x + 10]! ^ a[x + 15]! ^ a[x + 20]!;
    for (let x = 0; x < 5; x += 1) {
      const d = c[(x + 4) % 5]! ^ rotl64(c[(x + 1) % 5]!, 1n);
      for (let y = 0; y < 25; y += 5) a[y + x] = a[y + x]! ^ d;
    }
    let t = a[1]!;
    for (let i = 0; i < 24; i += 1) {
      const j = PI_LANES[i]!;
      const next = a[j]!;
      a[j] = rotl64(t, ROTATIONS[i]!);
      t = next;
    }
    for (let y = 0; y < 25; y += 5) {
      const a0 = a[y]!, a1 = a[y + 1]!, a2 = a[y + 2]!, a3 = a[y + 3]!, a4 = a[y + 4]!;
      a[y] = a0 ^ (~a1 & a2);
      a[y + 1] = a1 ^ (~a2 & a3);
      a[y + 2] = a2 ^ (~a3 & a4);
      a[y + 3] = a3 ^ (~a4 & a0);
      a[y + 4] = a4 ^ (~a0 & a1);
    }
    a[0] = a[0]! ^ RC[round]!;
  }
}

class Keccak {
  private readonly state = new BigUint64Array(25);
  private readonly scratch = new BigUint64Array(5);
  private pos = 0;
  private squeezing = false;

  constructor(
    readonly rate: number,
    private readonly padding: number,
  ) {}

  update(data: Uint8Array): this {
    for (let i = 0; i < data.length; i += 1) {
      this.state[this.pos >> 3] = this.state[this.pos >> 3]! ^ (BigInt(data[i]!) << BigInt((this.pos & 7) << 3));
      this.pos += 1;
      if (this.pos === this.rate) {
        permute(this.state, this.scratch);
        this.pos = 0;
      }
    }
    return this;
  }

  squeezeInto(out: Uint8Array): void {
    if (!this.squeezing) {
      this.state[this.pos >> 3] = this.state[this.pos >> 3]! ^ (BigInt(this.padding) << BigInt((this.pos & 7) << 3));
      const last = this.rate - 1;
      this.state[last >> 3] = this.state[last >> 3]! ^ (0x80n << BigInt((last & 7) << 3));
      permute(this.state, this.scratch);
      this.squeezing = true;
      this.pos = 0;
    }
    for (let i = 0; i < out.length; i += 1) {
      if (this.pos === this.rate) {
        permute(this.state, this.scratch);
        this.pos = 0;
      }
      out[i] = Number((this.state[this.pos >> 3]! >> BigInt((this.pos & 7) << 3)) & 0xffn);
      this.pos += 1;
    }
  }

  squeeze(length: number): Uint8Array {
    const out = new Uint8Array(length);
    this.squeezeInto(out);
    return out;
  }
}

export const sha3_256 = (data: Uint8Array): Uint8Array => new Keccak(136, 0x06).update(data).squeeze(32);
export const sha3_512 = (data: Uint8Array): Uint8Array => new Keccak(72, 0x06).update(data).squeeze(64);
export const shake256 = (data: Uint8Array, len: number): Uint8Array => new Keccak(136, 0x1f).update(data).squeeze(len);

// ─── FIPS 203: ML-KEM-768 & ML-KEM-1024 Key Generation ───────────────────────

const KEM_Q = 3329;
const KEM_POLY_BYTES = 384;

function bitRev7(i: number): number {
  let r = 0;
  for (let b = 0; b < 7; b += 1) r |= ((i >> b) & 1) << (6 - b);
  return r;
}

function powMod(base: number, exp: number, q: number): number {
  let res = 1;
  let b = mod(base, q);
  for (let e = exp; e > 0; e >>= 1) {
    if (e & 1) res = (res * b) % q;
    b = (b * b) % q;
  }
  return res;
}

const KEM_ZETAS = Uint16Array.from({ length: 128 }, (_, i) => powMod(17, bitRev7(i), KEM_Q));
const KEM_GAMMAS = Uint16Array.from({ length: 128 }, (_, i) => powMod(17, 2 * bitRev7(i) + 1, KEM_Q));

function kemNtt(f: Uint16Array): Uint16Array {
  let i = 1;
  for (let len = 128; len >= 2; len >>= 1) {
    for (let start = 0; start < 256; start += 2 * len) {
      const zeta = KEM_ZETAS[i++]!;
      for (let j = start; j < start + len; j += 1) {
        const t = (zeta * f[j + len]!) % KEM_Q;
        const fj = f[j]!;
        f[j + len] = mod(fj - t, KEM_Q);
        f[j] = (fj + t) % KEM_Q;
      }
    }
  }
  return f;
}

function kemMulNtts(f: Uint16Array, g: Uint16Array): Uint16Array {
  const h = new Uint16Array(256);
  for (let i = 0; i < 128; i += 1) {
    const a0 = f[2 * i]!, a1 = f[2 * i + 1]!, b0 = g[2 * i]!, b1 = g[2 * i + 1]!;
    h[2 * i] = (a0 * b0 + (((a1 * b1) % KEM_Q) * KEM_GAMMAS[i]!)) % KEM_Q;
    h[2 * i + 1] = (a0 * b1 + a1 * b0) % KEM_Q;
  }
  return h;
}

function kemSampleNtt(rho: Uint8Array, x: number, y: number): Uint16Array {
  const xof = new Keccak(168, 0x1f).update(rho).update(Uint8Array.of(x, y));
  const block = new Uint8Array(168);
  const a = new Uint16Array(256);
  let j = 0;
  while (j < 256) {
    xof.squeezeInto(block);
    for (let i = 0; j < 256 && i + 3 <= block.length; i += 3) {
      const d1 = block[i]! | ((block[i + 1]! & 0x0f) << 8);
      const d2 = (block[i + 1]! >> 4) | (block[i + 2]! << 4);
      if (d1 < KEM_Q) a[j++] = d1;
      if (j < 256 && d2 < KEM_Q) a[j++] = d2;
    }
  }
  return a;
}

function kemSampleCbd2(bytes: Uint8Array): Uint16Array {
  const f = new Uint16Array(256);
  let bit = 0;
  for (let i = 0; i < 256; i += 1) {
    let x = 0;
    let y = 0;
    for (let j = 0; j < 2; j += 1, bit += 1) x += (bytes[bit >> 3]! >> (bit & 7)) & 1;
    for (let j = 0; j < 2; j += 1, bit += 1) y += (bytes[bit >> 3]! >> (bit & 7)) & 1;
    f[i] = mod(x - y, KEM_Q);
  }
  return f;
}

function kemByteEncode12(poly: Uint16Array, out: Uint8Array, offset: number): void {
  for (let i = 0; i < 128; i += 1) {
    const a = poly[2 * i]!;
    const b = poly[2 * i + 1]!;
    out[offset + 3 * i] = a & 0xff;
    out[offset + 3 * i + 1] = (a >> 8) | ((b & 0x0f) << 4);
    out[offset + 3 * i + 2] = b >> 4;
  }
}

export function mlKemKeygen(k: 3 | 4, seed = randomBytes(64)): { publicKey: Uint8Array; seed: Uint8Array; secretKey: Uint8Array } {
  const d = seed.subarray(0, 32);
  const g = sha3_512(concat(d, Uint8Array.of(k)));
  const rho = g.subarray(0, 32);
  const sigma = g.subarray(32, 64);
  const prf = (b: number) => shake256(concat(sigma, Uint8Array.of(b)), 128);
  const sHat = Array.from({ length: k }, (_, i) => kemNtt(kemSampleCbd2(prf(i))));
  const publicKey = new Uint8Array(KEM_POLY_BYTES * k + 32);
  const pkeSecret = new Uint8Array(KEM_POLY_BYTES * k);
  sHat.forEach((poly, i) => kemByteEncode12(poly, pkeSecret, i * KEM_POLY_BYTES));
  for (let i = 0; i < k; i += 1) {
    const t = kemNtt(kemSampleCbd2(prf(k + i)));
    for (let j = 0; j < k; j += 1) {
      const prod = kemMulNtts(kemSampleNtt(rho, j, i), sHat[j]!);
      for (let m = 0; m < 256; m += 1) t[m] = (t[m]! + prod[m]!) % KEM_Q;
    }
    kemByteEncode12(t, publicKey, i * KEM_POLY_BYTES);
  }
  publicKey.set(rho, KEM_POLY_BYTES * k);
  // FIPS 203's expanded decapsulation key: dkPKE, ek, H(ek), z (gpg-agent keeps it).
  const secretKey = concat(pkeSecret, publicKey, sha3_256(publicKey), seed.subarray(32, 64));
  return { publicKey, seed, secretKey };
}

// ─── FIPS 204: ML-DSA-44, ML-DSA-65 & ML-DSA-87 ──────────────────────────────

const DSA_Q = 8380417;
const DSA_D = 13;
const DSA_F = 8347681;

interface DsaParams {
  k: number;
  l: number;
  eta: 2 | 4;
  etaBits: number;
  tau: number;
  gamma1: number;
  zBits: number;
  gamma2: number;
  w1Bits: number;
  omega: number;
  cTildeLength: number;
  oid: Uint8Array;
}

export const ML_DSA_44: DsaParams = {
  k: 4, l: 4, eta: 2, etaBits: 3, tau: 39, gamma1: 1 << 17, zBits: 18,
  gamma2: (DSA_Q - 1) / 88, w1Bits: 6, omega: 80, cTildeLength: 32,
  oid: Uint8Array.from([0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11]),
};
export const ML_DSA_65: DsaParams = {
  k: 6, l: 5, eta: 4, etaBits: 4, tau: 49, gamma1: 1 << 19, zBits: 20,
  gamma2: (DSA_Q - 1) / 32, w1Bits: 4, omega: 55, cTildeLength: 48,
  oid: Uint8Array.from([0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12]),
};
export const ML_DSA_87: DsaParams = {
  k: 8, l: 7, eta: 2, etaBits: 3, tau: 60, gamma1: 1 << 19, zBits: 20,
  gamma2: (DSA_Q - 1) / 32, w1Bits: 4, omega: 75, cTildeLength: 64,
  oid: Uint8Array.from([0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13]),
};

function bitRev8(i: number): number {
  let r = 0;
  for (let b = 0; b < 8; b += 1) r |= ((i >> b) & 1) << (7 - b);
  return r;
}

const DSA_ZETAS = Int32Array.from({ length: 256 }, (_, m) => powMod(1753, bitRev8(m), DSA_Q));
const dsaCentred = (r: number): number => (r > (DSA_Q - 1) / 2 ? r - DSA_Q : r);

function dsaNtt(w: Int32Array): Int32Array {
  let m = 0;
  for (let len = 128; len >= 1; len >>= 1) {
    for (let start = 0; start < 256; start += 2 * len) {
      const z = DSA_ZETAS[++m]!;
      for (let j = start; j < start + len; j += 1) {
        const t = (z * w[j + len]!) % DSA_Q;
        w[j + len] = mod(w[j]! - t, DSA_Q);
        w[j] = mod(w[j]! + t, DSA_Q);
      }
    }
  }
  return w;
}

function dsaInvNtt(w: Int32Array): Int32Array {
  let m = 256;
  for (let len = 1; len < 256; len <<= 1) {
    for (let start = 0; start < 256; start += 2 * len) {
      const z = DSA_Q - DSA_ZETAS[--m]!;
      for (let j = start; j < start + len; j += 1) {
        const t = w[j]!;
        w[j] = mod(t + w[j + len]!, DSA_Q);
        w[j + len] = mod(z * mod(t - w[j + len]!, DSA_Q), DSA_Q);
      }
    }
  }
  for (let j = 0; j < 256; j += 1) w[j] = mod(DSA_F * w[j]!, DSA_Q);
  return w;
}

function dsaPointwise(a: Int32Array, b: Int32Array): Int32Array {
  const out = new Int32Array(256);
  for (let j = 0; j < 256; j += 1) out[j] = mod(a[j]! * b[j]!, DSA_Q);
  return out;
}

function dsaRowTimes(row: Int32Array[], vHat: Int32Array[]): Int32Array {
  const sum = new Int32Array(256);
  for (let s = 0; s < row.length; s += 1) {
    const a = row[s]!;
    const b = vHat[s]!;
    for (let j = 0; j < 256; j += 1) sum[j] = mod(sum[j]! + mod(a[j]! * b[j]!, DSA_Q), DSA_Q);
  }
  return sum;
}

function dsaPack(values: Int32Array, bits: number, out: Uint8Array, offset: number): void {
  let buffer = 0;
  let have = 0;
  let pos = offset;
  for (let i = 0; i < 256; i += 1) {
    buffer |= values[i]! << have;
    have += bits;
    while (have >= 8) {
      out[pos++] = buffer & 0xff;
      buffer >>>= 8;
      have -= 8;
    }
  }
}

function dsaBitUnpack(bytes: Uint8Array, offset: number, bits: number, bound: number): Int32Array {
  const out = new Int32Array(256);
  const mask = (1 << bits) - 1;
  let buffer = 0;
  let have = 0;
  let pos = offset;
  for (let i = 0; i < 256; i += 1) {
    while (have < bits) {
      buffer |= bytes[pos++]! << have;
      have += 8;
    }
    const v = buffer & mask;
    out[i] = bound - v;
    buffer >>>= bits;
    have -= bits;
  }
  return out;
}

function dsaRejNttPoly(rho: Uint8Array, s: number, r: number): Int32Array {
  const xof = new Keccak(168, 0x1f).update(rho).update(Uint8Array.of(s, r));
  const block = new Uint8Array(168);
  const a = new Int32Array(256);
  let j = 0;
  while (j < 256) {
    xof.squeezeInto(block);
    for (let i = 0; j < 256 && i + 3 <= block.length; i += 3) {
      const z = block[i]! | (block[i + 1]! << 8) | ((block[i + 2]! & 0x7f) << 16);
      if (z < DSA_Q) a[j++] = z;
    }
  }
  return a;
}

function dsaRejBoundedPoly(p: DsaParams, rhoPrime: Uint8Array, r: number): Int32Array {
  const xof = new Keccak(136, 0x1f).update(rhoPrime).update(Uint8Array.of(r & 0xff, r >> 8));
  const block = new Uint8Array(136);
  const a = new Int32Array(256);
  let j = 0;
  while (j < 256) {
    xof.squeezeInto(block);
    for (let i = 0; j < 256 && i < block.length; i += 1) {
      for (const half of [block[i]! & 0x0f, block[i]! >> 4]) {
        if (j >= 256) break;
        if (p.eta === 2) {
          if (half < 15) a[j++] = mod(2 - (half % 5), DSA_Q);
        } else if (half < 9) {
          a[j++] = mod(4 - half, DSA_Q);
        }
      }
    }
  }
  return a;
}

function dsaDecompose(p: DsaParams, r: number): [number, number] {
  const twoG2 = 2 * p.gamma2;
  let r0 = mod(r, twoG2);
  if (r0 > p.gamma2) r0 -= twoG2;
  if (r - r0 === DSA_Q - 1) return [0, r0 - 1];
  return [(r - r0) / twoG2, r0];
}

function dsaSampleInBall(p: DsaParams, cTilde: Uint8Array): Int32Array {
  const xof = new Keccak(136, 0x1f).update(cTilde);
  const signs = xof.squeeze(8);
  const byte = new Uint8Array(1);
  const c = new Int32Array(256);
  for (let i = 256 - p.tau; i < 256; i += 1) {
    do {
      xof.squeezeInto(byte);
    } while (byte[0]! > i);
    const j = byte[0]!;
    const bit = i + p.tau - 256;
    c[i] = c[j]!;
    c[j] = ((signs[bit >> 3]! >> (bit & 7)) & 1) === 1 ? DSA_Q - 1 : 1;
  }
  return c;
}

export function mlDsaKeygen(
  p: DsaParams,
  seed = randomBytes(32),
): { publicKey: Uint8Array; secretKey: Uint8Array; seed: Uint8Array } {
  const h = shake256(concat(seed, Uint8Array.of(p.k, p.l)), 128);
  const rho = h.subarray(0, 32);
  const rhoPrime = h.subarray(32, 96);
  const key = h.subarray(96, 128);
  const s1 = Array.from({ length: p.l }, (_, r) => dsaRejBoundedPoly(p, rhoPrime, r));
  const s2 = Array.from({ length: p.k }, (_, r) => dsaRejBoundedPoly(p, rhoPrime, r + p.l));
  const aHat = Array.from({ length: p.k }, (_, r) => Array.from({ length: p.l }, (__, s) => dsaRejNttPoly(rho, s, r)));
  const s1Hat = s1.map((s) => dsaNtt(Int32Array.from(s)));

  const pkLen = 32 + 32 * p.k * 10;
  const publicKey = new Uint8Array(pkLen);
  publicKey.set(rho, 0);
  const t0List: Int32Array[] = [];
  for (let r = 0; r < p.k; r += 1) {
    const t = dsaInvNtt(dsaRowTimes(aHat[r]!, s1Hat));
    const high = new Int32Array(256);
    const low = new Int32Array(256);
    for (let j = 0; j < 256; j += 1) {
      const value = mod(t[j]! + s2[r]![j]!, DSA_Q);
      let r0 = value & ((1 << DSA_D) - 1);
      if (r0 > 1 << (DSA_D - 1)) r0 -= 1 << DSA_D;
      high[j] = (value - r0) >> DSA_D;
      low[j] = r0;
    }
    dsaPack(high, 10, publicKey, 32 + r * 320);
    t0List.push(low);
  }
  const tr = shake256(publicKey, 64);
  const skLen = 128 + 32 * ((p.k + p.l) * p.etaBits + p.k * 13);
  const secretKey = new Uint8Array(skLen);
  secretKey.set(rho, 0);
  secretKey.set(key, 32);
  secretKey.set(tr, 64);
  let offset = 128;
  const packSigned = (poly: Int32Array, bits: number, bound: number) => {
    const values = new Int32Array(256);
    for (let j = 0; j < 256; j += 1) values[j] = bound - dsaCentred(poly[j]!);
    dsaPack(values, bits, secretKey, offset);
    offset += 32 * bits;
  };
  for (const s of s1) packSigned(s, p.etaBits, p.eta);
  for (const s of s2) packSigned(s, p.etaBits, p.eta);
  for (const t0 of t0List) packSigned(t0, 13, 1 << (DSA_D - 1));
  return { publicKey, secretKey, seed };
}

export function mlDsaSign(p: DsaParams, secretKey: Uint8Array, message: Uint8Array, context = new Uint8Array(0)): Uint8Array {
  let offset = 128;
  const unpack = (count: number, bits: number, bound: number): Int32Array[] => {
    const list: Int32Array[] = [];
    for (let i = 0; i < count; i += 1, offset += 32 * bits) list.push(dsaBitUnpack(secretKey, offset, bits, bound));
    return list;
  };
  const rho = secretKey.subarray(0, 32);
  const key = secretKey.subarray(32, 64);
  const tr = secretKey.subarray(64, 128);
  const s1 = unpack(p.l, p.etaBits, p.eta);
  const s2 = unpack(p.k, p.etaBits, p.eta);
  const t0 = unpack(p.k, 13, 1 << (DSA_D - 1));

  const aHat = Array.from({ length: p.k }, (_, r) => Array.from({ length: p.l }, (__, s) => dsaRejNttPoly(rho, s, r)));
  const s1Hat = s1.map((s) => dsaNtt(Int32Array.from(s)));
  const s2Hat = s2.map((s) => dsaNtt(Int32Array.from(s)));
  const t0Hat = t0.map((t) => dsaNtt(Int32Array.from(t)));

  const mPrime = concat(Uint8Array.of(0, context.length), context, message);
  const mu = new Keccak(136, 0x1f).update(tr).update(mPrime).squeeze(64);
  const rnd = randomBytes(32);
  const rhoPP = new Keccak(136, 0x1f).update(key).update(rnd).update(mu).squeeze(64);
  const beta = p.tau * p.eta;

  attempt: for (let kappa = 0; ; kappa += p.l) {
    const y = Array.from({ length: p.l }, (_, r) => {
      const kIdx = kappa + r;
      const buf = new Keccak(136, 0x1f).update(rhoPP).update(Uint8Array.of(kIdx & 0xff, (kIdx >> 8) & 0xff)).squeeze(32 * p.zBits);
      return dsaBitUnpack(buf, 0, p.zBits, p.gamma1);
    });
    const yHat = y.map((poly) => dsaNtt(Int32Array.from(poly.map((v) => mod(v, DSA_Q)))));
    const w = aHat.map((row) => dsaInvNtt(dsaRowTimes(row, yHat)));

    const w1Encoded = new Uint8Array(p.k * 32 * p.w1Bits);
    for (let i = 0; i < p.k; i += 1) {
      const high = Int32Array.from(w[i]!, (r) => dsaDecompose(p, r)[0]);
      dsaPack(high, p.w1Bits, w1Encoded, i * 32 * p.w1Bits);
    }
    const cTilde = new Keccak(136, 0x1f).update(mu).update(w1Encoded).squeeze(p.cTildeLength);
    const cHat = dsaNtt(dsaSampleInBall(p, cTilde));

    const z: Int32Array[] = [];
    for (let i = 0; i < p.l; i += 1) {
      const cs1 = dsaInvNtt(dsaPointwise(cHat, s1Hat[i]!));
      const zi = new Int32Array(256);
      for (let j = 0; j < 256; j += 1) {
        const c = dsaCentred(mod(y[i]![j]! + cs1[j]!, DSA_Q));
        if (Math.abs(c) >= p.gamma1 - beta) continue attempt;
        zi[j] = c;
      }
      z.push(zi);
    }

    const h: Uint8Array[] = [];
    let hints = 0;
    for (let i = 0; i < p.k; i += 1) {
      const cs2 = dsaInvNtt(dsaPointwise(cHat, s2Hat[i]!));
      const ct0 = dsaInvNtt(dsaPointwise(cHat, t0Hat[i]!));
      const hi = new Uint8Array(256);
      for (let j = 0; j < 256; j += 1) {
        const r = mod(w[i]![j]! - cs2[j]!, DSA_Q);
        const [r1, r0] = dsaDecompose(p, r);
        if (Math.abs(r0) >= p.gamma2 - beta || Math.abs(dsaCentred(ct0[j]!)) >= p.gamma2) continue attempt;
        if (dsaDecompose(p, mod(r + ct0[j]!, DSA_Q))[0] !== r1) {
          hi[j] = 1;
          hints += 1;
        }
      }
      h.push(hi);
    }
    if (hints > p.omega) continue;

    const sigLen = p.cTildeLength + p.l * 32 * p.zBits + p.omega + p.k;
    const out = new Uint8Array(sigLen);
    out.set(cTilde, 0);
    for (let i = 0; i < p.l; i += 1) {
      const values = Int32Array.from(z[i]!, (v) => p.gamma1 - v);
      dsaPack(values, p.zBits, out, p.cTildeLength + i * 32 * p.zBits);
    }
    const hintStart = p.cTildeLength + p.l * 32 * p.zBits;
    let idx = 0;
    for (let i = 0; i < p.k; i += 1) {
      for (let j = 0; j < 256; j += 1) if (h[i]![j]! !== 0) out[hintStart + idx++] = j;
      out[hintStart + p.omega + i] = idx;
    }
    return out;
  }
}

// ─── RFC 7748 X448 & RFC 8032 Ed448 ──────────────────────────────────────────

const P448 = (1n << 448n) - (1n << 224n) - 1n;
const A24_448 = 39081n;
const ED448_D = P448 - 39081n;
const ED448_L = (1n << 446n) - 0x8335dc163bb124b65129c96fde933d8d723a70aadc873d6d54a7bb0dn;
const ED448_BX = 0x4f1970c66bed0ded221d15a622bf36da9e146570470f1767ea6de324a3d3a46412ae1af72ab66511433b80e18b00938e2626a82bc70cc05en;
const ED448_BY = 0x693f46716eb6bc248876203756c9c7624bea73736ca3984087789c1e05a0c2d73ad3ff1ce67c39c4fdbd132c4ed7c8ad9808795bf230fa14n;

const modB = (a: bigint, m: bigint): bigint => ((a % m) + m) % m;

function powModB(base: bigint, exp: bigint, m: bigint): bigint {
  let res = 1n;
  let b = modB(base, m);
  for (let e = exp; e > 0n; e >>= 1n) {
    if (e & 1n) res = (res * b) % m;
    b = (b * b) % m;
  }
  return res;
}

function fromLe(bytes: Uint8Array): bigint {
  let n = 0n;
  for (let i = bytes.length - 1; i >= 0; i -= 1) n = (n << 8n) | BigInt(bytes[i]!);
  return n;
}

function toLe(value: bigint, length: number): Uint8Array {
  const out = new Uint8Array(length);
  let v = value;
  for (let i = 0; i < length; i += 1) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

export function x448Public(secretKey: Uint8Array): Uint8Array {
  const clamped = Uint8Array.from(secretKey);
  clamped[0]! &= 0xfc;
  clamped[55]! |= 0x80;
  const k = fromLe(clamped);
  const x1 = 5n;
  let x2 = 1n, z2 = 0n, x3 = x1, z3 = 1n;
  let swap = 0n;
  for (let t = 447n; t >= 0n; t -= 1n) {
    const kt = (k >> t) & 1n;
    swap ^= kt;
    if (swap !== 0n) {
      [x2, x3] = [x3, x2];
      [z2, z3] = [z3, z2];
    }
    swap = kt;
    const a = modB(x2 + z2, P448);
    const aa = (a * a) % P448;
    const b = modB(x2 - z2, P448);
    const bb = (b * b) % P448;
    const e = modB(aa - bb, P448);
    const c = modB(x3 + z3, P448);
    const d = modB(x3 - z3, P448);
    const da = (d * a) % P448;
    const cb = (c * b) % P448;
    const sum = modB(da + cb, P448);
    const diff = modB(da - cb, P448);
    x3 = (sum * sum) % P448;
    z3 = (x1 * ((diff * diff) % P448)) % P448;
    x2 = (aa * bb) % P448;
    z2 = (e * modB(aa + A24_448 * e, P448)) % P448;
  }
  if (swap !== 0n) {
    x2 = x3;
    z2 = z3;
  }
  return toLe((x2 * powModB(z2, P448 - 2n, P448)) % P448, 56);
}

type EdPoint = [bigint, bigint, bigint];
const ED_BASE: EdPoint = [ED448_BX, ED448_BY, 1n];
const ED_ZERO: EdPoint = [0n, 1n, 1n];

function edAdd([x1, y1, z1]: EdPoint, [x2, y2, z2]: EdPoint): EdPoint {
  const a = (z1 * z2) % P448;
  const b = (a * a) % P448;
  const c = (x1 * x2) % P448;
  const d = (y1 * y2) % P448;
  const e = (((ED448_D * c) % P448) * d) % P448;
  const f = modB(b - e, P448);
  const g = modB(b + e, P448);
  const h = modB((x1 + y1) * (x2 + y2) - c - d, P448);
  return [(((a * f) % P448) * h) % P448, (((a * g) % P448) * modB(d - c, P448)) % P448, (f * g) % P448];
}

function edMul(s: bigint, point: EdPoint): EdPoint {
  let result = ED_ZERO;
  let addend = point;
  for (let k = s; k > 0n; k >>= 1n) {
    if (k & 1n) result = edAdd(result, addend);
    addend = edAdd(addend, addend);
  }
  return result;
}

function edEncode([x, y, z]: EdPoint): Uint8Array {
  const zInv = powModB(z, P448 - 2n, P448);
  const ax = (x * zInv) % P448;
  const ay = (y * zInv) % P448;
  const out = toLe(ay, 57);
  out[56] = Number((ax & 1n) << 7n);
  return out;
}

function edScalar(h: Uint8Array): bigint {
  const copy = Uint8Array.from(h.subarray(0, 57));
  copy[0]! &= 0xfc;
  copy[55]! |= 0x80;
  copy[56] = 0;
  return fromLe(copy);
}

export function ed448Public(seed: Uint8Array): Uint8Array {
  return edEncode(edMul(edScalar(shake256(seed, 114)), ED_BASE));
}

export function ed448Sign(seed: Uint8Array, message: Uint8Array): Uint8Array {
  const h = shake256(seed, 114);
  const s = edScalar(h);
  const prefix = h.subarray(57, 114);
  const publicKey = edEncode(edMul(s, ED_BASE));
  const dom = Uint8Array.from([0x53, 0x69, 0x67, 0x45, 0x64, 0x34, 0x34, 0x38, 0, 0]);
  const r = fromLe(new Keccak(136, 0x1f).update(dom).update(prefix).update(message).squeeze(114)) % ED448_L;
  const rEnc = edEncode(edMul(r, ED_BASE));
  const k = fromLe(new Keccak(136, 0x1f).update(dom).update(rEnc).update(publicKey).update(message).squeeze(114)) % ED448_L;
  return concat(rEnc, toLe((r + k * s) % ED448_L, 57));
}

// ─── DER & Post-Quantum SSH Keys (PKCS#8 + SPKI, matching kemlock-core) ──────

function derLen(n: number): Uint8Array {
  if (n < 128) return Uint8Array.of(n);
  const bytes: number[] = [];
  for (let rest = n; rest > 0; rest = Math.floor(rest / 256)) bytes.unshift(rest & 0xff);
  return Uint8Array.from([0x80 | bytes.length, ...bytes]);
}

const derTlv = (tag: number, body: Uint8Array): Uint8Array => concat(Uint8Array.of(tag), derLen(body.length), body);
const derSeq = (...items: Uint8Array[]): Uint8Array => derTlv(0x30, concat(...items));
const derOctet = (body: Uint8Array): Uint8Array => derTlv(0x04, body);
const derBitString = (body: Uint8Array): Uint8Array => derTlv(0x03, concat(Uint8Array.of(0), body));

const OID_MLDSA44_ED25519 = Uint8Array.from([0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x27]);

async function webCryptoEd25519(): Promise<{ seed: Uint8Array; publicKey: Uint8Array; sign: (msg: Uint8Array) => Promise<Uint8Array> }> {
  const pair = (await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify'])) as CryptoKeyPair;
  const pkcs8 = new Uint8Array(await crypto.subtle.exportKey('pkcs8', pair.privateKey));
  const spki = new Uint8Array(await crypto.subtle.exportKey('spki', pair.publicKey));
  return {
    seed: pkcs8.slice(-32),
    publicKey: spki.slice(-32),
    sign: async (msg) => new Uint8Array(await crypto.subtle.sign({ name: 'Ed25519' }, pair.privateKey, msg as Uint8Array<ArrayBuffer>)),
  };
}

async function webCryptoX25519(): Promise<{ secret: Uint8Array; publicKey: Uint8Array }> {
  const pair = (await crypto.subtle.generateKey({ name: 'X25519' }, true, ['deriveBits'])) as CryptoKeyPair;
  const pkcs8 = new Uint8Array(await crypto.subtle.exportKey('pkcs8', pair.privateKey));
  const spki = new Uint8Array(await crypto.subtle.exportKey('spki', pair.publicKey));
  return { secret: pkcs8.slice(-32), publicKey: spki.slice(-32) };
}

export type PqSshAlgorithm = 'mldsa44-ed25519' | 'ml-dsa-87' | 'ml-dsa-65';

export async function generatePqSshKey(algorithm: PqSshAlgorithm): Promise<{ algorithm: PqSshAlgorithm; private: string; public: string }> {
  if (algorithm === 'mldsa44-ed25519') {
    const ed = await webCryptoEd25519();
    const ml = mlDsaKeygen(ML_DSA_44);
    const compositeSeed = concat(ml.seed, ed.seed);
    const compositePub = concat(ml.publicKey, ed.publicKey);
    const pkcs8 = derSeq(Uint8Array.of(2, 1, 0), derSeq(OID_MLDSA44_ED25519), derOctet(compositeSeed));
    const spki = derSeq(derSeq(OID_MLDSA44_ED25519), derBitString(compositePub));
    return { algorithm, private: toB64(pkcs8), public: toB64(spki) };
  }
  const params = algorithm === 'ml-dsa-87' ? ML_DSA_87 : ML_DSA_65;
  const ml = mlDsaKeygen(params);
  const inner = derSeq(derOctet(ml.seed), derOctet(ml.secretKey));
  const pkcs8 = derSeq(Uint8Array.of(2, 1, 0), derSeq(params.oid), derOctet(inner));
  const spki = derSeq(derSeq(params.oid), derBitString(ml.publicKey));
  return { algorithm, private: toB64(pkcs8), public: toB64(spki) };
}

// ─── RFC 9580: Post-Quantum v6 OpenPGP Keys (`pqCat5` & `pqStandard`) ────────

export type WebPgpKeyType = 'pqCat5' | 'pqStandard' | 'pqGnupg' | 'ed25519' | 'rsa4096';

function pgpPacket(tag: number, body: Uint8Array): Uint8Array {
  const len =
    body.length < 192
      ? Uint8Array.of(body.length)
      : body.length < 8384
        ? Uint8Array.of(((body.length - 192) >> 8) + 192, (body.length - 192) & 0xff)
        : concat(Uint8Array.of(255), be32(body.length));
  return concat(Uint8Array.of(0xc0 | tag), len, body);
}

function subpacket(type: number, body: Uint8Array): Uint8Array {
  const total = 1 + body.length;
  const len = total < 192 ? Uint8Array.of(total) : concat(Uint8Array.of(255), be32(total));
  return concat(len, Uint8Array.of(type), body);
}

const hashedKey6 = (pubBody: Uint8Array): Uint8Array => concat(Uint8Array.of(0x9b), be32(pubBody.length), pubBody);
const hashedUid = (uid: Uint8Array): Uint8Array => concat(Uint8Array.of(0xb4), be32(uid.length), uid);

async function sha2(name: 'SHA-1' | 'SHA-256' | 'SHA-512', data: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest(name, data as Uint8Array<ArrayBuffer>));
}

interface PgpKeyOptions {
  name: string;
  email: string;
  type: WebPgpKeyType;
  expiresInYears?: number | null;
}

/** A transferable secret key (base64) and its public half: RFC 9580 v6 for the post-quantum types, v4 otherwise. */
export async function generatePqPgpKey(opts: PgpKeyOptions): Promise<{ private: string; public: string }> {
  if (opts.type === 'ed25519' || opts.type === 'rsa4096' || opts.type === 'pqGnupg') return generateV4PgpKey({ ...opts, type: opts.type });
  const time = Math.floor(Date.now() / 1000);
  const created = be32(time);
  const keyBody = (alg: number, mat: Uint8Array) => concat(Uint8Array.of(6), created, Uint8Array.of(alg), be32(mat.length), mat);

  let primaryAlg: number;
  let primaryPub: Uint8Array;
  let primarySecret: Uint8Array;
  let subPub: Uint8Array;
  let subSecret: Uint8Array;
  let signDigest: (digest: Uint8Array) => Promise<Uint8Array>;
  let hashPrefs: Uint8Array;

  if (opts.type === 'pqCat5') {
    primaryAlg = 31;
    const edSeed = randomBytes(57);
    const edPub = ed448Public(edSeed);
    const mlDsa = mlDsaKeygen(ML_DSA_87);
    primaryPub = keyBody(31, concat(edPub, mlDsa.publicKey));
    primarySecret = concat(Uint8Array.of(0), edSeed, mlDsa.seed);

    const xSecret = randomBytes(56);
    const xPub = x448Public(xSecret);
    const mlKem = mlKemKeygen(4);
    subPub = keyBody(36, concat(xPub, mlKem.publicKey));
    subSecret = concat(Uint8Array.of(0), xSecret, mlKem.seed);

    signDigest = async (digest) => concat(ed448Sign(edSeed, digest), mlDsaSign(ML_DSA_87, mlDsa.secretKey, digest));
    hashPrefs = Uint8Array.of(10, 14); // SHA-512, SHA3-512
  } else {
    primaryAlg = 30;
    const ed = await webCryptoEd25519();
    const mlDsa = mlDsaKeygen(ML_DSA_65);
    primaryPub = keyBody(30, concat(ed.publicKey, mlDsa.publicKey));
    primarySecret = concat(Uint8Array.of(0), ed.seed, mlDsa.seed);

    const x = await webCryptoX25519();
    const mlKem = mlKemKeygen(3);
    subPub = keyBody(35, concat(x.publicKey, mlKem.publicKey));
    subSecret = concat(Uint8Array.of(0), x.secret, mlKem.seed);

    signDigest = async (digest) => concat(await ed.sign(digest), mlDsaSign(ML_DSA_65, mlDsa.secretKey, digest));
    hashPrefs = Uint8Array.of(10, 8, 12, 14);
  }

  const fingerprint = await sha2('SHA-256', hashedKey6(primaryPub));
  const uid = new TextEncoder().encode(`${opts.name.trim()} <${opts.email.trim()}>`);
  const timeSub = subpacket(2, created);
  const issuer = subpacket(33, concat(Uint8Array.of(6), fingerprint));
  const expiry = opts.expiresInYears ? subpacket(9, be32(opts.expiresInYears * 365 * 86400)) : new Uint8Array(0);

  const makeSig = async (sigType: number, covered: Uint8Array, hashedSubs: Uint8Array): Promise<Uint8Array> => {
    const hashedPart = concat(Uint8Array.of(6, sigType, primaryAlg, 10), be32(hashedSubs.length), hashedSubs);
    const trailer = concat(hashedPart, Uint8Array.of(6, 0xff), be32(hashedPart.length));
    const salt = randomBytes(32);
    const digest = await sha2('SHA-512', concat(salt, covered, trailer));
    const material = await signDigest(digest);
    return concat(hashedPart, be32(0), Uint8Array.of(digest[0]!, digest[1]!, 32), salt, material);
  };

  const direct = await makeSig(
    0x1f,
    hashedKey6(primaryPub),
    concat(
      timeSub,
      issuer,
      subpacket(27, Uint8Array.of(0x01 | 0x02)),
      expiry,
      subpacket(30, Uint8Array.of(0x01 | 0x08)),
      subpacket(11, Uint8Array.of(9, 7)),
      subpacket(39, Uint8Array.of(9, 2)),
      subpacket(21, hashPrefs),
    ),
  );
  const cert = await makeSig(0x13, concat(hashedKey6(primaryPub), hashedUid(uid)), concat(timeSub, issuer, subpacket(25, Uint8Array.of(1))));
  const bind = await makeSig(
    0x18,
    concat(hashedKey6(primaryPub), hashedKey6(subPub)),
    concat(timeSub, issuer, subpacket(27, Uint8Array.of(0x04 | 0x08)), expiry),
  );

  const secretKey = concat(
    pgpPacket(5, concat(primaryPub, primarySecret)),
    pgpPacket(2, direct),
    pgpPacket(13, uid),
    pgpPacket(2, cert),
    pgpPacket(7, concat(subPub, subSecret)),
    pgpPacket(2, bind),
  );
  const publicKey = concat(
    pgpPacket(6, primaryPub),
    pgpPacket(2, direct),
    pgpPacket(13, uid),
    pgpPacket(2, cert),
    pgpPacket(14, subPub),
    pgpPacket(2, bind),
  );
  return { private: toB64(secretKey), public: toB64(publicKey) };
}

// ─── Version 4 keys (`ed25519`, `rsa4096`, `pqGnupg`), byte for byte as kemlock-core's writer.dart ───

const OID_ED25519_LEGACY = Uint8Array.of(0x2b, 0x06, 0x01, 0x04, 0x01, 0xda, 0x47, 0x0f, 0x01);
const OID_CURVE25519_LEGACY = Uint8Array.of(0x2b, 0x06, 0x01, 0x04, 0x01, 0x97, 0x55, 0x01, 0x05, 0x01);
/** The curve OID GnuPG gives the X25519 half of a Kyber key: 1.3.101.110. */
const OID_X25519 = Uint8Array.of(0x2b, 0x65, 0x6e);

/** An MPI: the bit count in two bytes, then the number's bytes, leading zeros dropped. */
function mpiOf(bytes: Uint8Array): Uint8Array {
  let at = 0;
  while (at < bytes.length && bytes[at] === 0) at += 1;
  const body = bytes.subarray(at);
  const bits = body.length === 0 ? 0 : (body.length - 1) * 8 + (32 - Math.clz32(body[0]!));
  return concat(Uint8Array.of(bits >> 8, bits & 0xff), body);
}

const bigToBytes = (v: bigint): Uint8Array => {
  const hex = v.toString(16);
  return Uint8Array.from((hex.length % 2 ? `0${hex}` : hex).match(/../g) ?? [], (h) => Number.parseInt(h, 16));
};
const bytesToBig = (b: Uint8Array): bigint => b.reduce((n, byte) => (n << 8n) | BigInt(byte), 0n);
const fromB64Url = (s: string): Uint8Array => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));

/** a^-1 mod m by the extended Euclidean algorithm. */
function modInverse(a: bigint, m: bigint): bigint {
  let [r0, r1] = [m, ((a % m) + m) % m];
  let [t0, t1] = [0n, 1n];
  while (r1 !== 0n) {
    const q = r0 / r1;
    [r0, r1] = [r1, r0 - q * r1];
    [t0, t1] = [t1, t0 - q * t1];
  }
  return ((t0 % m) + m) % m;
}

/** The sum of the secret octets modulo 65536, which follows the unprotected secret of a v4 key. */
function pgpChecksum(secret: Uint8Array): Uint8Array {
  let sum = 0;
  for (const b of secret) sum = (sum + b) & 0xffff;
  return Uint8Array.of(sum >> 8, sum & 0xff);
}

/** A packet in the old header format, as GnuPG writes keys, user IDs and signatures. */
function oldPacket(tag: number, body: Uint8Array): Uint8Array {
  const base = 0x80 | (tag << 2);
  const head =
    body.length < 0x100
      ? Uint8Array.of(base, body.length)
      : body.length < 0x10000
        ? Uint8Array.of(base | 1, body.length >> 8, body.length & 0xff)
        : concat(Uint8Array.of(base | 2), be32(body.length));
  return concat(head, body);
}

interface RsaParts {
  n: Uint8Array;
  e: Uint8Array;
  d: Uint8Array;
  p: Uint8Array;
  q: Uint8Array;
  u: Uint8Array;
}

/** An RSA-4096 key as OpenPGP wants it: p < q and u = p^-1 mod q (PKCS#1 has the primes the other way about). */
async function generateRsa4096(
  algorithm: 'RSASSA-PKCS1-v1_5' | 'RSA-OAEP',
): Promise<{ parts: RsaParts; privateKey: CryptoKey }> {
  const usages: KeyUsage[] = algorithm === 'RSA-OAEP' ? ['encrypt', 'decrypt'] : ['sign', 'verify'];
  const pair = (await crypto.subtle.generateKey(
    { name: algorithm, modulusLength: 4096, publicExponent: Uint8Array.of(1, 0, 1), hash: 'SHA-512' },
    true,
    usages,
  )) as CryptoKeyPair;
  const jwk = await crypto.subtle.exportKey('jwk', pair.privateKey);
  let p = bytesToBig(fromB64Url(jwk.p!));
  let q = bytesToBig(fromB64Url(jwk.q!));
  if (p > q) [p, q] = [q, p];
  return {
    parts: {
      n: fromB64Url(jwk.n!),
      e: fromB64Url(jwk.e!),
      d: fromB64Url(jwk.d!),
      p: bigToBytes(p),
      q: bigToBytes(q),
      u: bigToBytes(modInverse(p, q)),
    },
    privateKey: pair.privateKey,
  };
}

const rsaPublic = (k: RsaParts): Uint8Array => concat(mpiOf(k.n), mpiOf(k.e));
const rsaSecret = (k: RsaParts): Uint8Array => concat(mpiOf(k.d), mpiOf(k.p), mpiOf(k.q), mpiOf(k.u));

/** A canonical S-expression atom, and a list of them, as gpg-agent keeps a key. */
const sexpAtom = (bytes: Uint8Array | string): Uint8Array => {
  const b = typeof bytes === 'string' ? new TextEncoder().encode(bytes) : bytes;
  return concat(new TextEncoder().encode(`${b.length}:`), b);
};
const sexpList = (...items: Uint8Array[]): Uint8Array => concat(Uint8Array.of(0x28), ...items, Uint8Array.of(0x29));
const sexpPair = (name: string, value: Uint8Array | string): Uint8Array => sexpList(sexpAtom(name), sexpAtom(value));

/** The agent key of a Kyber-768 with X25519 subkey, as GnuPG 2.5 exports it (agent_key.dart's writeAgentKyberKey). */
function agentKyberKey(q: Uint8Array, d: Uint8Array, mlKem: { publicKey: Uint8Array; secretKey: Uint8Array; seed: Uint8Array }): Uint8Array {
  return sexpList(
    sexpAtom('composite-key'),
    sexpList(
      sexpAtom('private-key'),
      sexpList(sexpAtom('ecc'), sexpPair('curve', 'Curve25519'), sexpPair('flags', 'djb-tweak'), sexpPair('q', q), sexpPair('d', d)),
    ),
    sexpList(
      sexpAtom('private-key'),
      sexpList(sexpAtom('kyber768'), sexpPair('p', mlKem.publicKey), sexpPair('s', mlKem.secretKey), sexpPair('seed', mlKem.seed)),
    ),
  );
}

async function generateV4PgpKey(opts: PgpKeyOptions & { type: 'ed25519' | 'rsa4096' | 'pqGnupg' }): Promise<{ private: string; public: string }> {
  const time = Math.floor(Date.now() / 1000);
  const created = be32(time);
  const header = concat(Uint8Array.of(4), created);

  let alg: number;
  let primaryPub: Uint8Array;
  let primarySecret: Uint8Array;
  let subPub: Uint8Array;
  let subSecretBody: Uint8Array;
  // Signs the data a signature hashes (WebCrypto hashes it itself) or its SHA-512 digest.
  let sign: (data: Uint8Array, digest: Uint8Array) => Promise<Uint8Array>;

  if (opts.type === 'rsa4096') {
    const [primary, sub] = await Promise.all([generateRsa4096('RSASSA-PKCS1-v1_5'), generateRsa4096('RSA-OAEP')]);
    alg = 1;
    primaryPub = concat(header, Uint8Array.of(1), rsaPublic(primary.parts));
    primarySecret = rsaSecret(primary.parts);
    subPub = concat(header, Uint8Array.of(1), rsaPublic(sub.parts));
    const subSecret = rsaSecret(sub.parts);
    subSecretBody = concat(subPub, Uint8Array.of(0), subSecret, pgpChecksum(subSecret));
    sign = async (data) =>
      mpiOf(new Uint8Array(await crypto.subtle.sign('RSASSA-PKCS1-v1_5', primary.privateKey, data as Uint8Array<ArrayBuffer>)));
  } else {
    const ed = await webCryptoEd25519();
    alg = 22;
    primaryPub = concat(header, Uint8Array.of(22, OID_ED25519_LEGACY.length), OID_ED25519_LEGACY, mpiOf(concat(Uint8Array.of(0x40), ed.publicKey)));
    primarySecret = mpiOf(ed.seed);
    sign = async (_data, digest) => {
      const sig = await ed.sign(digest);
      return concat(mpiOf(sig.subarray(0, 32)), mpiOf(sig.subarray(32)));
    };
    // The Curve25519 secret is stored big-endian: the clamped native scalar, reversed. Clamping leaves the public key as it was.
    const x = await webCryptoX25519();
    const scalar = Uint8Array.from(x.secret);
    scalar[0] = scalar[0]! & 0xf8;
    scalar[31] = (scalar[31]! & 0x7f) | 0x40;
    const reversed = Uint8Array.from(scalar).reverse();
    const point = concat(Uint8Array.of(0x40), x.publicKey);
    if (opts.type === 'ed25519') {
      // KDF parameters: SHA-256 and AES-128, as GnuPG sets for Curve25519.
      subPub = concat(header, Uint8Array.of(18, OID_CURVE25519_LEGACY.length), OID_CURVE25519_LEGACY, mpiOf(point), Uint8Array.of(3, 1, 8, 7));
      const subSecret = mpiOf(reversed);
      subSecretBody = concat(subPub, Uint8Array.of(0), subSecret, pgpChecksum(subSecret));
    } else {
      const mlKem = mlKemKeygen(3);
      const material = concat(Uint8Array.of(OID_X25519.length), OID_X25519, mpiOf(point), be32(mlKem.publicKey.length), mlKem.publicKey);
      subPub = concat(Uint8Array.of(5), created, Uint8Array.of(8), be32(material.length), material);
      const agent = agentKyberKey(point, reversed, mlKem);
      // S2K usage 255, the count of the S2K fields, no cipher, the GNU extension's mode 1003, then the agent key with its count.
      subSecretBody = concat(subPub, Uint8Array.of(255, 7, 0, 101, 0, 0x47, 0x4e, 0x55, 3), be32(agent.length), agent);
    }
  }

  const hashedKey = (pub: Uint8Array): Uint8Array =>
    pub[0] === 4 ? concat(Uint8Array.of(0x99, pub.length >> 8, pub.length & 0xff), pub) : concat(Uint8Array.of(0x9a), be32(pub.length), pub);
  const fingerprint = await sha2('SHA-1', hashedKey(primaryPub));
  const uid = new TextEncoder().encode(`${opts.name.trim()} <${opts.email.trim()}>`);
  const issuer = subpacket(33, concat(Uint8Array.of(4), fingerprint));
  const timeSub = subpacket(2, created);
  const expiry = opts.expiresInYears ? subpacket(9, be32(opts.expiresInYears * 365 * 86400)) : new Uint8Array(0);

  // A v4 signature over SHA-512, with the issuer's key ID unhashed, as makeSignature in signatures.dart.
  const makeSig = async (sigType: number, covered: Uint8Array, hashed: Uint8Array): Promise<Uint8Array> => {
    const hashedPart = concat(Uint8Array.of(4, sigType, alg, 10, hashed.length >> 8, hashed.length & 0xff), hashed);
    const data = concat(covered, hashedPart, Uint8Array.of(4, 0xff), be32(hashedPart.length));
    const digest = await sha2('SHA-512', data);
    const unhashed = subpacket(16, fingerprint.subarray(12));
    return concat(hashedPart, Uint8Array.of(unhashed.length >> 8, unhashed.length & 0xff), unhashed, digest.subarray(0, 2), await sign(data, digest));
  };

  const cert = await makeSig(
    0x13,
    concat(hashedKey(primaryPub), hashedUid(uid)),
    concat(
      issuer,
      timeSub,
      subpacket(27, Uint8Array.of(0x01 | 0x02)),
      expiry,
      subpacket(11, Uint8Array.of(9, 8, 7)), // AES-256, AES-192, AES-128
      subpacket(21, Uint8Array.of(10, 9, 8, 11)), // SHA-512, SHA-384, SHA-256, SHA-224
      subpacket(22, Uint8Array.of(2, 3, 1)), // ZLIB, BZip2, ZIP
      subpacket(30, Uint8Array.of(0x01)), // features: SEIPD version 1
      subpacket(23, Uint8Array.of(0x80)), // keyserver preferences: no-modify
    ),
  );
  const bind = await makeSig(
    0x18,
    concat(hashedKey(primaryPub), hashedKey(subPub)),
    concat(issuer, timeSub, subpacket(27, Uint8Array.of(0x04 | 0x08)), expiry),
  );

  const secretKey = concat(
    oldPacket(5, concat(primaryPub, Uint8Array.of(0), primarySecret, pgpChecksum(primarySecret))),
    oldPacket(13, uid),
    oldPacket(2, cert),
    oldPacket(7, subSecretBody),
    oldPacket(2, bind),
  );
  const publicKey = concat(oldPacket(6, primaryPub), oldPacket(13, uid), oldPacket(2, cert), oldPacket(14, subPub), oldPacket(2, bind));
  return { private: toB64(secretKey), public: toB64(publicKey) };
}
