// The sealed form of a space's report settings (docs/security-reports.md of kemlock-core, section
// 13.4), written out over WebCrypto. A space key never leaves the crypto worker, so the app seals and
// opens through `SpaceCrypto.sealSpaceReport` and `openSpaceReport`, which the worker's WebAssembly
// answers. This module is the reference of that format in TypeScript, and what the known-answer test
// of core's fixture runs: the worker has to give the same bytes.
//
//   report_key = HKDF-SHA256(space_key, salt = absent, info = "kemlock/v1/space-report", L = 32)
//   aad        = "kemlock/v1/item" || space id (16) || u64be(key version) || lp("space-report")
//                || 0x02 || space id (16)            (lp(x) = u32be(length) || x)
//   sealed     = nonce (12) || AES-256-GCM(report_key, nonce, text as UTF-8, aad) || tag (16)
//
// The item id is the space's id and the owner is the space (`0x02 || space id`). The envelope's
// revision is the space key version the blob is sealed under, not the server's revision of the blob.
import { uuidBytes } from '@/sharing/bundle';
import { MAX_REPORT_META_BYTES } from '@/api/spaceReports';

const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', { fatal: true });

/** The `kind` of the report data's envelope. */
export const SPACE_REPORT_KIND = 'space-report';
/** The HKDF `info` of the child key the report data is sealed under. */
export const SPACE_REPORT_KEY_LABEL = 'kemlock/v1/space-report';
const NONCE = 12;
const TAG = 16;

/** The data does not open: sealed for another space, another key version or under another key, or changed. */
export class SpaceReportCorrupted extends Error {
  constructor() {
    super('the space report data does not open');
    this.name = 'SpaceReportCorrupted';
  }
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

function u32(value: number): Uint8Array {
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, value);
  return out;
}

function u64(value: number): Uint8Array {
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, BigInt(value));
  return out;
}

/** `report_key`: the space key's `"kemlock/v1/space-report"` child. */
export async function deriveReportKey(spaceKey: Uint8Array): Promise<Uint8Array> {
  if (spaceKey.length !== 32) throw new RangeError('a space key is 32 bytes');
  const base = await crypto.subtle.importKey('raw', spaceKey as BufferSource, 'HKDF', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits(
    { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: encoder.encode(SPACE_REPORT_KEY_LABEL) },
    base,
    256,
  );
  return new Uint8Array(bits);
}

/** The additional data the envelope is bound to. */
export function reportAad(spaceId: string, keyVersion: number): Uint8Array {
  const space = uuidBytes(spaceId);
  const kind = encoder.encode(SPACE_REPORT_KIND);
  return concat(encoder.encode('kemlock/v1/item'), space, u64(keyVersion), u32(kind.length), kind, Uint8Array.of(0x02), space);
}

async function aesKey(reportKey: Uint8Array, usage: 'encrypt' | 'decrypt'): Promise<CryptoKey> {
  return crypto.subtle.importKey('raw', reportKey as BufferSource, 'AES-GCM', false, [usage]);
}

/**
 * Seals `text` for `spaceId` under `spaceKey` at `keyVersion`: `nonce || ciphertext || tag`. `nonce` is
 * random unless given, which is for known-answer tests only. More than 64 KiB is refused.
 */
export async function sealSpaceReportWith(input: {
  spaceKey: Uint8Array;
  spaceId: string;
  keyVersion: number;
  text: string;
  nonce?: Uint8Array;
}): Promise<Uint8Array> {
  const reportKey = await deriveReportKey(input.spaceKey);
  const nonce = input.nonce ?? crypto.getRandomValues(new Uint8Array(NONCE));
  if (nonce.length !== NONCE) throw new RangeError('a nonce is 12 bytes');
  const sealed = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv: nonce as BufferSource, additionalData: reportAad(input.spaceId, input.keyVersion) as BufferSource },
      await aesKey(reportKey, 'encrypt'),
      encoder.encode(input.text) as BufferSource,
    ),
  );
  const out = concat(nonce, sealed);
  if (out.length > MAX_REPORT_META_BYTES) throw new RangeError('sealed report data is at most 64 KiB');
  return out;
}

/** Opens what `sealSpaceReportWith` sealed. Data for another space, key version or key is a `SpaceReportCorrupted`. */
export async function openSpaceReportWith(input: {
  spaceKey: Uint8Array;
  spaceId: string;
  keyVersion: number;
  sealed: Uint8Array;
}): Promise<string> {
  if (input.sealed.length < NONCE + TAG) throw new SpaceReportCorrupted();
  const reportKey = await deriveReportKey(input.spaceKey);
  try {
    const plain = await crypto.subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: input.sealed.slice(0, NONCE) as BufferSource,
        additionalData: reportAad(input.spaceId, input.keyVersion) as BufferSource,
      },
      await aesKey(reportKey, 'decrypt'),
      input.sealed.slice(NONCE) as BufferSource,
    );
    return decoder.decode(plain);
  } catch {
    throw new SpaceReportCorrupted();
  }
}
