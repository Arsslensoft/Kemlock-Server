// @vitest-environment node
// The sealed form of a space's report settings against kemlock-core's known-answer fixture
// (`test/fixtures/reports/phase3/space-report-meta.json`, copied to `fixtures/phase3/`, see
// fixtures/README.md): the report key, the aad, the plaintext and the sealed bytes of each case were made
// apart from core's code. This module opens them and seals the same plaintext with the same nonce to the
// same bytes; the worker's WebAssembly has to do the same.
import { createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import fixture from './fixtures/phase3/space-report-meta.json';
import { makeMeta, metaToText, parseMeta, sameMeta } from './spaceReportMeta';
import {
  SPACE_REPORT_KEY_LABEL,
  SpaceReportCorrupted,
  deriveReportKey,
  openSpaceReportWith,
  reportAad,
  sealSpaceReportWith,
} from './spaceReportSeal';

// The same file as text, for its hash.
const rawFixture = import.meta.glob<string>('./fixtures/phase3/space-report-meta.json', { query: '?raw', import: 'default', eager: true })[
  './fixtures/phase3/space-report-meta.json'
] as string;

// SHA-256 of the copy of core's file at the pinned commit (fixtures/README.md).
const FIXTURE_SHA256 = '0345aef1f68ce17d24633028431fa6cd424e5381c98151b18d39df7b9d47f161';

interface Case {
  name: string;
  space_key: string;
  space_id: string;
  key_version: number;
  nonce: string;
  report_key: string;
  aad: string;
  text: string;
  sealed: string;
}

const cases = fixture.cases as Case[];
const bytes = (hex: string) => Uint8Array.from(hex.match(/../g) ?? [], (pair) => Number.parseInt(pair, 16));
const hex = (data: Uint8Array) => [...data].map((b) => b.toString(16).padStart(2, '0')).join('');
/** The UUID text of the fixture's 16 raw bytes. */
const uuid = (id: string) => `${id.slice(0, 8)}-${id.slice(8, 12)}-${id.slice(12, 16)}-${id.slice(16, 20)}-${id.slice(20)}`;

describe('the fixture of core', () => {
  it('is the file of the pinned core commit, byte for byte', () => {
    expect(createHash('sha256').update(rawFixture, 'utf8').digest('hex')).toBe(FIXTURE_SHA256);
  });

  it('has its three cases', () => {
    expect(cases.map((c) => c.name)).toEqual([
      'two critical sites',
      'no critical site, key version 2',
      'a key this version does not know is kept',
    ]);
  });
});

describe.each(cases)('the sealed report data: $name', (c) => {
  const input = { spaceKey: bytes(c.space_key), spaceId: uuid(c.space_id), keyVersion: c.key_version };

  it('has the space key\'s "kemlock/v1/space-report" child as its key, and the item\'s aad', async () => {
    expect(SPACE_REPORT_KEY_LABEL).toBe('kemlock/v1/space-report');
    expect(hex(await deriveReportKey(input.spaceKey))).toBe(c.report_key);
    expect(hex(reportAad(input.spaceId, input.keyVersion))).toBe(c.aad);
  });

  it('opens to the text, which the model reads and writes back unchanged', async () => {
    const text = await openSpaceReportWith({ ...input, sealed: bytes(c.sealed) });
    expect(text).toBe(c.text);
    expect(metaToText(parseMeta(text))).toBe(c.text);
  });

  it('is what sealing the text with the fixture\'s nonce gives', async () => {
    const sealed = await sealSpaceReportWith({ ...input, text: c.text, nonce: bytes(c.nonce) });
    expect(hex(sealed)).toBe(c.sealed);
  });

  it('is bound to its space, key version and key', async () => {
    const sealed = bytes(c.sealed);
    const other = '00000000-0000-4000-8000-000000000000';
    await expect(openSpaceReportWith({ ...input, spaceId: other, sealed })).rejects.toBeInstanceOf(SpaceReportCorrupted);
    await expect(openSpaceReportWith({ ...input, keyVersion: c.key_version + 1, sealed })).rejects.toBeInstanceOf(SpaceReportCorrupted);
    await expect(openSpaceReportWith({ ...input, spaceKey: new Uint8Array(32).fill(9), sealed })).rejects.toBeInstanceOf(SpaceReportCorrupted);
  });

  it('does not open when a byte is changed', async () => {
    const sealed = bytes(c.sealed);
    sealed[sealed.length - 1] = (sealed[sealed.length - 1] ?? 0) ^ 1;
    await expect(openSpaceReportWith({ ...input, sealed })).rejects.toBeInstanceOf(SpaceReportCorrupted);
  });
});

describe('sealing', () => {
  const spaceKey = new Uint8Array(32).fill(7);
  const spaceId = '61616161-6161-6161-6161-616161616161';

  it('opens what it sealed, and two seals of the same data differ by their nonce', async () => {
    const text = metaToText(makeMeta({ criticalSites: ['b.example', 'a.example'], changedAt: 5 }));
    const a = await sealSpaceReportWith({ spaceKey, spaceId, keyVersion: 1, text });
    const b = await sealSpaceReportWith({ spaceKey, spaceId, keyVersion: 1, text });
    expect(hex(a)).not.toBe(hex(b));
    const opened = parseMeta(await openSpaceReportWith({ spaceKey, spaceId, keyVersion: 1, sealed: a }));
    expect(sameMeta(opened, makeMeta({ criticalSites: ['a.example', 'b.example'], changedAt: 5 }))).toBe(true);
  });

  it('refuses a space key of the wrong length and a blob that is too short', async () => {
    await expect(sealSpaceReportWith({ spaceKey: new Uint8Array(31), spaceId, keyVersion: 1, text: '{}' })).rejects.toThrow(RangeError);
    await expect(openSpaceReportWith({ spaceKey, spaceId, keyVersion: 1, sealed: new Uint8Array(27) })).rejects.toBeInstanceOf(SpaceReportCorrupted);
  });

  it('refuses report data over 64 KiB', async () => {
    await expect(sealSpaceReportWith({ spaceKey, spaceId, keyVersion: 1, text: 'x'.repeat(64 * 1024) })).rejects.toThrow(RangeError);
  });
});
