import { describe, expect, it } from 'vitest';
import { sha256Hex, sha256HexSync } from './hash';

describe('sha256Hex', () => {
  it('is the SHA-256 of the bytes, in lower-case hex', async () => {
    expect(await sha256Hex(new Uint8Array())).toBe('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
    expect(await sha256Hex(new TextEncoder().encode('abc'))).toBe(
      'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
    );
  });

  it('is 64 digits and differs for different bytes', async () => {
    const one = await sha256Hex(Uint8Array.of(1));
    const two = await sha256Hex(Uint8Array.of(2));
    expect(one).toMatch(/^[0-9a-f]{64}$/);
    expect(one).not.toBe(two);
  });

  it('matches synchronous SHA-256 across empty, short, and multi-block inputs', async () => {
    const enc = new TextEncoder();
    for (const sample of ['', 'abc', 'hunter2', 'a'.repeat(55), 'a'.repeat(56), 'a'.repeat(64), 'é🔐'.repeat(40)]) {
      const bytes = enc.encode(sample);
      expect(sha256HexSync(bytes)).toBe(await sha256Hex(bytes));
    }
  });
});
