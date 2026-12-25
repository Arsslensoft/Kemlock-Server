import { describe, expect, it } from 'vitest';
import { messages } from '@/i18n';
import { describeError } from './errors';
import { ApiErrorFixture } from './lib.fixture';

const words = (slug: string, extra: Record<string, unknown> = {}) => describeError(ApiErrorFixture(409, slug, extra));

describe('a refusal the server names', () => {
  it.each([
    ['not-found', 'error.notFound'],
    ['item-too-large', 'error.itemTooLarge'],
    ['stale-key-version', 'space.error.staleKey'],
    ['space-chain-conflict', 'space.error.chainConflict'],
    ['overloaded', 'error.overloaded'],
    ['upload-interrupted', 'error.uploadBroke'],
  ])('%s gets its own sentence', (slug, id) => {
    expect(words(slug).id).toBe(id);
    expect(messages).toHaveProperty([id]);
  });

  it('is read from the detail where the code is a general one', () => {
    expect(words('invalid-request', { detail: 'nested collections must be deleted first' }).id).toBe(
      'error.nestedCollections',
    );
    expect(words('invalid-request', { detail: 'bad field' }).id).toBe('error.generic');
    expect(words('invalid-dpop-proof', { detail: "iat is too far from the server's clock" }).id).toBe('error.clock');
    expect(words('invalid-dpop-proof', { detail: 'bad signature' }).id).toBe('error.generic');
  });

  it("names the vault's home server when the answer does", () => {
    expect(words('send-home-unavailable', { home: 'https://vault.example' })).toEqual({
      id: 'error.sendHomeAt',
      values: { home: 'https://vault.example' },
    });
    expect(words('send-home-unavailable').id).toBe('error.sendHome');
  });

  it('that has none is still "something went wrong"', () => {
    expect(words('something-new').id).toBe('error.generic');
  });
});
