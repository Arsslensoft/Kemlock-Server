import { describe, expect, it } from 'vitest';
import { ApiError, NetworkError } from '@/api/errors';
import { beforeAnotherTry, worthAnotherTry } from './retry';

const limited = (retryAfter?: number) =>
  new ApiError(429, { type: 'urn:kemlock:problem:rate-limited', title: 'Too many', status: 429, retryAfter } as never);

describe('a read that failed', () => {
  it('is tried twice more when the network or the server had trouble', () => {
    for (const error of [new NetworkError('gone'), new ApiError(503, undefined)]) {
      expect(worthAnotherTry(0, error)).toBe(true);
      expect(worthAnotherTry(1, error)).toBe(true);
      expect(worthAnotherTry(2, error)).toBe(false);
      expect([0, 1].map((n) => beforeAnotherTry(n, error))).toEqual([1000, 2000]);
    }
  });

  it('is not tried again when the server answered', () => {
    for (const error of [new ApiError(404, undefined), new ApiError(403, undefined), new Error('a bug')])
      expect(worthAnotherTry(0, error)).toBe(false);
  });

  it('waits as long as the server said after too many requests', () => {
    expect(worthAnotherTry(0, limited(12))).toBe(true);
    expect(beforeAnotherTry(0, limited(12))).toBe(12_000);
    expect(worthAnotherTry(2, limited(12))).toBe(false);
  });

  it('does not wait for a long pause, or one of unknown length', () => {
    expect(worthAnotherTry(0, limited(900))).toBe(false);
    expect(worthAnotherTry(0, limited())).toBe(false);
  });
});
