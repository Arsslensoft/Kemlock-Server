import { afterEach, describe, expect, it, vi } from 'vitest';
import { type Tokens, createApi } from '@/api/client';
import { jsonResponse, problem } from '@/test/render';
import { SESSION_CHECK_MS, startSessionCheck } from './sessionCheck';

afterEach(() => {
  vi.useRealTimers();
});

describe('asking whether the session still stands', () => {
  it('asks at focus and every minute while the vault is open, and not otherwise', async () => {
    vi.useFakeTimers();
    let open = true;
    const ping = vi.fn(async () => undefined);
    const stop = startSessionCheck({ open: () => open, ping });
    window.dispatchEvent(new Event('focus'));
    expect(ping).toHaveBeenCalledTimes(1);
    await vi.advanceTimersByTimeAsync(SESSION_CHECK_MS);
    expect(ping).toHaveBeenCalledTimes(2);
    open = false;
    window.dispatchEvent(new Event('focus'));
    await vi.advanceTimersByTimeAsync(SESSION_CHECK_MS);
    expect(ping).toHaveBeenCalledTimes(2);
    stop();
  });

  it('ends nothing while the tokens are being replaced, and uses the new ones after', async () => {
    let tokens: Tokens | undefined = { access: 'old', refresh: 'r', accessExpiresAt: 1e15, refreshExpiresAt: 1e15 };
    const ended = vi.fn();
    const fetch = vi.fn(async (_url: unknown, init?: RequestInit) =>
      (init?.headers as Record<string, string> | undefined)?.['Authorization'] === 'DPoP new'
        ? jsonResponse({})
        : problem(401, 'session-ended', {}, { 'WWW-Authenticate': 'DPoP error="invalid_token"' }),
    );
    const api = createApi({
      origin: 'https://vault.example.org',
      fetch: fetch as unknown as typeof globalThis.fetch,
      dpop: async () => 'proof',
      onSessionEnded: ended,
      tokens: {
        get: () => tokens,
        set: (next) => {
          tokens = next;
        },
        clear: () => {
          tokens = undefined;
        },
      },
    });
    const release = api.holdSession();
    const stop = startSessionCheck({ open: () => true, ping: () => api.accountKeys() });
    window.dispatchEvent(new Event('focus'));
    // The call, and the renewal it asks for, both refused.
    await vi.waitFor(() => expect(fetch).toHaveBeenCalledTimes(2));
    await expect(api.accountKeys()).rejects.toThrow();
    expect(ended).not.toHaveBeenCalled();
    tokens = { ...(tokens as Tokens), access: 'new' };
    release();
    await expect(api.accountKeys()).resolves.toEqual({});
    expect(ended).not.toHaveBeenCalled();
    stop();
  });
});
