import { afterEach, describe, expect, it, vi } from 'vitest';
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
});
