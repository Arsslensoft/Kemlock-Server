import { afterEach, describe, expect, it, vi } from 'vitest';
import { problem } from '@/test/render';

afterEach(() => {
  vi.unstubAllGlobals();
});

const refused = () => problem(401, 'session-ended', {}, { 'WWW-Authenticate': 'DPoP error="invalid_token"' });

/** A tab: its own modules, signed in and unlocked, wired as main.tsx wires a page. */
async function openTab() {
  vi.resetModules();
  const { vaultCrypto } = await import('@/crypto-port');
  const { api, onSessionEndedPage, queryClient, session } = await import('./services');
  const { forgetEndedSession } = await import('./actions');
  const { startSessionCheck } = await import('./sessionCheck');
  const { onForget } = await import('./forget');
  const lock = vi.spyOn(vaultCrypto, 'lock');
  const forgot = vi.fn();
  onForget(forgot);
  onSessionEndedPage(forgetEndedSession);
  const soon = Date.now() + 600_000;
  session.tokenStore.set({ access: 'a', refresh: 'r', accessExpiresAt: soon, refreshExpiresAt: soon });
  session.signedIn({ email: 'sam@example.co', userId: 'u', deviceId: 'd', admin: false });
  session.tokenStore.set({ access: 'a', refresh: 'r', accessExpiresAt: soon, refreshExpiresAt: soon });
  session.unlocked();
  queryClient.setQueryData(['vault'], [{ password: 'secret' }]);
  const stop = startSessionCheck({ open: () => session.getState().status === 'unlocked', ping: () => api.accountKeys() });
  return { session, queryClient, lock, forgot, stop };
}

describe('a session ended from elsewhere', () => {
  it('drops the keys and the screen in every tab once the renewal is refused', async () => {
    const fetch = vi.fn(async () => refused());
    vi.stubGlobal('fetch', fetch);
    const tabs = [await openTab(), await openTab()];
    window.dispatchEvent(new Event('focus'));
    await vi.waitFor(() => {
      for (const tab of tabs) {
        expect(tab.session.getState().status).toBe('signed-out');
        expect(tab.lock).toHaveBeenCalled();
        expect(tab.forgot).toHaveBeenCalled();
        expect(tab.queryClient.getQueryData(['vault'])).toBeUndefined();
      }
    });
    for (const tab of tabs) tab.stop();
  });
});
