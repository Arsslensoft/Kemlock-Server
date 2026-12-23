import { beforeEach, describe, expect, it, vi } from 'vitest';
import { vaultCrypto } from '@/crypto-port';
import { fakeCalls } from '@/test/fake-crypto';
import { ApiError } from '@/api/errors';
import { onLeaving } from './forget';
import { REVOKE_RETRY_MS, SERVER_SIGN_OUT_MS, forgetEndedSession, keepRevoking, lockVault, signOut } from './actions';
import { queryClient, session } from './services';

beforeEach(() => queryClient.clear());

describe('locking the vault', () => {
  it('drops the decrypted spaces and Sends too, and keeps the config and placement', async () => {
    session.signedIn({ email: 'sam@example.co', userId: 'u', deviceId: 'd', admin: false });
    session.unlocked();
    queryClient.setQueryData(['vault'], []);
    queryClient.setQueryData(['writable-collections'], []);
    queryClient.setQueryData(['spaces'], [{ name: 'decrypted' }]);
    queryClient.setQueryData(['spaces', 'one'], { name: 'decrypted' });
    queryClient.setQueryData(['sends'], [{ linkKey: 'secret' }]);
    queryClient.setQueryData(['config'], { setup: 'complete' });
    queryClient.setQueryData(['placement'], { ready: true });
    await lockVault();
    for (const key of [['vault'], ['writable-collections'], ['spaces'], ['spaces', 'one'], ['sends']]) {
      expect(queryClient.getQueryData(key), key.join('/')).toBeUndefined();
    }
    expect(queryClient.getQueryData(['config'])).toEqual({ setup: 'complete' });
    expect(queryClient.getQueryData(['placement'])).toEqual({ ready: true });
    session.end();
  });

  it('drops what finished changes were given and answered', async () => {
    session.signedIn({ email: 'sam@example.co', userId: 'u', deviceId: 'd', admin: false });
    session.unlocked();
    const change = queryClient.getMutationCache().build(queryClient, {
      mutationFn: async () => ({ left: [{ data: { password: 'secret' } }] }),
    });
    await change.execute(undefined);
    await lockVault();
    expect(queryClient.getMutationCache().getAll()).toEqual([]);
    session.end();
  });

  it('forgets the cached data even when locking the worker fails', async () => {
    const lock = vi.spyOn(vaultCrypto, 'lock').mockRejectedValueOnce(new Error('worker crashed'));
    try {
      session.signedIn({ email: 'sam@example.co', userId: 'u', deviceId: 'd', admin: false });
      session.unlocked();
      queryClient.setQueryData(['vault'], [{ id: 'decrypted item' }]);
      await expect(lockVault()).resolves.toBeUndefined();
      expect(queryClient.getQueryData(['vault'])).toBeUndefined();
    } finally {
      lock.mockRestore();
      session.end();
    }
  });
});

describe('a lock with a write still to be listed', () => {
  it('takes the vault off the screen at once and keeps only the keys until it is done', async () => {
    let finish: () => void = () => undefined;
    let waiting: Promise<void> | undefined = new Promise((resolve) => {
      finish = resolve;
    });
    onLeaving(() => waiting);
    session.signedIn({ email: 'sam@example.co', userId: 'u', deviceId: 'd', admin: false });
    session.unlocked();
    fakeCalls.length = 0;
    const locking = lockVault();
    expect(session.getState().status).toBe('locked');
    expect(fakeCalls).not.toContain('lock');
    finish();
    await locking;
    expect(fakeCalls).toContain('lock');
    waiting = undefined;
    session.end();
  });
});

describe('forgetting what a session decrypted', () => {
  it('drops the cached data and keeps the config routing needs', () => {
    queryClient.setQueryData(['vault'], [{ id: 'previous user item' }]);
    queryClient.setQueryData(['devices', 'list'], []);
    queryClient.setQueryData(['config'], { setup: 'complete' });
    forgetEndedSession();
    expect(queryClient.getQueryData(['vault'])).toBeUndefined();
    expect(queryClient.getQueryData(['devices', 'list'])).toBeUndefined();
    expect(queryClient.getQueryData(['config'])).toEqual({ setup: 'complete' });
  });
});

describe('signing out', () => {
  it('forgets the keys and the session but not the browser keys other accounts and tabs share', async () => {
    session.signedIn({ email: 'sam@example.co', userId: 'u', deviceId: 'd', admin: false });
    fakeCalls.length = 0;
    await signOut();
    expect(session.getState().status).toBe('signed-out');
    expect(fakeCalls).toContain('lock');
    // The DPoP key signs other tabs' requests and the trusted-device key opens other accounts' copies.
    expect(fakeCalls).not.toContain('dpopReset');
    expect(fakeCalls).not.toContain('deviceCopyReset');
  });

  it('still clears the session and cached data when locking the worker fails', async () => {
    const lock = vi.spyOn(vaultCrypto, 'lock').mockRejectedValueOnce(new Error('worker crashed'));
    try {
      session.signedIn({ email: 'sam@example.co', userId: 'u', deviceId: 'd', admin: false });
      session.tokenStore.set({
        access: 'at-1',
        refresh: 'rt-1',
        accessExpiresAt: Date.now() + 3_600_000,
        refreshExpiresAt: Date.now() + 7_200_000,
      });
      queryClient.setQueryData(['vault'], [{ id: 'secret' }]);
      await expect(signOut({ server: false })).resolves.toBeUndefined();
      expect(session.getState().status).toBe('signed-out');
      expect(session.tokenStore.get()).toBeUndefined();
      expect(queryClient.getQueryData(['vault'])).toBeUndefined();
    } finally {
      lock.mockRestore();
    }
  });

  describe('on the server', () => {
    const held = () => ({
      access: 'at-1',
      refresh: 'rt-1',
      accessExpiresAt: Date.now() + 3_600_000,
      refreshExpiresAt: Date.now() + 7_200_000,
    });

    it('locks keys and clears the session immediately, then ends the session on the server in the background', async () => {
      const seen: Array<{ status: string; locked: boolean }> = [];
      const fetched = vi.fn(async (_url: string, _init?: RequestInit) => {
        seen.push({ status: session.getState().status, locked: fakeCalls.includes('lock') });
        return new Response(null, { status: 204 });
      });
      vi.stubGlobal('fetch', fetched);
      try {
        session.signedIn({ email: 'sam@example.co', userId: 'u', deviceId: 'device-1', admin: false });
        session.tokenStore.set(held());
        fakeCalls.length = 0;
        await signOut();
        expect(session.getState().status).toBe('signed-out');
        expect(session.tokenStore.get()).toBeUndefined();
        expect(fakeCalls).toContain('lock');
        await vi.waitFor(() => expect(fetched).toHaveBeenCalledOnce());
        const [url, init] = fetched.mock.calls[0] ?? [];
        expect(url).toBe('/kem/v1/auth/sign-out');
        expect(init?.method).toBe('POST');
        expect((init?.headers as Record<string, string>)['Authorization']).toBe('DPoP at-1');
        // Keys were locked and the UI session cleared before the server call even ran.
        expect(seen).toEqual([{ status: 'signed-out', locked: true }]);
      } finally {
        vi.unstubAllGlobals();
      }
    });

    it('signs out here immediately even when the server cannot be reached', async () => {
      const fetched = vi.fn(async () => {
        throw new Error('offline');
      });
      vi.stubGlobal('fetch', fetched);
      try {
        session.signedIn({ email: 'sam@example.co', userId: 'u', deviceId: 'device-1', admin: false });
        session.tokenStore.set(held());
        await expect(signOut()).resolves.toBeUndefined();
        expect(session.getState().status).toBe('signed-out');
      } finally {
        vi.unstubAllGlobals();
      }
    });

    it('does not wait on a server that does not answer, and swallows a late rejection after timeout', async () => {
      vi.useFakeTimers();
      let rejectFirst: (err: unknown) => void = () => undefined;
      const fetched = vi
        .fn()
        .mockImplementationOnce(
          () =>
            new Promise<Response>((_, reject) => {
              rejectFirst = reject;
            }),
        )
        .mockResolvedValue(new Response(null, { status: 204 }));
      vi.stubGlobal('fetch', fetched);
      try {
        session.signedIn({ email: 'sam@example.co', userId: 'u', deviceId: 'device-1', admin: false });
        session.tokenStore.set(held());
        // Resolves immediately without waiting SERVER_SIGN_OUT_MS.
        await signOut();
        expect(session.getState().status).toBe('signed-out');
        await vi.advanceTimersByTimeAsync(SERVER_SIGN_OUT_MS);
        // Late rejection after timeout must not become an unhandled rejection.
        rejectFirst(new Error('network reset'));
        await vi.advanceTimersByTimeAsync(REVOKE_RETRY_MS[0] ?? 0);
        expect(fetched).toHaveBeenCalledTimes(2);
      } finally {
        vi.unstubAllGlobals();
        vi.useRealTimers();
      }
    });

    it('does not ask when the server has just ended the session, or nobody is signed in', async () => {
      const fetched = vi.fn(async () => new Response(null, { status: 204 }));
      vi.stubGlobal('fetch', fetched);
      try {
        session.signedIn({ email: 'sam@example.co', userId: 'u', deviceId: 'device-1', admin: false });
        session.tokenStore.set(held());
        await signOut({ server: false });
        await signOut();
        expect(fetched).not.toHaveBeenCalled();
      } finally {
        vi.unstubAllGlobals();
      }
    });
  });
});

describe('a sign-out the server did not answer', () => {
  const held = () => ({
    access: 'at-1',
    refresh: 'rt-1',
    accessExpiresAt: Date.now() + 3_600_000,
    refreshExpiresAt: Date.now() + 7_200_000,
  });

  it('asks the server again in the background, with the tokens the session had', async () => {
    vi.useFakeTimers();
    const fetched = vi
      .fn<(_url: string, _init?: RequestInit) => Promise<Response>>()
      .mockImplementationOnce(() => new Promise<Response>(() => undefined))
      .mockResolvedValue(new Response(null, { status: 204 }));
    vi.stubGlobal('fetch', fetched);
    try {
      session.signedIn({ email: 'sam@example.co', userId: 'u', deviceId: 'device-1', admin: false });
      session.tokenStore.set(held());
      await signOut();
      // Signed out here at once, with the tokens gone from the page's own client.
      expect(session.getState().status).toBe('signed-out');
      expect(session.tokenStore.get()).toBeUndefined();
      await vi.advanceTimersByTimeAsync(SERVER_SIGN_OUT_MS);
      expect(fetched).toHaveBeenCalledTimes(1);
      await vi.advanceTimersByTimeAsync(REVOKE_RETRY_MS[0] ?? 0);
      expect(fetched).toHaveBeenCalledTimes(2);
      const [url, init] = fetched.mock.calls[1] ?? [];
      expect(url).toBe('/kem/v1/auth/sign-out');
      expect((init?.headers as Record<string, string>)['Authorization']).toBe('DPoP at-1');
      // It worked: nothing more is asked.
      await vi.advanceTimersByTimeAsync(REVOKE_RETRY_MS.reduce((a, b) => a + b, 0));
      expect(fetched).toHaveBeenCalledTimes(2);
    } finally {
      vi.unstubAllGlobals();
      vi.useRealTimers();
    }
  });

  it('stops when the person signs in again', async () => {
    vi.useFakeTimers();
    const fetched = vi
      .fn<(_url: string, _init?: RequestInit) => Promise<Response>>()
      .mockImplementationOnce(() => new Promise<Response>(() => undefined))
      .mockResolvedValue(new Response(null, { status: 204 }));
    vi.stubGlobal('fetch', fetched);
    try {
      session.signedIn({ email: 'sam@example.co', userId: 'u', deviceId: 'device-1', admin: false });
      session.tokenStore.set(held());
      await signOut();
      expect(session.getState().status).toBe('signed-out');
      // A new sign-in before the timeout or retry: no retry is made for the old session.
      session.signedIn({ email: 'sam@example.co', userId: 'u', deviceId: 'device-1', admin: false });
      await vi.advanceTimersByTimeAsync(SERVER_SIGN_OUT_MS + REVOKE_RETRY_MS.reduce((a, b) => a + b, 0));
      // Only the initial background attempt ran before the new sign-in; zero retries fired.
      expect(fetched).toHaveBeenCalledTimes(1);
    } finally {
      session.end();
      vi.unstubAllGlobals();
      vi.useRealTimers();
    }
  });

  it('keeps trying after a failure, and stops at the server’s answer', async () => {
    vi.useFakeTimers();
    try {
      const attempt = vi
        .fn<() => Promise<unknown>>()
        .mockRejectedValueOnce(new Error('offline'))
        .mockRejectedValueOnce(new ApiError(503, undefined))
        .mockRejectedValueOnce(new ApiError(401, undefined));
      keepRevoking(attempt, [10, 20, 30, 40]);
      await vi.advanceTimersByTimeAsync(10);
      expect(attempt).toHaveBeenCalledTimes(1);
      await vi.advanceTimersByTimeAsync(20);
      expect(attempt).toHaveBeenCalledTimes(2);
      await vi.advanceTimersByTimeAsync(30);
      expect(attempt).toHaveBeenCalledTimes(3);
      // A 401 says the session is gone: that is the end.
      await vi.advanceTimersByTimeAsync(1000);
      expect(attempt).toHaveBeenCalledTimes(3);
    } finally {
      vi.useRealTimers();
    }
  });

  it('makes no more tries once a new session began', async () => {
    vi.useFakeTimers();
    try {
      const attempt = vi.fn<() => Promise<unknown>>().mockRejectedValue(new Error('offline'));
      let cancelled = false;
      const finished = vi.fn();
      keepRevoking(attempt, [10, 10, 10], () => cancelled, finished);
      await vi.advanceTimersByTimeAsync(10);
      expect(attempt).toHaveBeenCalledTimes(1);
      cancelled = true;
      await vi.advanceTimersByTimeAsync(1000);
      expect(attempt).toHaveBeenCalledTimes(1);
      expect(finished).toHaveBeenCalledOnce();
    } finally {
      vi.useRealTimers();
    }
  });

  it('gives up when the delays run out', async () => {
    vi.useFakeTimers();
    try {
      const attempt = vi.fn<() => Promise<unknown>>().mockRejectedValue(new Error('offline'));
      keepRevoking(attempt, [10, 10]);
      await vi.advanceTimersByTimeAsync(1000);
      expect(attempt).toHaveBeenCalledTimes(2);
    } finally {
      vi.useRealTimers();
    }
  });
});
