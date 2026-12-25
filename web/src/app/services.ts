// The app's singletons: the API client, the session, and the query cache.
import { QueryClient, queryOptions } from '@tanstack/react-query';
import { createApi } from '@/api/client';
import { vaultCrypto } from '@/crypto-port';
import { beforeAnotherTry, worthAnotherTry } from './retry';
import { createSession, tabStorage } from './session';
import { createTabSealer } from './tabSeal';

// A reload of the tab keeps the person signed in, so the session lives in the tab's storage, its
// tokens sealed under the tab's own key.
export const session = createSession({ storage: tabStorage(), seal: createTabSealer(vaultCrypto) });

// Only a reload of this tab, soon after the page left, takes the session back (see session.ts).
window.addEventListener('pagehide', () => session.leaving());
window.addEventListener('pageshow', (event) => {
  if (event.persisted) session.returned();
});

let sessionEndedHandler: (() => void) | undefined;

/**
 * Called after the session has ended because the server refused the refresh token. The router is
 * made in main.tsx, which services.ts must not import, so main.tsx registers what the page does:
 * forget the decrypted data and go to the sign-in.
 */
export function onSessionEndedPage(handler: () => void): void {
  sessionEndedHandler = handler;
}

export const api = createApi({
  origin: window.location.origin,
  tokens: session.tokenStore,
  dpop: (htm, htu, nonce, accessToken) => vaultCrypto.dpopProof(htm, htu, nonce, accessToken),
  onSessionEnded: () => {
    session.end();
    void vaultCrypto.lock();
    sessionEndedHandler?.();
  },
});

export const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      // Ciphertext and settings change rarely; refetching on focus is enough.
      staleTime: 10_000,
      retry: worthAnotherTry,
      retryDelay: beforeAnotherTry,
    },
  },
});

export const configQuery = queryOptions({
  queryKey: ['config'],
  queryFn: () => api.config(),
  staleTime: 5_000,
});

/** `https://vault.example.org/` -> `vault.example.org`. */
export function hostOf(domain: string | undefined): string {
  if (!domain) return window.location.host;
  try {
    return new URL(domain).host;
  } catch {
    return domain;
  }
}
