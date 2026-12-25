import '@/lib/zodSetup';
import { QueryClientProvider } from '@tanstack/react-query';
import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { Root } from '@/app/Root';
import { wireKeys } from '@/app/keyWiring';
import { restoreSession } from '@/app/persistence';
import { createAppRouter } from '@/app/router';
import { forgetEndedSession, lockVault, signOut } from '@/app/actions';
import { startAutoLock } from '@/app/autoLock';
import { spaced, startLive } from '@/app/live';
import { startSessionCheck } from '@/app/sessionCheck';
import { startOtherSessionsCleanup } from '@/app/otherSessionsCleanup';
import { createDevicesApi } from '@/api/devices';
import { hasDeviceId } from '@/lib/device';
import { createPoliciesApi } from '@/api/policies';
import type { SpaceAccess } from '@/features/spaces/access';
import { spaceAccessKey } from '@/features/spaces/refresh';
import { forgetChainReads } from '@/spaces/chainReads';
import { hasUnsavedItemForm } from '@/features/vault/forms/unsaved';
import { sessionEndedTarget } from '@/app/sessionEnded';
import { takeInviteToken } from '@/features/invite/token';
import { api, onSessionEndedPage, queryClient, session } from '@/app/services';
import { claimTabKey, keepTabKeyAlive, purgeClosedTabKeys } from '@/app/tabKey';
import { vaultCrypto } from '@/crypto-port';
import { I18nProvider } from '@/i18n';
import { installImportWorker } from '@/import/install';
import './styles/index.css';

// Before anything can read the address: an invitation link's token leaves it (features/invite).
takeInviteToken();

// First of all: a closed tab's reload key must not outlive it, so every load of the origin deletes
// the keys of tabs that have gone quiet before anything can use one (see src/app/tabKey.ts).
const purged = purgeClosedTabKeys();

// A person's own choice of theme wins over the system's. Nothing here is a secret.
try {
  const theme = localStorage.getItem('kemlock.theme');
  if (theme === 'light' || theme === 'dark') document.documentElement.dataset['theme'] = theme;
} catch {
  // Storage is blocked: follow the system.
}

// Reading and writing import and export files happens in a worker of its own.
installImportWorker();

const router = createAppRouter({ queryClient, session });
const root = document.getElementById('root');
if (!root) throw new Error('index.html has no #root');

const persistence = { session, api, crypto: vaultCrypto, claimTab: claimTabKey };
// Seals the reload copy of the root key at each unlock, and sets up what stands before this
// browser's sealed stores (`app/keyWiring.ts`).
wireKeys({
  ...persistence,
  behind: () => {
    if (session.getState().status !== 'unlocked') return;
    const next = router.state.location.href;
    void lockVault().then(() => router.navigate({ to: '/unlock', search: { next } }));
  },
});

// A reload keeps the person signed in and the vault open. The route guards read the session
// synchronously, so the router waits for this (a spinner shows meanwhile, and a server that does not
// answer is given up on after a few seconds); on any failure the vault is just shut.
// A purge that did not finish (IndexedDB hung) leaves a closed tab's key possibly in place, so nothing is
// restored: the person signs in. The page does not wait on it for ever.
const restored = purged
  .then((finished) => (finished ? restoreSession(persistence) : session.end()))
  .catch(() => undefined);

// Only once the restore has settled does this page say its tab is open: before that the tab id in
// the storage may be a closed tab's, which must not look alive.
void restored.then(() => keepTabKeyAlive(session));

// A browser that used an earlier version has its device's other sessions ended once, so tokens an old
// closed tab still holds stop working. This session, the device and its key copy stay.
void restored.then(() =>
  startOtherSessionsCleanup({
    session,
    devices: createDevicesApi(api),
    usedBefore: hasDeviceId(),
  }),
);

// An open vault shuts itself after a while idle or out of sight, sooner if a space's policy says so.
let rereadTimeout: () => Promise<void> = async () => undefined;
void restored.then(() => {
  rereadTimeout = startAutoLock({
    session,
    policies: createPoliciesApi(api),
    // A form with unsaved changes is not thrown away because the tab was in the background.
    holdHidden: hasUnsavedItemForm,
    expire: (action) => {
      if (action === 'logOut') {
        void signOut().then(() => router.navigate({ to: '/sign-in' }));
        return;
      }
      // The unlock screen brings the person back to the page they were on.
      const next = router.state.location.href;
      void lockVault().then(() => router.navigate({ to: '/unlock', search: { next } }));
    },
  }).reread;
});

// The server refusing the refresh token ends the session while a page is open: forget what that
// page decrypted and go to the sign-in, keeping the page as `next`. Not before the router is up.
void restored.then(() =>
  onSessionEndedPage(() => {
    forgetEndedSession();
    const { location } = router.state;
    const target = sessionEndedTarget(location);
    if (target) void router.navigate({ ...target, replace: true });
  }),
);

// A session ended from elsewhere takes what is on screen with it, in every tab.
startSessionCheck({ open: () => session.getState().status === 'unlocked', ping: () => api.accountKeys() });

// What another device changes shows here at once: the vault, and the lists a sign-in request, a
// space or an emergency contact changes. Only what is on screen is read again. What may be done in the
// spaces takes requests for each of them, and most changes are to items: with changes coming in one after
// the other it is read again now and then, the less often the more spaces there are.
const LIVE = /^(vault|devices|spaces|security,emergency)(,|$)/;
const readAccess = spaced(
  () => queryClient.invalidateQueries({ queryKey: spaceAccessKey }),
  () => Math.max(10_000, 2_000 * (queryClient.getQueryData<SpaceAccess>(spaceAccessKey)?.spaces ?? 0)),
);
// A space's rules may be what changed, its session timeout among them.
const readTimeout = spaced(() => rereadTimeout(), () => 30_000);
startLive({
  open: () => session.getState().status === 'unlocked',
  subscribe: (listener) => session.subscribe(listener),
  connect: () => api.live(),
  changed: forgetChainReads,
  sync: () => {
    readAccess();
    readTimeout();
    return queryClient.invalidateQueries({ predicate: ({ queryKey }) => LIVE.test(queryKey.join()) });
  },
});

createRoot(root).render(
  <StrictMode>
    <I18nProvider>
      <QueryClientProvider client={queryClient}>
        <Root router={router} restored={restored} />
      </QueryClientProvider>
    </I18nProvider>
  </StrictMode>,
);
