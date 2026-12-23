import { type Tokens, createApi } from '@/api/client';
import { createDevicesApi } from '@/api/devices';
import { ApiError } from '@/api/errors';
import { clearCopiedSecret } from '@/lib/clipboard';
import { forgetLoaded, beforeLeaving } from './forget';
import { vaultCrypto } from '@/crypto-port';
import { forgetGrant } from '@/features/admin/reauth';
import { queryClient, session } from './services';

/** How long signing out waits for the server before switching to background retries. */
export const SERVER_SIGN_OUT_MS = 3000;

/** Cached answers that hold no secret and that routing needs before anyone is signed in. */
const KEPT_QUERIES = new Set(['config', 'placement']);

/** Drops every cached answer that may hold decrypted data (items, spaces, Sends, settings). */
function forgetCachedData(): void {
  queryClient.removeQueries({
    predicate: (query) => !KEPT_QUERIES.has(String(query.queryKey[0])),
  });
  // A finished save or restore keeps what it was given and what it answered.
  queryClient.getMutationCache().clear();
}

/** Forgets the keys but keeps the tokens: the master password opens the vault again. */
export async function lockVault(): Promise<void> {
  // A write made a moment ago is listed while the keys are still here.
  const last = beforeLeaving();
  // First, so that nothing syncs the vault while the keys go, and nothing of it stays on screen
  // while that write is waited for.
  session.locked();
  // A password or code copied from the vault does not stay on the clipboard of a locked one.
  void clearCopiedSecret();
  if (last) await last;
  // Before the worker answers, so a lock that fails still leaves nothing decrypted in the page.
  forgetLoaded();
  forgetCachedData();
  // An admin step-up stays with the keys: locking drops it too.
  forgetGrant();
  await vaultCrypto.lock().catch(() => undefined);
}

/**
 * The server ended the session (the refresh token was refused): the page still holds the last
 * user's decrypted items, and the next sign-in in this tab must not see them.
 */
export function forgetEndedSession(): void {
  void clearCopiedSecret();
  forgetLoaded();
  forgetCachedData();
  forgetGrant();
}

/** How long, after each failure, signing out waits before it asks the server to end the session again. */
export const REVOKE_RETRY_MS: readonly number[] = [5_000, 20_000, 60_000, 300_000, 900_000];

/** Whether a failed sign-out call may work later: the network or the server, not an answer. */
function worthRetrying(error: unknown): boolean {
  if (error instanceof ApiError) return error.status >= 500 || error.status === 408 || error.status === 429;
  return true;
}

/**
 * Keeps asking the server to end a session after the person was signed out here without it
 * answering: until one try works, the server refuses (the session is gone or never was), the
 * delays run out, or `cancelled` says so. Only a page that stays open can do this; the tokens it
 * holds are in this closure and nowhere else. `finished` runs once, whichever way it stops.
 */
export function keepRevoking(
  attempt: () => Promise<unknown>,
  delays: readonly number[] = REVOKE_RETRY_MS,
  /** Says the tries are no longer wanted (a new session began): none is made after it. */
  cancelled: () => boolean = () => false,
  /** Called once when no more tries will be made, whatever the reason. */
  finished: () => void = () => undefined,
): void {
  const [next, ...rest] = delays;
  if (next === undefined) {
    finished();
    return;
  }
  setTimeout(() => {
    if (cancelled()) {
      finished();
      return;
    }
    attempt().then(
      () => finished(),
      (error: unknown) => {
        if (worthRetrying(error)) keepRevoking(attempt, rest, cancelled, finished);
        else finished();
      },
    );
  }, next);
}

/** A detached API client holding the captured tokens from a session that is signing out. */
function createDetachedDevicesApi(held: Tokens) {
  let tokens: Tokens | undefined = held;
  const detached = createApi({
    origin: window.location.origin,
    tokens: {
      get: () => tokens,
      set: (next) => {
        tokens = next;
      },
      clear: () => {
        tokens = undefined;
      },
    },
    dpop: (htm, htu, nonce, accessToken) => vaultCrypto.dpopProof(htm, htu, nonce, accessToken),
    onSessionEnded: () => {
      tokens = undefined;
    },
  });
  return {
    devices: createDevicesApi(detached),
    hasTokens: () => tokens !== undefined,
  };
}

/**
 * Ends this device's session on the server in the background using the tokens captured before the
 * local session was cleared, so its refresh token stops working without ever delaying locking WASM
 * keys or clearing UI state. A server that is slow or out of reach is retried in the background
 * until it answers, the delays run out, or the person signs in again.
 */
async function endOnServer(held: Tokens): Promise<void> {
  let cancelled = false;
  const stop = session.subscribe(() => {
    if (session.getState().status !== 'signed-out') cancelled = true;
  });

  const { devices, hasTokens } = createDetachedDevicesApi(held);
  let timer: ReturnType<typeof setTimeout> | undefined;
  // Handle rejections directly on `first` so a late failure after timeout never becomes an
  // unhandled promise rejection.
  const first = devices.endSession().then(
    () => ({ ok: true as const }),
    (error: unknown) => ({ ok: false as const, error }),
  );
  let shouldRetry = false;
  try {
    const outcome = await Promise.race([
      first,
      new Promise<{ ok: 'timeout' }>((resolve) => {
        timer = setTimeout(() => resolve({ ok: 'timeout' }), SERVER_SIGN_OUT_MS);
      }),
    ]);
    if (!cancelled) {
      if (outcome.ok === 'timeout') shouldRetry = true;
      else if (!outcome.ok && worthRetrying(outcome.error) && hasTokens()) shouldRetry = true;
    }
  } finally {
    clearTimeout(timer);
  }

  if (!shouldRetry || cancelled) {
    stop();
    return;
  }

  const retryClient = createDetachedDevicesApi(held);
  keepRevoking(
    () => (retryClient.hasTokens() ? retryClient.devices.endSession() : Promise.resolve()),
    REVOKE_RETRY_MS,
    () => cancelled,
    stop,
  );
}

/**
 * Locks the keys and forgets the local session immediately, and notifies the server in the
 * background so the refresh token stops working without holding up sign-out. The browser's DPoP
 * key and trusted-device key are left alone: they are shared by every account and every tab of
 * this browser, so resetting them would sign other tabs out and break other accounts' trusted
 * copies (the server unbinds this device's DPoP key when it ends the session). With `server: false`
 * the server is not asked, for callers that have just had the server end this session (a device
 * removed from Devices, an account erased).
 */
export async function signOut(options: { server?: boolean } = {}): Promise<void> {
  void clearCopiedSecret();
  const shouldEndOnServer = options.server !== false && session.getState().status !== 'signed-out';
  const last = shouldEndOnServer ? beforeLeaving() : undefined;
  if (last) {
    // The vault is off the screen while what still has to be listed is waited for.
    session.locked();
    await last;
  }
  const held = shouldEndOnServer ? session.tokenStore.get() : undefined;
  // Clear local UI/session state first so a failing worker lock cannot leave the session open.
  forgetLoaded();
  session.end();
  forgetGrant();
  queryClient.clear();
  await vaultCrypto.lock().catch(() => undefined);
  if (shouldEndOnServer && held) void endOnServer(held);
}
