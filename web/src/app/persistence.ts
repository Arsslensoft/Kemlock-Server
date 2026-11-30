// Keeping the vault open across a reload of the tab. No React in here, so it is tested with fakes.
//
//   keepRootSealed: whenever the vault opens, by any road (password, passkey, Recovery Kit, device
//                   approval, single sign-on, a new account), the worker seals the root key under
//                   this tab's own non-extractable key (never the trusted-device key: src/app/tabKey.ts
//                   deletes it once the tab has been silent for longer than a reload takes) and the
//                   sealed blob goes into the tab's storage. One subscription to the session covers
//                   every unlock path;
//   restoreSession: at start, before the router decides where a page may go, takes back the tokens
//                   and, if a sealed copy is there, opens it and opens the vault with it.
//
// The sealed blob opens only in this browser, for this tab, account, device and key version, and only
// inside the worker. If it does not open (the browser's key was reset, the key version moved on,
// the blob is damaged, the server is out of reach) the copy is dropped and the vault stays shut:
// the master password opens it. A shut vault is the safe failure, never a signed-out one, unless
// the server itself says the session is over.
import type { Api } from '@/api/client';
import type { Session } from '@/app/session';
import type { CryptoPort } from '@/crypto-port';
import { decodeB64, encodeB64 } from '@/lib/b64url';

export interface PersistenceDeps {
  session: Session;
  /** Where the key version and the sealed private keys come from. */
  api: Pick<Api, 'accountKeys'>;
  crypto: Pick<CryptoPort, 'deviceCopySeal' | 'deviceCopyOpen' | 'unlockWithRoot' | 'release' | 'lock'>;
  /**
   * Marks the restored tab as open (its key stamped, its lock held), called as soon as the restore has
   * opened its tokens and before the network call that follows, so a slow server does not leave the
   * tab's key to another page's cleanup.
   */
  claimTab?: ((tabId: string) => Promise<void>) | undefined;
}

/** Seals the open vault's root key for this tab, unless it already is. Never throws. */
async function sealRoot({ session, api, crypto }: PersistenceDeps): Promise<void> {
  const { userId, deviceId } = session.getState();
  if (!userId || !deviceId) return;
  // A restore opened the vault from a copy that is still there: nothing to redo.
  if (session.sealedRoot.get()) return;
  try {
    const { keyVersion } = await api.accountKeys();
    const tabId = session.tabId();
    const sealed = await crypto.deviceCopySeal(userId, deviceId, keyVersion, tabId);
    // The vault may have been shut, or another account opened, while this waited.
    const now = session.getState();
    if (now.status !== 'unlocked' || now.userId !== userId || now.deviceId !== deviceId) return;
    if (session.currentTab() !== tabId) return;
    session.sealedRoot.set({ sealed: encodeB64(sealed), keyVersion });
  } catch {
    // No copy, so a reload asks for the master password. That is the cost, not a failure.
  }
}

/** Starts sealing a copy each time the vault opens. Returns the function that stops it. */
export function keepRootSealed(deps: PersistenceDeps): () => void {
  let previous = deps.session.getState().status;
  return deps.session.subscribe(() => {
    const { status } = deps.session.getState();
    const opened = status === 'unlocked' && previous !== 'unlocked';
    previous = status;
    if (opened) void sealRoot(deps);
  });
}

/** How long a restore may take before the vault is left shut and the page shows. */
export const RESTORE_TIMEOUT_MS = 5000;

/**
 * Brings back this tab's session: the tokens with the vault shut, then, when a sealed copy of the
 * root key is there, the open vault. Settles before the first page is chosen, and never later than
 * `timeoutMs`: a server that does not answer leaves the vault shut (the master password opens it),
 * and a restore that finishes after that cannot open it behind the person's back.
 */
export async function restoreSession(
  deps: PersistenceDeps,
  timeoutMs: number = RESTORE_TIMEOUT_MS,
): Promise<void> {
  let late = false;
  let timer: ReturnType<typeof setTimeout> | undefined;
  const limit = new Promise<void>((resolve) => {
    timer = setTimeout(() => {
      late = true;
      // The copy is not trusted any more than a shut vault is: a reload asks for the password.
      deps.session.sealedRoot.clear();
      resolve();
    }, timeoutMs);
  });
  try {
    await Promise.race([restore(deps, () => late), limit]);
  } finally {
    clearTimeout(timer);
  }
}

async function restore(deps: PersistenceDeps, isLate: () => boolean): Promise<void> {
  const { session, api, crypto } = deps;
  // Track any external session transition (manual unlock, lock, sign-out, new sign-in) so a late
  // restore never overwrites or locks a session the user already took over.
  let epoch = 0;
  const stopWatching = session.subscribe(() => {
    epoch += 1;
  });
  try {
    const beforeRestore = epoch;
    if (!(await session.restore())) return;
    if (isLate()) {
      // Only end the session if no newer transition happened while `restore()` was in flight.
      if (epoch === beforeRestore + 1 && session.getState().status === 'locked') {
        session.end();
      }
      return;
    }
    const afterRestore = epoch;
    const stale = () => isLate() || epoch !== afterRestore;

    const claimed = session.currentTab();
    if (claimed && deps.claimTab) await deps.claimTab(claimed).catch(() => undefined);
    if (stale()) return;

    const held = session.sealedRoot.get();
    if (!held) return;
    const { userId, deviceId } = session.getState();
    const tabId = session.currentTab();
    if (!userId || !deviceId || !tabId) return;

    let root: Uint8Array | undefined;
    try {
      // Also where an expired access token is refreshed; a refresh the server refuses ends the session.
      const keys = await api.accountKeys();
      if (stale()) return;

      root = await crypto.deviceCopyOpen(userId, deviceId, keys.keyVersion, decodeB64(held.sealed), tabId);
      if (stale()) {
        await crypto.release(root).catch(() => undefined);
        root = undefined;
        return;
      }

      await crypto.unlockWithRoot(userId, root, {
        keyVersion: keys.keyVersion,
        ...(keys.sealedPrivateKeys ? { sealedPrivateKeys: decodeB64(keys.sealedPrivateKeys) } : {}),
      });
      root = undefined;
    } catch {
      if (root) await crypto.release(root).catch(() => undefined);
      if (epoch === afterRestore) session.sealedRoot.clear();
      return;
    }

    if (stale()) {
      // Only lock the worker if the session is still the locked one we restored (i.e. the user has
      // NOT manually unlocked or started a new session after the restore timeout).
      if (epoch === afterRestore && session.getState().status === 'locked') {
        await crypto.lock().catch(() => undefined);
      }
      return;
    }
    session.unlocked();
  } finally {
    stopWatching();
  }
}
