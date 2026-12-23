// What joins the gate before this browser's sealed stores (local/gate.ts) to the session, the
// crypto worker and the server, beside the reload copy of the root key (./persistence.ts). Apart
// from main.tsx, so it is tested with the real crypto port: what crosses here is bytes on one side
// and base64url on the other.
import { decodeB64 } from '@/lib/b64url';
import type { CryptoPort } from '@/crypto-port';
import { localReady, OtherAccountError, resealAgain, setKeyWatch, setResealFinisher } from '@/local/gate';
import { resealJournal } from '@/local/resealJournal';
import { keepRootSealed, type PersistenceDeps } from './persistence';

export interface KeyWiringDeps extends PersistenceDeps {
  crypto: PersistenceDeps['crypto'] & Pick<CryptoPort, 'ownKeyVersion' | 'ownFingerprint' | 'fingerprint'>;
  /** This tab's keys are not the browser's: the vault locks and the unlock page shows. */
  behind(): void;
  journal?: Pick<typeof resealJournal, 'marked' | 'setMarked'> | undefined;
  /** The code that finishes a replacement, downloaded when it is first asked for. */
  loadFinisher?: (() => Promise<{ finishReseal(account: string): Promise<void> }>) | undefined;
}

/** Wires it all to `deps.session`; returns what takes the subscriptions off again. */
export function wireKeys(deps: KeyWiringDeps): () => void {
  const {
    session,
    api,
    crypto,
    behind,
    journal = resealJournal,
    loadFinisher = () => import('@/local/finishReseal'),
  } = deps;
  const stopSealing = keepRootSealed(deps);

  // A key replacement that a reload or a lock cut short is finished as the vault opens again,
  // before anything reads what this browser keeps sealed.
  setResealFinisher(async (account) => (await loadFinisher()).finishReseal(account));

  // The gate asks about one account; the worker and the server answer for whoever is signed in now.
  const only = async <T>(account: string, ask: () => Promise<T>): Promise<T> => {
    const check = () => {
      if (session.getState().userId !== account) throw new OtherAccountError();
    };
    check();
    try {
      return await ask();
    } finally {
      check();
    }
  };
  setKeyWatch({
    held: (account) => only(account, () => crypto.ownKeyVersion()),
    identify: (account) => only(account, () => crypto.ownFingerprint()),
    served: (account) =>
      only(account, async () => {
        const keys = await api.accountKeys();
        return { version: keys.keyVersion, id: await crypto.fingerprint(decodeB64(keys.publicBundle)) };
      }),
    marked: (account) => journal.marked(account),
    mark: (account, keys) => journal.setMarked(account, keys),
    behind,
  });

  let status = session.getState().status;
  const stopWatching = session.subscribe(() => {
    const now = session.getState();
    const opened = now.status === 'unlocked' && status !== 'unlocked';
    status = now.status;
    const account = now.userId;
    if (!opened || !account) return;
    resealAgain();
    void localReady(account).catch(() => undefined);
  });

  return () => {
    stopWatching();
    stopSealing();
    setKeyWatch(undefined);
    setResealFinisher(undefined);
  };
}
