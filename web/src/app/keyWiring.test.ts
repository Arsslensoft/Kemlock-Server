// The wiring as main.tsx makes it, with the real gate and the real crypto port over a worker that
// takes what the real one takes: a mix-up of text and bytes, or of accounts, fails here.
import { afterEach, describe, expect, it, vi } from 'vitest';
import { CryptoError, type CryptoApi } from '@/crypto/types';
import { encodeB64 } from '@/lib/b64url';
import { type KeyMark, OtherAccountError, withKeys } from '@/local/gate';
// Not `@/crypto-port`, which is the fake under test: this one is the port the app runs.
import { fromWorker } from '../crypto-port';
import { isStranded } from '@/lib/stranded';
import { type KeyWiringDeps, wireKeys } from './keyWiring';
import { createSession } from './session';

const A = '11111111-1111-4111-8111-111111111111';
const B = '33333333-3333-4333-8333-333333333333';
const DEVICE = '22222222-2222-4222-8222-222222222222';

// Bytes whose base64url has both of its own characters, so nothing else passes for it.
const BUNDLE = encodeB64(new Uint8Array([0xfb, 0xef, 0xbe, 0xff, 0x01]));
const OTHER = encodeB64(new Uint8Array([0xfa, 0xef, 0xbe, 0xff, 0x02]));

const print = (bundle: string) => `fingerprint of ${bundle}`;

/** A worker holding version 1 of the keys `BUNDLE` is the public half of. */
const worker = {
  ownKeyVersion: async () => 1,
  ownFingerprint: async () => print(BUNDLE),
  // The worker takes base64url text, and only that.
  fingerprint: async (bundle: string) => {
    if (typeof bundle !== 'string') throw new CryptoError('invalid');
    return print(bundle);
  },
  deviceCopySeal: async () => encodeB64(new Uint8Array([1, 2, 3])),
} as unknown as CryptoApi;

let stop: (() => void) | undefined;
afterEach(() => stop?.());

interface Setup {
  said?: KeyMark;
  served?: { keyVersion: number; publicBundle: string };
  pending?: boolean;
  loadFinisher?: KeyWiringDeps['loadFinisher'];
}

function setup({ said, served = { keyVersion: 1, publicBundle: BUNDLE }, pending = false, loadFinisher }: Setup = {}) {
  const marks: KeyMark[] = said ? [said] : [];
  const session = createSession();
  const behind = vi.fn();
  const api = { accountKeys: vi.fn(async () => served as never) };
  stop = wireKeys({
    session,
    api,
    crypto: fromWorker(worker),
    behind,
    journal: {
      pending: async () => pending,
      marked: async () => marks.at(-1),
      setMarked: async (_account, keys) => void marks.push(keys),
    },
    loadFinisher,
  });
  const signIn = (userId: string) =>
    session.signedIn({ email: 'sam@example.co', userId, deviceId: DEVICE, admin: false });
  signIn(A);
  session.unlocked();
  return { session, api, marks, behind, signIn };
}

describe('what the gate is told of the keys', () => {
  it('knows the served keys for its own, and says them', async () => {
    const { marks, behind } = setup({ said: { version: 2, id: print(OTHER) } });
    await expect(withKeys(A, async () => 'kept')).resolves.toBe('kept');
    expect(marks.at(-1)).toEqual({ version: 1, id: print(BUNDLE) });
    expect(behind).not.toHaveBeenCalled();
  });

  it('locks where the server has others', async () => {
    const replaced = { version: 2, id: print(OTHER) };
    const { marks, behind } = setup({ said: replaced, served: { keyVersion: 2, publicBundle: OTHER } });
    await expect(withKeys(A, async () => 'kept')).rejects.toThrow('the account keys were replaced');
    expect(behind).toHaveBeenCalled();
    expect(marks).toEqual([replaced]);
  });

  it('says nothing of one account with the keys of another', async () => {
    const { marks, behind, signIn } = setup();
    await withKeys(A, async () => undefined);
    const said = [...marks];
    signIn(B);
    const run = vi.fn(async () => 'kept');
    await expect(withKeys(A, run)).rejects.toBeInstanceOf(OtherAccountError);
    expect(run).not.toHaveBeenCalled();
    expect(behind).not.toHaveBeenCalled();
    expect(marks).toEqual(said);
  });

  it('nor where the other signs in while the server is asked', async () => {
    const before = { version: 2, id: print(OTHER) };
    const { api, marks, signIn } = setup({ said: before });
    api.accountKeys.mockImplementation(async () => {
      signIn(B);
      return { keyVersion: 1, publicBundle: BUNDLE } as never;
    });
    await expect(withKeys(A, async () => 'kept')).rejects.toBeInstanceOf(OtherAccountError);
    expect(marks).toEqual([before]);
  });
});

describe('a key replacement cut short', () => {
  const gone = () => Promise.reject(new TypeError('Failed to fetch dynamically imported module'));

  it('needs no code where nothing was left', async () => {
    const loadFinisher = vi.fn(gone);
    setup({ loadFinisher });
    await expect(withKeys(A, async () => 'kept')).resolves.toBe('kept');
    expect(loadFinisher).not.toHaveBeenCalled();
    expect(isStranded()).toBe(false);
  });

  it('says so where what finishes it is gone from the server', async () => {
    setup({ pending: true, loadFinisher: gone });
    const run = vi.fn(async () => 'kept');
    await expect(withKeys(A, run)).rejects.toThrow('dynamically imported');
    expect(run).not.toHaveBeenCalled();
    expect(isStranded()).toBe(true);
  });

  it('is finished before anything is read', async () => {
    const order: string[] = [];
    const finishReseal = vi.fn(async (account: string) => void order.push(`finished ${account}`));
    setup({ pending: true, loadFinisher: async () => ({ finishReseal }) });
    await withKeys(A, async () => void order.push('read'));
    expect(order).toEqual([`finished ${A}`, 'read']);
    expect(isStranded()).toBe(false);
  });
});
