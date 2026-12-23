// Pwned Passwords by k-anonymity (haveibeenpwned.com/API/v3#PwnedPasswords): the browser hashes a
// password with SHA-1, sends only the first 5 hex characters, asks for padded answers so the
// response size doesn't give the prefix's real size away, and looks for the rest of the hash in
// what comes back. The password and the rest of its hash never leave the page.
//
// The server's CSP allows exactly one origin besides itself: connect-src 'self'
// https://api.pwnedpasswords.com (crates/kemlock-server/src/web.rs). `baseUrl` is a parameter so
// an operator who proxies the range API through the server can point it there.

import { onForget } from '@/app/forget';
import { randomBelow } from '@/lib/password';

export const DEFAULT_HIBP_URL = 'https://api.pwnedpasswords.com';

export interface HibpDeps {
  fetch: typeof fetch;
  baseUrl?: string;
  /** Waits between two tries of a failed request. */
  wait?: (ms: number) => Promise<void>;
}

/** How many ranges are asked for at once. */
const AT_ONCE = 4;
/** The pauses before the second and third try of a range. */
const RETRY_MS = [500, 2000];

// The ranges answered so far, by address, in memory until lock or sign-out: a check that failed
// part way goes on from them, and a changed login asks for its own prefix alone. The map is
// replaced, not emptied, so a check still running over a lock adds nothing to the new one.
let answered = new Map<string, Map<string, number>>();
onForget(() => {
  answered = new Map();
});

export async function sha1Hex(text: string): Promise<string> {
  const digest = await globalThis.crypto.subtle.digest('SHA-1', new TextEncoder().encode(text));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, '0')).join('').toUpperCase();
}

/** `SUFFIX:COUNT` lines to a map. Padding entries have a count of 0 and are dropped. */
export function parseRange(body: string): Map<string, number> {
  const out = new Map<string, number>();
  for (const line of body.split(/\r?\n/)) {
    const [suffix, count] = line.trim().split(':');
    if (!suffix || count === undefined) continue;
    const n = Number.parseInt(count, 10);
    if (Number.isFinite(n) && n > 0) out.set(suffix.toUpperCase(), n);
  }
  return out;
}

export class HibpError extends Error {
  constructor(readonly status: number) {
    super(`Pwned Passwords answered ${status}`);
    this.name = 'HibpError';
  }
}

async function fetchRange(url: string, deps: HibpDeps): Promise<Map<string, number>> {
  const response = await deps.fetch(url, {
    headers: { 'Add-Padding': 'true' },
    referrerPolicy: 'no-referrer',
    credentials: 'omit',
    cache: 'no-store',
  });
  if (!response.ok) throw new HibpError(response.status);
  return parseRange(await response.text());
}

/** One range, tried again when the network or the service failed; a refusal is not retried. */
async function range(url: string, deps: HibpDeps): Promise<Map<string, number>> {
  const wait = deps.wait ?? ((ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms)));
  for (let attempt = 0; ; attempt += 1) {
    try {
      return await fetchRange(url, deps);
    } catch (error) {
      const delay = RETRY_MS[attempt];
      const refused = error instanceof HibpError && error.status < 500 && error.status !== 429;
      if (delay === undefined || refused) throw error;
      await wait(delay);
    }
  }
}

function shuffled<T>(list: T[]): T[] {
  for (let i = list.length - 1; i > 0; i -= 1) {
    const j = randomBelow(i + 1);
    const held = list[i] as T;
    list[i] = list[j] as T;
    list[j] = held;
  }
  return list;
}

/**
 * How many times each password is in Pwned Passwords (0 when it isn't). One request per distinct
 * 5-character prefix, however many passwords share it, a few at a time; a prefix answered since
 * the last lock is not asked again.
 */
export async function pwnedCounts(
  passwords: string[],
  deps: HibpDeps,
  onProgress?: (done: number, total: number) => void,
): Promise<Map<string, number>> {
  const hashes = new Map<string, string>();
  for (const password of new Set(passwords)) hashes.set(password, await sha1Hex(password));
  // One request per distinct prefix, in a shuffled order: the order of the requests says nothing about the order of the vault.
  const prefixes = shuffled([...new Set([...hashes.values()].map((hash) => hash.slice(0, 5)))]);
  const base = (deps.baseUrl ?? DEFAULT_HIBP_URL).replace(/\/+$/, '');
  const urlOf = (prefix: string) => `${base}/range/${prefix}`;
  const cache = answered;
  const waiting = prefixes.filter((prefix) => !cache.has(urlOf(prefix)));
  let done = prefixes.length - waiting.length;
  if (done > 0) onProgress?.(done, prefixes.length);
  let next = 0;
  let stopped = false;
  const worker = async () => {
    // A lock or a failure elsewhere ends the asking.
    while (!stopped && cache === answered && next < waiting.length) {
      const url = urlOf(waiting[next++] as string);
      try {
        cache.set(url, await range(url, deps));
      } catch (error) {
        stopped = true;
        throw error;
      }
      done += 1;
      onProgress?.(done, prefixes.length);
    }
  };
  await Promise.all(Array.from({ length: Math.min(AT_ONCE, waiting.length) }, worker));
  if (cache !== answered) throw new Error('the vault locked during the check');
  const out = new Map<string, number>();
  for (const [password, hash] of hashes) {
    out.set(password, cache.get(urlOf(hash.slice(0, 5)))?.get(hash.slice(5)) ?? 0);
  }
  return out;
}
