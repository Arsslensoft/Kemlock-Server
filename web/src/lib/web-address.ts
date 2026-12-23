/**
 * An address the server named, if it is one a link may point at: `http:` or `https:` (or `https:`
 * only when `options.httpsOnly` is set) and nothing else, so a server (or a proxy in front of it)
 * can never turn a link into `javascript:`. With `httpsOnly`, `http:` still passes from this computer
 * to itself (the page and the address both on a loopback host), as the browser counts that as secure:
 * a provider on trial beside a server on trial.
 */
export function webAddress(
  raw: string | null | undefined,
  options?: { httpsOnly?: boolean },
): string | undefined {
  if (!raw) return undefined;
  try {
    const url = new URL(raw);
    if (options?.httpsOnly) {
      return url.protocol === 'https:' || staysHere(url) ? url.href : undefined;
    }
    return url.protocol === 'https:' || url.protocol === 'http:' ? url.href : undefined;
  } catch {
    return undefined;
  }
}

const LOOPBACK = new Set(['localhost', '127.0.0.1', '[::1]']);

function staysHere(url: URL): boolean {
  return (
    url.protocol === 'http:' &&
    LOOPBACK.has(url.hostname) &&
    LOOPBACK.has(globalThis.location?.hostname ?? '')
  );
}
