/**
 * An address the server named, if it is one a link may point at: `http:` or `https:` (or `https:`
 * only when `options.httpsOnly` is set) and nothing else, so a server (or a proxy in front of it)
 * can never turn a link into `javascript:`.
 */
export function webAddress(
  raw: string | null | undefined,
  options?: { httpsOnly?: boolean },
): string | undefined {
  if (!raw) return undefined;
  try {
    const url = new URL(raw);
    if (options?.httpsOnly) return url.protocol === 'https:' ? url.href : undefined;
    return url.protocol === 'https:' || url.protocol === 'http:' ? url.href : undefined;
  } catch {
    return undefined;
  }
}
