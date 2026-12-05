// "Switch to https" (docs/security-reports.md, plan 10): rewrites the `http://` addresses a finding
// names to `https://`, after the person confirms (the site might not support https). Only the
// scheme of those addresses changes; every other address and every other key of the body stays.
import type { ItemData } from '@/features/vault/vault';

const HTTP = /^(\s*)http:\/\//i;

function upgrade(uri: string, flagged: ReadonlySet<string>): string {
  return flagged.has(uri) && HTTP.test(uri) ? uri.replace(HTTP, '$1https://') : uri;
}

/**
 * The fields that switch `flagged` (the `uris` of an `unsecured` finding) to https, in each of the
 * forms the body keeps its websites in (`uris` and `urls`). Undefined when nothing would change.
 */
export function httpsFields(data: ItemData | null | undefined, flagged: readonly string[]): ItemData | undefined {
  if (!data) return undefined;
  const set = new Set(flagged);
  const fields: ItemData = {};
  const uris = data['uris'];
  if (Array.isArray(uris)) {
    let changed = false;
    const next = uris.map((entry: unknown) => {
      if (typeof entry === 'string') {
        const to = upgrade(entry, set);
        changed ||= to !== entry;
        return to;
      }
      if (typeof entry === 'object' && entry !== null && typeof (entry as { uri?: unknown }).uri === 'string') {
        const record = entry as { uri: string };
        const to = upgrade(record.uri, set);
        changed ||= to !== record.uri;
        return to === record.uri ? entry : { ...record, uri: to };
      }
      return entry;
    });
    if (changed) fields['uris'] = next;
  }
  const urls = data['urls'];
  if (Array.isArray(urls)) {
    let changed = false;
    const next = urls.map((entry: unknown) => {
      if (typeof entry !== 'string') return entry;
      const to = upgrade(entry, set);
      changed ||= to !== entry;
      return to;
    });
    if (changed) fields['urls'] = next;
  }
  return Object.keys(fields).length > 0 ? fields : undefined;
}
