// The small pure helpers around a report (docs/security-reports.md of kemlock-core, section 4): the
// addresses of "Change on site" and "Open site" (plan 13), and which compromised-site findings a
// refreshed breach list added. A port of core's lib/features/reports/report_links.dart.
import type { Finding } from './types';

const LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const NUMERIC = /^(?:[0-9]+|0x[0-9a-f]*)$/;

/** The last labels of a host that name no public site. */
const PRIVATE_SUFFIXES = new Set(['local', 'localhost', 'internal', 'localdomain', 'lan', 'arpa', 'invalid']);

/** Lower-cases `A` to `Z` and nothing else (not the Unicode lower-casing of `toLowerCase`). */
function asciiLower(text: string): string {
  return text.replace(/[A-Z]/g, (letter) => String.fromCharCode(letter.charCodeAt(0) + 0x20));
}

/**
 * `host` as a public hostname, lower case without a final dot, or null when it is not one. A public
 * hostname has at least two labels of 1 to 63 letters, digits and hyphens (a hyphen never first or
 * last), is at most 253 characters, and does not end in a number (an IPv4 address in any form a
 * browser reads) or in `local`, `localhost`, `internal`, `localdomain`, `lan`, `arpa` or `invalid`.
 * Userinfo, a port, a path, an IPv6 or any IP literal, a single label and every non-ASCII
 * character therefore give null: a caller passes an international name as its punycode.
 */
export function publicHostname(host: string): string | null {
  const stripped = host.endsWith('.') ? host.slice(0, -1) : host;
  if (stripped === '' || stripped.length > 253) return null;
  const name = asciiLower(stripped);
  const labels = name.split('.');
  if (labels.length < 2 || !labels.every((label) => LABEL.test(label))) return null;
  const last = labels[labels.length - 1] ?? '';
  if (NUMERIC.test(last) || PRIVATE_SUFFIXES.has(last)) return null;
  return name;
}

/** `https://<host>/.well-known/change-password`, or null when `host` is not a public hostname. Nothing probes it. */
export function changePasswordUrl(host: string): string | null {
  const name = publicHostname(host);
  return name === null ? null : `https://${name}/.well-known/change-password`;
}

/** `https://<host>/`, the page "Open site" opens, or null when `host` is not a public hostname. */
export function siteUrl(host: string): string | null {
  const name = publicHostname(host);
  return name === null ? null : `https://${name}/`;
}

/**
 * The `compromisedSite` findings of `after` that `before` did not have, in the order of `after`: a
 * login that a refreshed breach list newly hits, or one a newer breach moved to a new id (a
 * finding's id carries the breach date). `before` needs only the kind and the id of each finding,
 * which is all a client keeps of the earlier report.
 */
export function newCompromisedSites<T extends Pick<Finding, 'kind' | 'id'>>(
  before: Iterable<Pick<Finding, 'kind' | 'id'>>,
  after: Iterable<T>,
): T[] {
  const seen = new Set<string>();
  for (const finding of before) if (finding.kind === 'compromisedSite') seen.add(finding.id);
  const out: T[] = [];
  for (const finding of after) if (finding.kind === 'compromisedSite' && !seen.has(finding.id)) out.push(finding);
  return out;
}
