// How a website becomes a registrable domain for the reports, as kemlock-core reads it
// (`normaliseWebsite` in lib/core/websites.dart, and `SiteMatcher` in
// lib/features/reports/report_input_builder.dart): the host of a website with no scheme, user, port,
// path, `www.` or IPv6 literal; an IPv4 address is its own domain; a host of one label is no site at
// all; and a host under a government label stays whole. The web vault's own matcher (lib/psl.ts)
// supplies the Public Suffix List.
import { registrableDomain } from '@/lib/psl';

const SCHEME = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//;
const LABEL = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)$/;
const IPV4_STRICT = /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/;
const IPV4_LOOSE = /^\d{1,3}(?:\.\d{1,3}){3}$/;

/** Labels of government domains, which share their suffix between services and often are public suffixes. */
const GOVERNMENT_LABELS = new Set(['gov', 'gouv', 'govt', 'gob', 'gv', 'go', 'state', 'admin', 'mil']);

const BASE = 36;
const T_MIN = 1;
const T_MAX = 26;
const SKEW = 38;
const DAMP = 700;
const INITIAL_BIAS = 72;
const INITIAL_N = 128;

function digit(d: number): string {
  return String.fromCharCode(d < 26 ? 0x61 + d : 0x30 + d - 26);
}

function adapt(delta: number, points: number, first: boolean): number {
  let d = first ? Math.floor(delta / DAMP) : Math.floor(delta / 2);
  d += Math.floor(d / points);
  let k = 0;
  while (d > Math.floor(((BASE - T_MIN) * T_MAX) / 2)) {
    d = Math.floor(d / (BASE - T_MIN));
    k += BASE;
  }
  return k + Math.floor(((BASE - T_MIN + 1) * d) / (d + SKEW));
}

/** `input` encoded with Punycode (RFC 3492), without the `xn--` prefix. */
export function punycodeEncode(input: string): string {
  const points = Array.from(input, (c) => c.codePointAt(0) ?? 0);
  let output = points
    .filter((c) => c < 0x80)
    .map((c) => String.fromCharCode(c))
    .join('');
  const basic = output.length;
  let handled = basic;
  if (basic > 0) output += '-';
  let n = INITIAL_N;
  let delta = 0;
  let bias = INITIAL_BIAS;
  while (handled < points.length) {
    const m = Math.min(...points.filter((c) => c >= n));
    delta += (m - n) * (handled + 1);
    n = m;
    for (const c of points) {
      if (c < n) delta += 1;
      if (c !== n) continue;
      let q = delta;
      for (let k = BASE; ; k += BASE) {
        const t = k <= bias ? T_MIN : k >= bias + T_MAX ? T_MAX : k - bias;
        if (q < t) break;
        output += digit(t + ((q - t) % (BASE - t)));
        q = Math.floor((q - t) / (BASE - t));
      }
      output += digit(q);
      bias = adapt(delta, handled + 1, handled === basic);
      delta = 0;
      handled += 1;
    }
    delta += 1;
    n += 1;
  }
  return output;
}

/**
 * The host `input` names, as core keeps a website: no scheme, user, port, path, query or `www.`, lower
 * case, each label in its ASCII form. Null when it isn't a host name of at least two labels or an
 * IPv4 address (an IPv6 literal is none).
 */
export function normaliseWebsite(input: string): string | null {
  let s = input.trim();
  if (s === '' || /\s/.test(s)) return null;
  s = s.replace(SCHEME, '');
  if (s.startsWith('//')) s = s.slice(2);
  const end = s.search(/[/?#\\]/);
  if (end >= 0) s = s.slice(0, end);
  const at = s.lastIndexOf('@');
  if (at >= 0) s = s.slice(at + 1);
  if (s.startsWith('[')) return null;
  const port = s.lastIndexOf(':');
  if (port >= 0) {
    if (!/^\d{1,5}$/.test(s.slice(port + 1))) return null;
    s = s.slice(0, port);
  }
  s = s.toLowerCase();
  if (s.endsWith('.')) s = s.slice(0, -1);
  if (IPV4_STRICT.test(s)) return s;
  if (s.startsWith('www.')) s = s.slice(4);
  const labels = s.split('.');
  if (labels.length < 2) return null;
  const ascii: string[] = [];
  for (const label of labels) {
    const a = Array.from(label).every((c) => (c.codePointAt(0) ?? 0) < 0x80) ? label : `xn--${punycodeEncode(label)}`;
    if (!LABEL.test(a)) return null;
    ascii.push(a);
  }
  const host = ascii.join('.');
  if (host.length > 253 || /^\d+$/.test(ascii[ascii.length - 1] ?? '')) return null;
  return host;
}

/**
 * The registrable domain of `host`, lower case: an IP address is its own, a host of two labels or
 * under a government label stays as it is, and the rest by the Public Suffix List.
 */
export function registrable(host: string): string {
  const lower = host.trim().toLowerCase();
  if (IPV4_LOOSE.test(lower)) return lower;
  const labels = lower.split('.');
  if (labels.length <= 2 || labels.slice(1).some((label) => GOVERNMENT_LABELS.has(label))) return lower;
  return registrableDomain(lower);
}
