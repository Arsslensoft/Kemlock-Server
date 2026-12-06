// The report engine (docs/security-reports.md of kemlock-core, sections 1 to 4 and 6): a function
// from the input to the findings. It does no I/O and reads no clock (`input.now` is the time). The
// client builds the input from the opened vault (mapper.ts), does the network work and renders.
//
// Passwords are compared for reuse by a per-run random-keyed HMAC-SHA-256, never as plaintext: the
// digests mean nothing outside this run. Phase 1 computes exposed, compromisedSite, reused, weak,
// unsecured and noTwoStep.
import type { StrengthEstimator } from './strength/estimator';
import {
  type BreachRow,
  type Dismissal,
  type Finding,
  type FindingKind,
  KIND_ORDER,
  PASSWORD_KINDS,
  type ReportInput,
  type ReportLogin,
  type ReportResult,
  SEVERITY_OF,
  SEVERITY_ORDER,
} from './types';

export interface EngineDeps {
  /** The strength estimator, loaded (strength/index.ts). */
  estimate: StrengthEstimator;
}

/** A login with a password this person may see: the password checks skip every other one. */
function checkedPassword(login: ReportLogin): string | null {
  if (login.hiddenPassword || login.password === null || login.password === '') return null;
  return login.password;
}

/** The start of a `YYYY-MM-DD` day in UTC, or NaN. */
function startOfDay(date: string): number {
  return Date.parse(`${date}T00:00:00Z`);
}

// ---- unsecured -------------------------------------------------------------------------------

const IPV4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;

function isLocalIpv4(host: string): boolean {
  const found = IPV4.exec(host);
  if (!found) return false;
  const [a, b] = [Number(found[1]), Number(found[2])];
  return a === 127 || a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 169 && b === 254);
}

function isLocalIpv6(host: string): boolean {
  // `::1` is the loopback, `fe80:` a link-local address and a first group starting `fc` or `fd` a ULA.
  return host === '::1' || host.startsWith('fe80:') || /^f[cd]/.test(host);
}

/**
 * Whether `uri` names an `http://` site that is not on this device or network, as core reads it
 * (`_isUnsecured` in report_engine.dart). The host is what follows `http://` up to the first `/`, `?`,
 * `#` or `\`, after any `user@`, without a `:port` or a final dot. An IPv6 host is the text between its
 * brackets, without a `%zone`; an empty one (`[]`, `[%eth0]`) and one with no closing bracket are no
 * host and never flagged. An IPv4 address is only read as one outside brackets.
 */
function isUnsecured(uri: string): boolean {
  const text = uri.trim().toLowerCase();
  if (!text.startsWith('http://')) return false;
  let host = text.slice('http://'.length);
  const end = host.search(/[/?#\\]/);
  if (end >= 0) host = host.slice(0, end);
  const at = host.lastIndexOf('@');
  if (at >= 0) host = host.slice(at + 1);
  if (host.startsWith('[')) {
    const close = host.indexOf(']');
    if (close <= 0) return false;
    const inner = host.slice(1, close).split('%')[0] ?? '';
    return inner !== '' && !isLocalIpv6(inner);
  }
  const colon = host.indexOf(':');
  if (colon >= 0) host = host.slice(0, colon);
  if (host.endsWith('.')) host = host.slice(0, -1);
  if (host === '') return false;
  if (host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.local')) return false;
  return !isLocalIpv4(host);
}

/** The addresses of a login that are plain `http://` to a host on the public internet. */
export function unsecuredUris(login: ReportLogin): string[] {
  const out: string[] = [];
  for (const entry of login.uris) {
    if (entry.match === 4 || entry.match === 5) continue;
    if (isUnsecured(entry.uri)) out.push(entry.uri);
  }
  return out;
}

// ---- weak ------------------------------------------------------------------------------------

/** What zxcvbn is told about the login: its own words make a password easier to guess. */
export function userInputsOf(login: ReportLogin): string[] {
  const inputs = [login.name.toLowerCase(), login.username.toLowerCase()];
  const at = login.username.indexOf('@');
  if (at > 0) inputs.push(login.username.slice(0, at).toLowerCase());
  // Sorted by UTF-16 code unit (the default sort), as the contract says: the order ranks the inputs, so
  // the order a list was stored in must not change a result.
  for (const domain of [...login.domains].sort()) {
    const dot = domain.indexOf('.');
    inputs.push(domain, dot > 0 ? domain.slice(0, dot) : domain);
  }
  return inputs.filter((input) => input !== '');
}

// ---- reused ----------------------------------------------------------------------------------

/** Groups logins by a keyed digest of their password; the key is made for this run and dropped. */
async function groupByPassword(logins: ReportLogin[]): Promise<ReportLogin[][]> {
  const subtle = globalThis.crypto.subtle;
  const key = await subtle.generateKey({ name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const encoder = new TextEncoder();
  const groups = new Map<string, ReportLogin[]>();
  const digests = new Map<string, string>();
  for (const login of logins) {
    const password = checkedPassword(login);
    if (password === null) continue;
    let digest = digests.get(password);
    if (digest === undefined) {
      const mac = new Uint8Array(await subtle.sign('HMAC', key, encoder.encode(password)));
      digest = Array.from(mac, (byte) => byte.toString(16).padStart(2, '0')).join('');
      digests.set(password, digest);
    }
    const group = groups.get(digest);
    if (group) group.push(login);
    else groups.set(digest, [login]);
  }
  return [...groups.values()];
}

// ---- dismissals ------------------------------------------------------------------------------

/** Whether `entry`, one dismissal of the finding's kind on `login`, still holds. */
function entryHolds(login: ReportLogin, kind: FindingKind, finding: { context: string; itemIds: string[] }, entry: Dismissal | undefined): boolean {
  if (!entry) return false;
  if (PASSWORD_KINDS.includes(kind) && login.passwordChangedAt !== null && !(entry.at >= login.passwordChangedAt)) {
    return false;
  }
  if (kind === 'compromisedSite') return entry.context >= finding.context;
  if (kind === 'reused') return entry.context === finding.itemIds.join(',');
  return true;
}

/**
 * Whether the login dismisses the finding: its synced `healthIgnore` does, or this device's
 * `localIgnore` does. The two are not merged, so a newer entry that no longer holds never hides an
 * older one that does.
 */
function dismissedBy(login: ReportLogin, kind: FindingKind, finding: { context: string; itemIds: string[] }): boolean {
  return (
    entryHolds(login, kind, finding, login.healthIgnore[kind]) ||
    entryHolds(login, kind, finding, login.localIgnore?.[kind])
  );
}

// ---- findings --------------------------------------------------------------------------------

function make(kind: FindingKind, itemIds: string[], context: string, detail: Record<string, unknown>): Finding {
  const ids = [...itemIds].sort();
  return {
    kind,
    severity: SEVERITY_OF[kind],
    itemIds: ids,
    context,
    id: `${kind}:${ids.join(',')}${context === '' ? '' : `@${context}`}`,
    detail,
  };
}

function compromisedSites(login: ReportLogin, breaches: readonly BreachRow[]): Finding | undefined {
  const date = login.passwordChangedAt ?? (login.imported ? null : login.addedAt);
  const domains = new Set(login.domains);
  const hits = breaches.filter((row) => {
    if (row[6] !== 1 || !domains.has(row[2].toLowerCase())) return false;
    return date === null || date < startOfDay(row[3]);
  });
  if (hits.length === 0) return undefined;
  const names = hits.map((row) => row[0]).sort();
  const newest = hits.map((row) => row[3]).reduce((a, b) => (b > a ? b : a));
  return make('compromisedSite', [login.id], newest, { breaches: names, breachDate: newest });
}

function noTwoStep(login: ReportLogin, input: ReportInput): Finding | undefined {
  if (login.hasCode) return undefined;
  const sites = login.domains.filter((domain) => Object.hasOwn(input.data.twoFactor, domain)).sort();
  const domain = sites[0];
  if (domain === undefined) return undefined;
  const domains = new Set(login.domains);
  const passkeys = new Map(input.passkeys.map((passkey) => [passkey.id, passkey]));
  const covered = login.linkedPasskeyIds.some((id) => passkeys.get(id)?.domains.some((d) => domains.has(d)));
  if (covered) return undefined;
  const documentation = input.data.twoFactor[domain]?.documentation;
  return make('noTwoStep', [login.id], '', {
    domain,
    documentation: typeof documentation === 'string' && documentation.startsWith('https://') ? documentation : null,
  });
}

function compareFindings(a: Finding, b: Finding): number {
  const bySeverity = SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity);
  if (bySeverity !== 0) return bySeverity;
  const byKind = KIND_ORDER.indexOf(a.kind) - KIND_ORDER.indexOf(b.kind);
  if (byKind !== 0) return byKind;
  return a.id < b.id ? -1 : a.id > b.id ? 1 : 0;
}

export async function report(input: ReportInput, deps: EngineDeps): Promise<ReportResult> {
  const all: Finding[] = [];
  const byId = new Map(input.logins.map((login) => [login.id, login]));

  for (const login of input.logins) {
    const password = checkedPassword(login);
    if (password !== null) {
      const count = Object.hasOwn(input.pwned, password) ? (input.pwned[password] ?? 0) : 0;
      if (count > 0) all.push(make('exposed', [login.id], '', { count }));
      const strength = deps.estimate(password, userInputsOf(login));
      if (strength.score < 3) {
        all.push(make('weak', [login.id], '', { score: strength.score, guessesLog10: strength.guessesLog10 }));
      }
    }
    const compromised = compromisedSites(login, input.data.breaches);
    if (compromised) all.push(compromised);
    const uris = unsecuredUris(login);
    if (uris.length > 0) all.push(make('unsecured', [login.id], '', { uris }));
    const twoStep = noTwoStep(login, input);
    if (twoStep) all.push(twoStep);
  }

  for (const group of await groupByPassword(input.logins)) {
    if (group.length >= 2) all.push(make('reused', group.map((login) => login.id), '', { size: group.length }));
  }

  const dismissedIds: string[] = [];
  for (const finding of all) {
    const members = finding.itemIds.map((id) => byId.get(id));
    if (members.every((login) => login !== undefined && dismissedBy(login, finding.kind, finding))) {
      dismissedIds.push(finding.id);
    }
  }
  return finish(all, dismissedIds);
}

function finish(all: Finding[], dismissedIds: string[]): ReportResult {
  const gone = new Set(dismissedIds);
  const findings = all.filter((finding) => !gone.has(finding.id)).sort(compareFindings);
  const counts: Partial<Record<FindingKind, number>> = {};
  for (const finding of findings) counts[finding.kind] = (counts[finding.kind] ?? 0) + 1;
  return { findings, counts, dismissed: [...gone].sort(), score: null };
}
