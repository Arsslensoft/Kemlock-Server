// The report engine (docs/security-reports.md of kemlock-core, sections 1 to 4 and 6): a function
// from the input to the findings. It does no I/O and reads no clock (`input.now` is the time). The
// client builds the input from the opened vault (mapper.ts), does the network work and renders.
//
// Passwords are compared for reuse by a per-run random-keyed HMAC-SHA-256, never as plaintext: the
// digests mean nothing outside this run. Phase 1 computes exposed, compromisedSite, reused, weak,
// unsecured and noTwoStep; phase 2 (the default) adds old, expired, expiring, historyReused,
// passkeyAvailable, missingFields and the score.
import { utcDateOf } from './expiry';
import type { StrengthEstimator } from './strength/estimator';
import {
  type BreachRow,
  DAY_MS,
  type Dismissal,
  type Finding,
  type FindingKind,
  KIND_ORDER,
  LEAD_DAYS,
  MAX_EXPIRES_AT,
  PASSWORD_KINDS,
  type ReportDated,
  type ReportInput,
  type ReportLogin,
  type ReportResult,
  SEVERITY_OF,
  SEVERITY_ORDER,
} from './types';

export interface EngineDeps {
  /** The strength estimator, loaded (strength/index.ts). */
  estimate: StrengthEstimator;
  /**
   * 1 computes only the six phase 1 kinds and leaves the score null, as phase 1 did; 2, the default,
   * computes every kind and the score. A client never passes it: the vector runners do, from each
   * vector file's `phase` header.
   */
  phase?: 1 | 2;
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

/**
 * A digest function over a key made for this run and dropped: two passwords are equal when their
 * digests are, and the plaintext is never a map key.
 */
async function keyedDigest(): Promise<(text: string) => Promise<string>> {
  const subtle = globalThis.crypto.subtle;
  const key = await subtle.generateKey({ name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const encoder = new TextEncoder();
  const digests = new Map<string, string>();
  return async (text) => {
    let digest = digests.get(text);
    if (digest === undefined) {
      const mac = new Uint8Array(await subtle.sign('HMAC', key, encoder.encode(text)));
      digest = Array.from(mac, (byte) => byte.toString(16).padStart(2, '0')).join('');
      digests.set(text, digest);
    }
    return digest;
  };
}

// ---- old, expired and expiring ------------------------------------------------------------------

/**
 * The whole days since the password of `login` was set, or null when it has no date that counts:
 * `passwordChangedAt`, else `addedAt` for a login made in Klavidor. A floor, so a date after `now` is negative.
 */
function oldDays(login: ReportLogin, now: number): number | null {
  const date = login.passwordChangedAt ?? (login.imported ? null : login.addedAt);
  if (date === null) return null;
  return Math.floor((now - date) / DAY_MS);
}

/** The entries of `items` the engine reads: of a type it knows, with an `expiresAt` from 1 to the maximum, and the first of each id. */
function acceptedDated(items: readonly ReportDated[]): ReportDated[] {
  const seen = new Set<string>();
  const out: ReportDated[] = [];
  for (const item of items) {
    if (!Object.hasOwn(LEAD_DAYS, item.type)) continue;
    if (!(item.expiresAt >= 1 && item.expiresAt <= MAX_EXPIRES_AT)) continue;
    if (seen.has(item.id)) continue;
    seen.add(item.id);
    out.push(item);
  }
  return out;
}

// ---- passkeyAvailable and missingFields -----------------------------------------------------

/** The domain a passkey is available for on `login`, or undefined (plan 12): see the contract, section 4. */
function passkeyAvailable(login: ReportLogin, input: ReportInput, passkeyDomains: ReadonlySet<string>): string | undefined {
  if (login.domains.some((domain) => passkeyDomains.has(domain))) return undefined;
  return login.domains.filter((domain) => Object.hasOwn(input.data.passkeySites, domain)).sort()[0];
}

// ---- dismissals ------------------------------------------------------------------------------

interface FindingRef {
  context: string;
  itemIds: string[];
}

/**
 * Whether `entry`, one dismissal of the finding's kind on an item, still holds. `passwordChangedAt`
 * is the item's password date: null for an item with none, and for every item that is not a login.
 */
function entryHolds(passwordChangedAt: number | null, kind: FindingKind, finding: FindingRef, entry: Dismissal | undefined): boolean {
  if (!entry) return false;
  if (PASSWORD_KINDS.includes(kind) && passwordChangedAt !== null && !(entry.at >= passwordChangedAt)) {
    return false;
  }
  if (kind === 'compromisedSite') return entry.context >= finding.context;
  if (kind === 'reused') return entry.context === finding.itemIds.join(',');
  if (kind === 'expired' || kind === 'expiring') return entry.context === finding.context;
  return true;
}

/**
 * Whether an item dismisses the finding: its synced `healthIgnore` does, or this device's
 * `localIgnore` does. The two are not merged, so a newer entry that no longer holds never hides an
 * older one that does.
 */
function dismissedBy(
  item: { passwordChangedAt: number | null; healthIgnore: ReportLogin['healthIgnore']; localIgnore?: ReportLogin['healthIgnore'] },
  kind: FindingKind,
  finding: FindingRef,
): boolean {
  return (
    entryHolds(item.passwordChangedAt, kind, finding, item.healthIgnore[kind]) ||
    entryHolds(item.passwordChangedAt, kind, finding, item.localIgnore?.[kind])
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

/** What a pinned item weighs in the score, against 1 for another: a pinned item counts double. */
const itemWeight = (pinned: boolean): number => (pinned ? 2 : 1);

/** What one finding of each severity weighs in the score. */
const SEVERITY_WEIGHT: Record<string, number> = { critical: 8, high: 4, medium: 2, info: 0 };

/**
 * The score (contract section 4, plan 18), or null when there is none yet (an input with no logins).
 * `T` is the sum of the weights of the logins and dated items, `P` the sum over the kept findings of
 * their severity weight times the weights of the items they name (an item that no longer exists
 * counts 1), and the score is `floor((1005 * T + 2 * P) / (10 * T + 4 * P))`, in integers.
 */
export function reportScore(findings: readonly Finding[], logins: readonly ReportLogin[], dated: readonly ReportDated[]): number | null {
  if (logins.length === 0) return null;
  const loginWeight = new Map(logins.map((login) => [login.id, itemWeight(login.pinned)]));
  const datedWeight = new Map(dated.map((item) => [item.id, itemWeight(item.pinned)]));
  let total = 0;
  for (const login of logins) total += itemWeight(login.pinned);
  for (const item of dated) total += itemWeight(item.pinned);
  let penalty = 0;
  for (const finding of findings) {
    const weight = SEVERITY_WEIGHT[finding.severity] ?? 0;
    if (weight === 0) continue;
    const weights = finding.kind === 'expired' || finding.kind === 'expiring' ? datedWeight : loginWeight;
    let items = 0;
    for (const id of finding.itemIds) items += weights.get(id) ?? 1;
    penalty += weight * items;
  }
  return Math.floor((1005 * total + 2 * penalty) / (10 * total + 4 * penalty));
}

export async function report(input: ReportInput, deps: EngineDeps): Promise<ReportResult> {
  const second = (deps.phase ?? 2) >= 2;
  const all: Finding[] = [];
  const byId = new Map(input.logins.map((login) => [login.id, login]));
  const keyed = await keyedDigest();
  const groups = new Map<string, string[]>();
  const currentDigest = new Map<string, string>();
  const historyOwners = new Map<string, Set<string>>();
  const passkeyDomains = new Set(input.passkeys.flatMap((passkey) => passkey.domains));

  for (const login of input.logins) {
    const password = checkedPassword(login);
    if (password !== null) {
      const count = Object.hasOwn(input.pwned, password) ? (input.pwned[password] ?? 0) : 0;
      if (count > 0) all.push(make('exposed', [login.id], '', { count }));
      const digest = await keyed(password);
      const group = groups.get(digest);
      if (group) group.push(login.id);
      else groups.set(digest, [login.id]);
      currentDigest.set(login.id, digest);
      const strength = deps.estimate(password, userInputsOf(login));
      if (strength.score < 3) {
        all.push(make('weak', [login.id], '', { score: strength.score, guessesLog10: strength.guessesLog10 }));
      }
      if (second) {
        const days = oldDays(login, input.now);
        if (input.settings.oldPasswordDays > 0 && days !== null && days >= input.settings.oldPasswordDays) {
          all.push(make('old', [login.id], '', { days }));
        }
      }
    }
    if (second && !login.hiddenPassword) {
      for (const previous of login.previousPasswords) {
        if (previous === '') continue;
        const digest = await keyed(previous);
        const owners = historyOwners.get(digest);
        if (owners) owners.add(login.id);
        else historyOwners.set(digest, new Set([login.id]));
      }
    }
    const compromised = compromisedSites(login, input.data.breaches);
    if (compromised) all.push(compromised);
    const uris = unsecuredUris(login);
    if (uris.length > 0) all.push(make('unsecured', [login.id], '', { uris }));
    const twoStep = noTwoStep(login, input);
    if (twoStep) all.push(twoStep);
    if (second) {
      const available = passkeyAvailable(login, input, passkeyDomains);
      if (available !== undefined) all.push(make('passkeyAvailable', [login.id], '', { domain: available }));
      const noPassword = !login.hiddenPassword && (login.password === null || login.password === '');
      const noWebsite = !login.uris.some((entry) => entry.uri.trim() !== '');
      if (noPassword || noWebsite) {
        all.push(make('missingFields', [login.id], '', { password: noPassword, website: noWebsite }));
      }
    }
  }

  for (const ids of groups.values()) {
    if (ids.length >= 2) all.push(make('reused', ids, '', { size: ids.length }));
  }
  if (second) {
    for (const [id, digest] of currentDigest) {
      const others = [...(historyOwners.get(digest) ?? [])].filter((owner) => owner !== id).sort();
      if (others.length > 0) all.push(make('historyReused', [id], '', { with: others }));
    }
  }

  const dated = second ? acceptedDated(input.expiring) : [];
  for (const item of dated) {
    const remaining = item.expiresAt - input.now;
    const context = utcDateOf(item.expiresAt);
    if (remaining < 0) {
      all.push(make('expired', [item.id], context, { type: item.type }));
    } else {
      const days = Math.floor(remaining / DAY_MS);
      if (days <= LEAD_DAYS[item.type]) all.push(make('expiring', [item.id], context, { type: item.type, days }));
    }
  }
  const datedById = new Map(dated.map((item) => [item.id, item]));

  const dismissedIds: string[] = [];
  for (const finding of all) {
    const isDated = finding.kind === 'expired' || finding.kind === 'expiring';
    const dismissed = finding.itemIds.every((id) => {
      if (isDated) {
        const item = datedById.get(id);
        return item !== undefined && dismissedBy({ ...item, passwordChangedAt: null }, finding.kind, finding);
      }
      const login = byId.get(id);
      return login !== undefined && dismissedBy(login, finding.kind, finding);
    });
    if (dismissed) dismissedIds.push(finding.id);
  }
  const result = finish(all, dismissedIds);
  return second ? { ...result, score: reportScore(result.findings, input.logins, dated) } : result;
}

function finish(all: Finding[], dismissedIds: string[]): ReportResult {
  const gone = new Set(dismissedIds);
  const findings = all.filter((finding) => !gone.has(finding.id)).sort(compareFindings);
  const counts: Partial<Record<FindingKind, number>> = {};
  for (const finding of findings) counts[finding.kind] = (counts[finding.kind] ?? 0) + 1;
  return { findings, counts, dismissed: [...gone].sort(), score: null };
}
