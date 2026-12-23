// Builds the engine's input from the web vault's opened items (docs/security-reports.md, section 2).
// The registrable domains come from the web vault's own site matcher (lib/psl.ts), the same one the
// duplicate finder and the website hints use. A login whose password a space rule hides from this
// person is passed without it (`password: null`, `hiddenPassword: true`).
import { isFavorite } from '@/features/vault/favorite';
import { linksOf } from '@/features/vault/links';
import { type ItemData, type VaultItem, isTrashed, itemName, loginOf } from '@/features/vault/vault';
import { type WebsiteRule, matchNumber, readWebsites } from '@/features/vault/websites';
import { type DatedExpiry, cardExpiresAt, identityExpiry, keyExpiry } from './expiry';
import { effectiveHealthIgnore, readHealthIgnore } from './healthIgnore';
import { publicHostname } from './links';
import { normaliseWebsite, registrable } from './sites';
import type { HealthIgnore, ReportData, ReportDated, ReportInput, ReportLogin, ReportPasskey } from './types';

/** Epoch ms of a stored time: a number, or the ISO string older web saves wrote. */
export function epoch(value: unknown): number | null {
  if (typeof value === 'number' && Number.isFinite(value)) return value;
  if (typeof value === 'string') {
    const parsed = Date.parse(value);
    return Number.isNaN(parsed) ? null : parsed;
  }
  return null;
}

/**
 * The registrable domains of a login's sites, sorted by UTF-16 code unit and each once, as core's
 * `SiteMatcher.domainsOf` has them: a regular expression or Never rule gives none, an IPv4 address is
 * its own domain, and a host of one label (or an IPv6 literal) is no site.
 */
export function domainsOf(rules: readonly WebsiteRule[]): string[] {
  const out = new Set<string>();
  for (const rule of rules) {
    if (rule.match === 'regex' || rule.match === 'never') continue;
    const host = normaliseWebsite(rule.uri);
    if (host !== null) out.add(registrable(host));
  }
  return [...out].sort();
}

/**
 * The first public hostname among the websites of a login, where "Change on site" and "Open site" go
 * (section 4, "Change-password links"); null when none is one. A regular expression or Never rule has
 * no host, and a host that is an IP address, a single label or a private name is not public.
 */
export function publicHostOf(data: ItemData | null | undefined): string | null {
  for (const rule of readWebsites(data)) {
    if (rule.match === 'regex' || rule.match === 'never') continue;
    const host = normaliseWebsite(rule.uri);
    const valid = host === null ? null : publicHostname(host);
    if (valid !== null) return valid;
  }
  return null;
}

/** The passwords an item replaced, from its `previousPasswords`; an entry that is no password is left out. */
function previousPasswordsOf(raw: unknown): string[] {
  if (!Array.isArray(raw)) return [];
  return raw.flatMap((entry: unknown) =>
    typeof entry === 'object' && entry !== null && typeof (entry as { password?: unknown }).password === 'string'
      ? [(entry as { password: string }).password]
      : [],
  );
}

export interface BuildOptions {
  now: number;
  oldPasswordDays: number;
  data: ReportData;
  /** Pwned Passwords counts by password: empty while the check is off or not confirmed on this device. */
  pwned?: Record<string, number>;
  /** Whether a space rule hides this item's password from the person. */
  hidesPassword?: (item: VaultItem) => boolean;
  /** Device-local dismissals of items the person may not edit (read-only shared items), by item id. */
  localDismissals?: ReadonlyMap<string, HealthIgnore>;
}

/** The items the reports look at: the opened ones, not in the Trash. */
function live(items: readonly VaultItem[]): VaultItem[] {
  return items.filter((item) => !isTrashed(item) && item.data !== null);
}

export function passkeysOf(items: readonly VaultItem[]): ReportPasskey[] {
  const out: ReportPasskey[] = [];
  for (const item of live(items)) {
    if (item.kind !== 'passkey') continue;
    const raw = item.data?.['rpId'];
    const rpId = typeof raw === 'string' ? raw.trim().toLowerCase() : '';
    if (rpId === '') continue;
    out.push({ id: item.id, rpId, domains: [registrable(rpId)] });
  }
  return out;
}

/** When an item stops being valid, or null when it is not a card, an identity or a key with an expiry. */
function expiryOf(item: VaultItem): DatedExpiry | null {
  switch (item.kind) {
    case 'card': {
      const expiresAt = cardExpiresAt(item.data);
      return expiresAt === null ? null : { type: 'card', expiresAt };
    }
    case 'identity':
      return identityExpiry(item.data);
    case 'pgp-key':
    case 'ssh-key':
    case 'key':
    case 'certificate':
      return keyExpiry(item.kind, item.data);
    default:
      return null;
  }
}

/**
 * The `expiring` entries (section 2, `ReportDated`): each card, identity and key with an expiry. A
 * card, an identity or a key carries `healthIgnore` in its body like a login, and this device's
 * dismissals of one it may not edit go in as `localIgnore`.
 */
export function datedOf(items: readonly VaultItem[], localDismissals?: ReadonlyMap<string, HealthIgnore>): ReportDated[] {
  const out: ReportDated[] = [];
  for (const item of live(items)) {
    const expiry = expiryOf(item);
    if (expiry === null) continue;
    out.push({
      id: item.id,
      type: expiry.type,
      expiresAt: expiry.expiresAt,
      pinned: isFavorite(item),
      healthIgnore: readHealthIgnore(item.data),
      localIgnore: localDismissals?.get(item.id) ?? {},
    });
  }
  return out;
}

export function buildInput(items: readonly VaultItem[], options: BuildOptions): ReportInput {
  const opened = live(items);
  const codeLogins = new Set<string>();
  for (const item of opened) {
    if (item.kind !== 'otp') continue;
    for (const id of linksOf(item.data)) codeLogins.add(id);
  }
  // A passkey and a login are linked when either one names the other, as core reads them: the
  // passkeys that name a login are listed with its own links.
  const passkeysNaming = new Map<string, Set<string>>();
  for (const item of opened) {
    if (item.kind !== 'passkey') continue;
    for (const id of linksOf(item.data)) {
      const set = passkeysNaming.get(id) ?? new Set<string>();
      set.add(item.id);
      passkeysNaming.set(id, set);
    }
  }
  const linked = new Map(opened.map((other) => [other.id.toLowerCase(), other]));
  const logins: ReportLogin[] = [];
  for (const item of opened) {
    if (item.kind !== 'login') continue;
    const data = item.data ?? {};
    const login = loginOf(item);
    const rules = readWebsites(data);
    const links = linksOf(data);
    const hidden = options.hidesPassword?.(item) === true;
    const password = hidden ? null : login.password === '' ? null : login.password;
    const accountId = data['accountId'];
    const source = data['source'];
    const previous = data['previousPasswords'];
    logins.push({
      id: item.id,
      name: itemName(item),
      username: login.username,
      password,
      hiddenPassword: hidden,
      uris: rules.map((rule) => ({ uri: rule.uri, match: matchNumber(rule.match) })),
      domains: domainsOf(rules),
      passwordChangedAt: epoch(data['passwordChangedAt']),
      addedAt: epoch(data['addedAt']),
      imported: typeof source === 'string' && source !== '' && source !== 'autofill',
      hasCode:
        (typeof accountId === 'string' && accountId !== '') ||
        codeLogins.has(item.id.toLowerCase()) ||
        links.some((id) => linked.get(id)?.kind === 'otp'),
      linkedPasskeyIds: [
        ...new Set([
          ...links.filter((id) => linked.get(id)?.kind === 'passkey').map((id) => linked.get(id)?.id ?? id),
          ...(passkeysNaming.get(item.id.toLowerCase()) ?? []),
        ]),
      ].sort(),
      // A password a space rule hides is not passed, and neither are the ones it replaced.
      previousPasswords: hidden ? [] : previousPasswordsOf(previous),
      pinned: isFavorite(item),
      healthIgnore: effectiveHealthIgnore(data),
      localIgnore: options.localDismissals?.get(item.id) ?? {},
    });
  }
  return {
    now: options.now,
    settings: { oldPasswordDays: options.oldPasswordDays },
    logins,
    passkeys: passkeysOf(opened),
    expiring: datedOf(opened, options.localDismissals),
    pwned: options.pwned ?? {},
    data: options.data,
  };
}
