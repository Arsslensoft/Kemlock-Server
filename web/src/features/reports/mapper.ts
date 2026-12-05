// Builds the engine's input from the web vault's opened items (docs/security-reports.md, section 2).
// The registrable domains come from the web vault's own site matcher (lib/psl.ts), the same one the
// duplicate finder and the website hints use. A login whose password a space rule hides from this
// person is passed without it (`password: null`, `hiddenPassword: true`).
import { hostOfWebsite, isIpAddress, registrableDomain } from '@/lib/psl';
import { linksOf } from '@/features/vault/links';
import { type VaultItem, isTrashed, itemName, loginOf } from '@/features/vault/vault';
import { type WebsiteRule, matchNumber, readWebsites } from '@/features/vault/websites';
import { effectiveHealthIgnore, mergeHealthIgnore } from './healthIgnore';
import type { HealthIgnore, ReportData, ReportInput, ReportLogin, ReportPasskey } from './types';

/** Epoch ms of a stored time: a number, or the ISO string older web saves wrote. */
function epoch(value: unknown): number | null {
  if (typeof value === 'number' && Number.isFinite(value)) return value;
  if (typeof value === 'string') {
    const parsed = Date.parse(value);
    return Number.isNaN(parsed) ? null : parsed;
  }
  return null;
}

/** The registrable domains of a login's sites: a regular expression or Never rule gives none; nor does an IP address. */
export function domainsOf(rules: readonly WebsiteRule[]): string[] {
  const out = new Set<string>();
  for (const rule of rules) {
    if (rule.match === 'regex' || rule.match === 'never') continue;
    const host = hostOfWebsite(rule.uri);
    if (host === '' || isIpAddress(host)) continue;
    const domain = registrableDomain(host);
    if (domain !== '' && domain.includes('.')) out.add(domain);
  }
  return [...out];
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
    const domain = isIpAddress(rpId) ? '' : registrableDomain(rpId);
    out.push({ id: item.id, rpId, domains: domain === '' ? [] : [domain] });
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
      addedAt: epoch(data['addedAt']) ?? epoch(data['updatedAt']),
      imported: typeof source === 'string' && source !== '' && source !== 'autofill',
      hasCode:
        (typeof accountId === 'string' && accountId !== '') ||
        codeLogins.has(item.id.toLowerCase()) ||
        links.some((id) => linked.get(id)?.kind === 'otp'),
      linkedPasskeyIds: links.filter((id) => linked.get(id)?.kind === 'passkey').map((id) => linked.get(id)?.id ?? id),
      previousPasswords: Array.isArray(previous)
        ? previous.flatMap((entry: unknown) =>
            typeof entry === 'object' && entry !== null && typeof (entry as { password?: unknown }).password === 'string'
              ? [(entry as { password: string }).password]
              : [],
          )
        : [],
      pinned: data['pinned'] === true,
      healthIgnore: mergeHealthIgnore(effectiveHealthIgnore(data), options.localDismissals?.get(item.id)),
    });
  }
  return {
    now: options.now,
    settings: { oldPasswordDays: options.oldPasswordDays },
    logins,
    passkeys: passkeysOf(opened),
    expiring: [],
    pwned: options.pwned ?? {},
    data: options.data,
  };
}
