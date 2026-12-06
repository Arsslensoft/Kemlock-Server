// The three data sets the reports read (docs/security-reports.md, section 8): the breach rows, and
// the 2FA Directory's sites that take two-step codes and that support passkeys. Each is bundled with
// the web vault (a chunk of its own, copied from kemlock-core's data/reports), and can be refreshed
// through the server (GET /kem/v1/reports/data/{list}) when the account turned that on.
//
// A refreshed list is checked before it is used: it parses under a strict schema, has at least half
// the entries of the bundled copy, is at most 8 MiB (api/reports.ts), and its address fields are
// `https://` only. A list that fails a check is ignored and the bundled copy stays in use.
import { registrable } from './sites';
import type { BreachRow, ReportData, SiteEntry } from './types';

export interface DataSource {
  /** `YYYY-MM-DD` the list was generated, when it says. */
  generated: string | null;
  /** Where the list in use came from. */
  from: 'bundled' | 'server';
}

export interface LoadedData {
  data: ReportData;
  breaches: DataSource;
  twoFactor: DataSource;
  passkeys: DataSource;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

const DAY = /^\d{4}-\d{2}-\d{2}$/;

function validDay(text: unknown): text is string {
  return typeof text === 'string' && DAY.test(text) && !Number.isNaN(Date.parse(`${text}T00:00:00Z`));
}

/** A row of the trimmed breach list, or undefined when it isn't one. */
function rowOf(row: unknown): BreachRow | undefined {
  if (!Array.isArray(row) || row.length < 7) return undefined;
  const [name, title, domain, breachDate, addedDate, pwnCount, passwords] = row as unknown[];
  if (typeof name !== 'string' || name === '' || typeof title !== 'string') return undefined;
  if (typeof domain !== 'string' || domain === '' || !validDay(breachDate) || !validDay(addedDate)) return undefined;
  if (typeof pwnCount !== 'number') return undefined;
  return [name, title === '' ? name : title, domain.trim().toLowerCase(), breachDate, addedDate, Math.round(pwnCount), passwords === 1 || passwords === true ? 1 : 0];
}

/** A breach as Have I Been Pwned's API gives it; undefined for one the list leaves out (as core's `Breach.fromHibp`). */
function rowOfHibp(json: unknown): BreachRow | undefined {
  if (!isRecord(json)) return undefined;
  if (json['IsVerified'] !== true) return undefined;
  for (const flag of ['IsFabricated', 'IsRetired', 'IsSpamList', 'IsMalware', 'IsStealerLog']) {
    if (json[flag] === true) return undefined;
  }
  const added = json['AddedDate'];
  const classes = json['DataClasses'];
  return rowOf([
    json['Name'],
    json['Title'],
    typeof json['Domain'] === 'string' ? json['Domain'].trim().toLowerCase() : null,
    json['BreachDate'],
    typeof added === 'string' && added.length >= 10 ? added.slice(0, 10) : null,
    json['PwnCount'],
    Array.isArray(classes) && classes.includes('Passwords') ? 1 : 0,
  ]);
}

/**
 * The breach rows of a list: core's trimmed file (`{rows}`), or HIBP's own answer (an array of
 * breaches). Undefined when nothing in it is a breach.
 */
export function parseBreaches(json: unknown): BreachRow[] | undefined {
  const list = isRecord(json) ? json['rows'] : json;
  if (!Array.isArray(list)) return undefined;
  const seen = new Set<string>();
  const rows: BreachRow[] = [];
  for (const item of list) {
    const row = Array.isArray(item) ? rowOf(item) : rowOfHibp(item);
    if (!row || seen.has(row[0])) continue;
    seen.add(row[0]);
    rows.push(row);
  }
  return rows.length > 0 ? rows : undefined;
}

function entryOf(raw: unknown): SiteEntry {
  const documentation = isRecord(raw) ? raw['documentation'] : undefined;
  const url = typeof documentation === 'string' ? documentation.trim() : '';
  return url.toLowerCase().startsWith('https://') ? { documentation: url } : {};
}

/**
 * The sites of a list, keyed by registrable domain: core's trimmed file (`{sites}`), the 2FA
 * Directory's v4 answer (an array of `[domain, entry]` pairs), or a plain object of domain to entry.
 * A `documentation` that isn't `https://` is dropped. Undefined when nothing in it is a site.
 */
export function parseSites(json: unknown): Record<string, SiteEntry> | undefined {
  const source = isRecord(json) && isRecord(json['sites']) ? json['sites'] : json;
  let pairs: Array<[string, unknown]> = [];
  if (Array.isArray(source)) {
    for (const pair of source) {
      // A pair with no entry object is skipped, as core's SitesFile.fromUpstream skips it
      if (Array.isArray(pair) && typeof pair[0] === 'string' && isRecord(pair[1])) pairs.push([pair[0], pair[1]]);
    }
  } else if (isRecord(source)) {
    pairs = Object.entries(source);
  } else {
    return undefined;
  }
  // Keyed by registrable domain as core keys them (`SiteMatcher.sitesByDomain`): where two keys fall
  // on one domain, the first stays unless it has no documentation address and the later one has.
  const out: Record<string, SiteEntry> = {};
  const add = (host: string, entry: SiteEntry): void => {
    const domain = registrable(host);
    if (domain === '') return;
    const held = Object.hasOwn(out, domain) ? out[domain] : undefined;
    if (held !== undefined && !(held.documentation === undefined && entry.documentation !== undefined)) return;
    Object.defineProperty(out, domain, { value: entry, enumerable: true, writable: true, configurable: true });
  };
  for (const [host, raw] of pairs) {
    const entry = entryOf(raw);
    add(host, entry);
    const more = isRecord(raw) ? raw['additional-domains'] : undefined;
    if (Array.isArray(more)) for (const extra of more) if (typeof extra === 'string') add(extra, entry);
  }
  return Object.keys(out).length > 0 ? out : undefined;
}

function generatedOf(json: unknown): string | null {
  return isRecord(json) && validDay(json['generated']) ? json['generated'] : null;
}

let bundled: Promise<LoadedData> | undefined;

/** The lists bundled with this web vault. */
export function loadBundled(): Promise<LoadedData> {
  bundled ??= Promise.all([import('./data/breaches.json'), import('./data/two_factor.json'), import('./data/passkeys.json')]).then(
    ([breaches, twoFactor, passkeys]) => {
      const source = (json: unknown): DataSource => ({ generated: generatedOf(json), from: 'bundled' });
      return {
        data: {
          breaches: parseBreaches(breaches.default) ?? [],
          twoFactor: parseSites(twoFactor.default) ?? {},
          passkeySites: parseSites(passkeys.default) ?? {},
        },
        breaches: source(breaches.default),
        twoFactor: source(twoFactor.default),
        passkeys: source(passkeys.default),
      };
    },
    (error: unknown) => {
      bundled = undefined;
      throw error;
    },
  );
  return bundled;
}

/** A refreshed list is used only with at least half the entries of the bundled one. */
export function bigEnough(refreshed: number, bundledCount: number): boolean {
  return refreshed * 2 >= bundledCount;
}

/**
 * The lists of the server over the bundled ones. Each list that is missing, fails its checks or is
 * too small is left as bundled; `fetchList` throwing (offline, 5xx) is the same.
 */
export async function refreshed(
  base: LoadedData,
  fetchList: (name: 'breaches' | 'two-factor' | 'passkeys') => Promise<unknown>,
): Promise<LoadedData> {
  const attempt = async (name: 'breaches' | 'two-factor' | 'passkeys'): Promise<unknown> => {
    try {
      return await fetchList(name);
    } catch {
      return undefined;
    }
  };
  const [breachesJson, twoFactorJson, passkeysJson] = await Promise.all([attempt('breaches'), attempt('two-factor'), attempt('passkeys')]);
  const breaches = parseBreaches(breachesJson);
  const twoFactor = parseSites(twoFactorJson);
  const passkeys = parseSites(passkeysJson);
  const server = (json: unknown): DataSource => ({ generated: generatedOf(json), from: 'server' });
  const useBreaches = breaches !== undefined && bigEnough(breaches.length, base.data.breaches.length);
  const useTwoFactor = twoFactor !== undefined && bigEnough(Object.keys(twoFactor).length, Object.keys(base.data.twoFactor).length);
  const usePasskeys = passkeys !== undefined && bigEnough(Object.keys(passkeys).length, Object.keys(base.data.passkeySites).length);
  return {
    data: {
      breaches: useBreaches ? breaches : base.data.breaches,
      twoFactor: useTwoFactor ? twoFactor : base.data.twoFactor,
      passkeySites: usePasskeys ? passkeys : base.data.passkeySites,
    },
    breaches: useBreaches ? server(breachesJson) : base.breaches,
    twoFactor: useTwoFactor ? server(twoFactorJson) : base.twoFactor,
    passkeys: usePasskeys ? server(passkeysJson) : base.passkeys,
  };
}
