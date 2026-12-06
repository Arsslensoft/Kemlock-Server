// The report settings of a space (docs/security-reports.md of kemlock-core, section 13.4): the list of
// its critical sites, which a manager marks. It is the plaintext of the one blob a space keeps sealed
// under its space key (spaceReportStore.ts), never stored in the clear:
//
//   {"format":"kemlock-space-report-v1","criticalSites":["bank.example","mail.example"],"changedAt":1764892800000}
//
// - `criticalSites` are registrable domains, trimmed, lower case, each once, sorted ascending by UTF-16
//   code unit (JavaScript's default string order).
// - `changedAt` is the client's epoch ms of the last change; 0 when never.
// - `format` is the version label. A blob with another label is not opened, and a client never writes
//   over it: a later version may mean something else by the same keys. Keys this version doesn't know
//   are kept in `extra`, as a list of [key, raw JSON text] in the order they were read, and written back
//   after the three with their text as it was (compacted), so their order and their values (a key like
//   "1", a number past 2^53) are the bytes core wrote: a JavaScript object would put integer-like keys
//   first and round big numbers.

/** The `format` label of the sealed JSON. */
export const SPACE_REPORT_FORMAT = 'kemlock-space-report-v1';

/** The blob is not a space report this version can read: not JSON, not an object, or another `format`. */
export class SpaceReportFormatError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'SpaceReportFormatError';
  }
}

export interface SpaceReportMeta {
  /** Registrable domains marked critical: sorted, each once. */
  readonly criticalSites: readonly string[];
  /** Epoch ms of the last change by a manager's client. */
  readonly changedAt: number;
  /** Keys this version doesn't know, kept as they were read: the key and the compact JSON text of its value. */
  readonly extra: ReadonlyArray<readonly [key: string, raw: string]>;
}

/** `domains` as a critical-sites list is kept: trimmed, lower case, no empty entry, no repeat, sorted by code unit. */
export function normalizeCriticalSites(domains: Iterable<string>): string[] {
  const out = new Set<string>();
  for (const domain of domains) {
    const key = domain.trim().toLowerCase();
    if (key !== '') out.add(key);
  }
  return [...out].sort();
}

/** A meta whose list is put in the kept form. */
export function makeMeta(
  fields: { criticalSites?: Iterable<string>; changedAt?: number; extra?: ReadonlyArray<readonly [string, string]> } = {},
): SpaceReportMeta {
  return {
    criticalSites: Object.freeze(normalizeCriticalSites(fields.criticalSites ?? [])) as readonly string[],
    changedAt: fields.changedAt ?? 0,
    extra: Object.freeze((fields.extra ?? []).map(([key, raw]) => Object.freeze([key, raw] as const))),
  };
}

/** The settings of a space that has none yet. */
export const emptyMeta = (): SpaceReportMeta => makeMeta();

/** Whether `domain` is marked, compared as the list is kept (trimmed, lower case). */
export function isCritical(meta: SpaceReportMeta, domain: string): boolean {
  return meta.criticalSites.includes(domain.trim().toLowerCase());
}

/** `meta` with `domain` marked critical and the change stamped `now`; the same object when it already is, or `domain` is empty. */
export function withSite(meta: SpaceReportMeta, domain: string, now: number): SpaceReportMeta {
  if (domain.trim() === '' || isCritical(meta, domain)) return meta;
  return makeMeta({ criticalSites: [...meta.criticalSites, domain], changedAt: now, extra: meta.extra });
}

/** `meta` with `domain` no longer critical and the change stamped `now`; the same object when it was not. */
export function withoutSite(meta: SpaceReportMeta, domain: string, now: number): SpaceReportMeta {
  if (!isCritical(meta, domain)) return meta;
  const key = domain.trim().toLowerCase();
  return makeMeta({ criticalSites: meta.criticalSites.filter((site) => site !== key), changedAt: now, extra: meta.extra });
}

/**
 * The compact text that is sealed: the label, the list, the time, then the unknown keys with their values as
 * they were read, in that order, as the format's fixture holds it.
 */
export function metaToText(meta: SpaceReportMeta): string {
  const head = `{"format":${JSON.stringify(SPACE_REPORT_FORMAT)},"criticalSites":${JSON.stringify(meta.criticalSites)},"changedAt":${JSON.stringify(meta.changedAt)}`;
  return `${head}${meta.extra.map(([key, raw]) => `,${JSON.stringify(key)}:${raw}`).join('')}}`;
}

/** Whether two metas hold the same data (a change that leaves it so is not written). */
export function sameMeta(a: SpaceReportMeta, b: SpaceReportMeta): boolean {
  return metaToText(a) === metaToText(b);
}

const KNOWN = new Set(['format', 'criticalSites', 'changedAt']);

const WHITESPACE = /[ \t\n\r]/;

/** The index just past the string that starts at `from` (a `"`), whose escapes are skipped. */
function endOfString(text: string, from: number): number {
  let at = from + 1;
  while (at < text.length && text[at] !== '"') at += text[at] === '\\' ? 2 : 1;
  return at + 1;
}

/** `raw`, a JSON value, without the whitespace between its tokens. Strings are left as they are. */
function compact(raw: string): string {
  let out = '';
  for (let at = 0; at < raw.length; ) {
    const char = raw[at] as string;
    if (char === '"') {
      const end = endOfString(raw, at);
      out += raw.slice(at, end);
      at = end;
    } else {
      if (!WHITESPACE.test(char)) out += char;
      at += 1;
    }
  }
  return out;
}

/**
 * The members of the JSON object `text` (which parses) as [key, compact raw value] in the order they are
 * written. A key written twice keeps its first place and its last value, as a parsed map would.
 */
function membersOf(text: string): Array<[string, string]> {
  const members = new Map<string, string>();
  const skip = (from: number): number => {
    let at = from;
    while (at < text.length && WHITESPACE.test(text[at] as string)) at += 1;
    return at;
  };
  let at = skip(text.indexOf('{') + 1);
  while (text[at] === '"') {
    const keyEnd = endOfString(text, at);
    const key = JSON.parse(text.slice(at, keyEnd)) as string;
    at = skip(skip(keyEnd) + 1); // past the colon
    const start = at;
    if (text[at] === '"') {
      at = endOfString(text, at);
    } else if (text[at] === '{' || text[at] === '[') {
      let depth = 0;
      do {
        const char = text[at];
        if (char === '"') {
          at = endOfString(text, at);
          continue;
        }
        if (char === '{' || char === '[') depth += 1;
        if (char === '}' || char === ']') depth -= 1;
        at += 1;
      } while (depth > 0);
    } else {
      while (at < text.length && !/[,}\] \t\n\r]/.test(text[at] as string)) at += 1;
    }
    members.set(key, compact(text.slice(start, at)));
    at = skip(at);
    if (text[at] === ',') at = skip(at + 1);
  }
  return [...members];
}

/** A whole number, also from a JSON number written with a fraction (`30.0` is 30); null for anything else. */
function wholeNumber(value: unknown): number | null {
  return typeof value === 'number' && Number.isFinite(value) ? Math.round(value) : null;
}

/**
 * Reads the sealed text. A `format` other than `SPACE_REPORT_FORMAT`, or none, is a `SpaceReportFormatError`.
 * A `criticalSites` that is not an array reads as none, entries that are not strings are dropped, and a
 * missing `changedAt` is 0. The keys it doesn't know are kept with their text.
 */
export function parseMeta(text: string): SpaceReportMeta {
  let json: unknown;
  try {
    json = JSON.parse(text);
  } catch {
    throw new SpaceReportFormatError('space report data is JSON');
  }
  if (typeof json !== 'object' || json === null || Array.isArray(json)) {
    throw new SpaceReportFormatError('space report data is a JSON object');
  }
  const record = json as Record<string, unknown>;
  if (record['format'] !== SPACE_REPORT_FORMAT) {
    throw new SpaceReportFormatError(`a space report of another format: ${String(record['format'])}`);
  }
  const sites = record['criticalSites'];
  return makeMeta({
    criticalSites: Array.isArray(sites) ? sites.filter((site): site is string => typeof site === 'string') : [],
    changedAt: wholeNumber(record['changedAt']) ?? 0,
    extra: membersOf(text).filter(([key]) => !KNOWN.has(key)),
  });
}
