// The report settings of a space (docs/security-reports.md of kemlock-core, section 12.4): the list of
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
//   are kept in `extra` and written back after the three, in the order they were read.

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
  /** Keys this version doesn't know, kept as they were. */
  readonly extra: Readonly<Record<string, unknown>>;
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
export function makeMeta(fields: { criticalSites?: Iterable<string>; changedAt?: number; extra?: Record<string, unknown> } = {}): SpaceReportMeta {
  return {
    criticalSites: Object.freeze(normalizeCriticalSites(fields.criticalSites ?? [])) as readonly string[],
    changedAt: fields.changedAt ?? 0,
    extra: fields.extra ?? {},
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
  return makeMeta({ criticalSites: [...meta.criticalSites, domain], changedAt: now, extra: { ...meta.extra } });
}

/** `meta` with `domain` no longer critical and the change stamped `now`; the same object when it was not. */
export function withoutSite(meta: SpaceReportMeta, domain: string, now: number): SpaceReportMeta {
  if (!isCritical(meta, domain)) return meta;
  const key = domain.trim().toLowerCase();
  return makeMeta({ criticalSites: meta.criticalSites.filter((site) => site !== key), changedAt: now, extra: { ...meta.extra } });
}

/** The JSON that is sealed: the label, the list, the time, then the unknown keys. */
export function metaToJson(meta: SpaceReportMeta): Record<string, unknown> {
  return { format: SPACE_REPORT_FORMAT, criticalSites: [...meta.criticalSites], changedAt: meta.changedAt, ...meta.extra };
}

/** The compact text that is sealed: the keys in this order, as the format's fixture holds it. */
export function metaToText(meta: SpaceReportMeta): string {
  return JSON.stringify(metaToJson(meta));
}

/** Whether two metas hold the same data (a change that leaves it so is not written). */
export function sameMeta(a: SpaceReportMeta, b: SpaceReportMeta): boolean {
  return metaToText(a) === metaToText(b);
}

const KNOWN = new Set(['format', 'criticalSites', 'changedAt']);

/** A whole number, also from a JSON number written with a fraction (`30.0` is 30); null for anything else. */
function wholeNumber(value: unknown): number | null {
  return typeof value === 'number' && Number.isFinite(value) ? Math.round(value) : null;
}

/**
 * Reads the sealed text. A `format` other than `SPACE_REPORT_FORMAT`, or none, is a `SpaceReportFormatError`.
 * A `criticalSites` that is not an array reads as none, entries that are not strings are dropped, and a
 * missing `changedAt` is 0.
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
  // `fromEntries` defines each key as data, so a key named `__proto__` is kept as one and changes no prototype.
  const extra = Object.fromEntries(Object.entries(record).filter(([key]) => !KNOWN.has(key)));
  return makeMeta({
    criticalSites: Array.isArray(sites) ? sites.filter((site): site is string => typeof site === 'string') : [],
    changedAt: wholeNumber(record['changedAt']) ?? 0,
    extra,
  });
}
