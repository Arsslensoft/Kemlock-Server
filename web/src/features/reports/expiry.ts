// When a card, an identity document or a key stops being valid, as the security reports need it
// (docs/security-reports.md of kemlock-core, section 2, "ReportDated"): the `expiresAt` of each, the
// epoch ms of the last instant it is valid. Every date is read in UTC and no other time zone is used.
// A port of core's lib/features/reports/report_expiry.dart over the web vault's item bodies.
import type { ItemData } from '@/features/vault/vault';
import { DAY_MS, type DatedType, LEAD_DAYS } from './types';

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** The epoch ms of 00:00 UTC of a calendar day, valid for years 0 to 99 as well (`Date.UTC` maps those to 19xx). */
function utcMs(year: number, month: number, day: number): number {
  const date = new Date(0);
  date.setUTCFullYear(year, month - 1, day);
  return date.getTime();
}

/** `YYYY-MM-DD`, the UTC day that holds `ms` (epoch ms). It is the `context` of an `expired` or `expiring` finding. */
export function utcDateOf(ms: number): string {
  return new Date(ms).toISOString().slice(0, 10);
}

const DATE = /^(\d{4})-(\d{2})-(\d{2})$/;

/**
 * The last millisecond of the UTC day `text` names, `yyyy-mm-dd`: four digits, two, two and a real
 * calendar day. Null for any other text, and for a value that is not text.
 */
export function expiresAtOfDate(text: unknown): number | null {
  if (typeof text !== 'string') return null;
  const found = DATE.exec(text);
  if (!found) return null;
  const [year, month, day] = [Number(found[1]), Number(found[2]), Number(found[3])];
  const start = new Date(utcMs(year, month, day));
  if (start.getUTCFullYear() !== year || start.getUTCMonth() + 1 !== month || start.getUTCDate() !== day) return null;
  return utcMs(year, month, day + 1) - 1;
}

/** An integer the way core's `asInt` reads a JSON number (a finite double is rounded); null for anything else. */
function asInt(value: unknown): number | null {
  return typeof value === 'number' && Number.isFinite(value) ? Math.round(value) : null;
}

/** A card's year as core's `cardYear` reads it: four digits, or one or two for 2000 plus the number. */
function cardYear(year: number | null): number | null {
  if (year === null) return null;
  if (year >= 0 && year <= 99) return 2000 + year;
  if (year >= 1000 && year <= 9999) return year;
  return null;
}

/**
 * When a card expires: the last millisecond of its `expMonth` (December when there is none), UTC.
 * Null for a card with no year, or a year or month that can't be read.
 */
export function cardExpiresAt(data: ItemData | null | undefined): number | null {
  const year = cardYear(asInt(data?.['expYear']));
  if (year === null) return null;
  const month = asInt(data?.['expMonth']) ?? 12;
  if (month < 1 || month > 12) return null;
  return utcMs(year, month + 1, 1) - 1;
}

export interface DatedExpiry {
  type: DatedType;
  expiresAt: number;
}

/**
 * The expiry an identity reports, or null when none of its documents has a readable `expiresOn`.
 *
 * A document is dropped when another of the same stored `type` (the raw string) expires later (the
 * newer passport replaces the old one; two that expire the same day are neither dropped). Of the
 * documents left, the one whose alert window opens first is used (the smallest `expiresAt - lead *
 * 86400000`), the earlier in the list on a tie. Its type is `passport` for a passport, else `identity`.
 */
export function identityExpiry(data: ItemData | null | undefined): DatedExpiry | null {
  const documents = data?.['documents'];
  if (!Array.isArray(documents)) return null;
  const candidates: Array<{ raw: string; at: number }> = [];
  for (const document of documents) {
    if (!isRecord(document)) continue;
    const at = expiresAtOfDate(document['expiresOn']);
    if (at === null) continue;
    const raw = typeof document['type'] === 'string' ? document['type'] : 'other';
    candidates.push({ raw, at });
  }
  const latest = new Map<string, number>();
  for (const candidate of candidates) {
    const held = latest.get(candidate.raw);
    if (held === undefined || candidate.at > held) latest.set(candidate.raw, candidate.at);
  }
  let best: DatedExpiry | null = null;
  let bestOpens = 0;
  for (const candidate of candidates) {
    if (candidate.at !== latest.get(candidate.raw)) continue;
    const type: DatedType = candidate.raw === 'passport' ? 'passport' : 'identity';
    const opens = candidate.at - LEAD_DAYS[type] * DAY_MS;
    if (best === null || opens < bestOpens) {
      best = { type, expiresAt: candidate.at };
      bestOpens = opens;
    }
  }
  return best;
}

/** An ISO 8601 date and time that says its zone: `Z` or an offset such as `+02:00`. */
const ZONED = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:\d{2})$/;

/** The epoch ms of a zoned ISO 8601 text; null for a text with no zone (it would be read in local time) or none at all. */
function instantOf(text: string): number | null {
  if (!ZONED.test(text)) return null;
  const at = Date.parse(text);
  return Number.isFinite(at) ? at : null;
}

/**
 * The expiry of a key item, or null when it has none.
 *
 * A key is stored under one of four server kinds: `pgp-key`, `ssh-key`, `certificate` (a `signing`
 * key that holds a certificate's PEM) and `key`, where core's `km_kinds.dart` puts every other key. Core reads a PGP key's expiry from its key material;
 * the web doesn't parse that, and reads what its 60-day PGP check always has: the `expiresAt` (or
 * `expires`) date a body carries. A date-only value is valid through the end of that UTC day; a date
 * and time must say its zone (`Z` or an offset), else it is no expiry rather than a local-time guess. Every
 * other key, a certificate included, is dated by its `expiresOn` (section 11), a UTC date; a value
 * that is not a `yyyy-mm-dd` string is no expiry.
 */
export function keyExpiry(kind: string, data: ItemData | null | undefined): DatedExpiry | null {
  if (kind === 'pgp-key') {
    const raw = data?.['expiresAt'] ?? data?.['expires'];
    if (typeof raw !== 'string') return null;
    const at = expiresAtOfDate(raw) ?? instantOf(raw);
    return at !== null ? { type: 'pgpKey', expiresAt: at } : null;
  }
  if (kind === 'ssh-key' || kind === 'key' || kind === 'certificate') {
    const at = expiresAtOfDate(data?.['expiresOn']);
    return at === null ? null : { type: 'sshKey', expiresAt: at };
  }
  return null;
}
