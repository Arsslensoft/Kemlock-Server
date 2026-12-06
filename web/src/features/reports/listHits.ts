// "N logins appear in a new breach" (plan 17, phase 2): the web has no background process, so on
// load, once the lists are in, the report's compromisedSite ids are compared with the ones of the
// last visit. This browser keeps those ids (finding ids only: item ids and breach dates, no names and
// no secrets), per account, and the first visit stores them and says nothing.
import { newCompromisedSites } from './links';
import type { Finding, ReportResult } from './types';

const KEY = 'kemlock.reports.hits';

export type HitStorage = Pick<Storage, 'getItem' | 'setItem'>;

function browserStorage(): HitStorage | undefined {
  try {
    return window.localStorage;
  } catch {
    return undefined;
  }
}

/** The ids stored for the account, or undefined when there are none yet (the first run) or they can't be read. */
export function readHitIds(account: string, storage: HitStorage | undefined = browserStorage()): string[] | undefined {
  try {
    const raw = storage?.getItem(`${KEY}.${account}`);
    if (!raw) return undefined;
    const parsed: unknown = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed.filter((id): id is string => typeof id === 'string') : undefined;
  } catch {
    return undefined;
  }
}

export function writeHitIds(account: string, ids: readonly string[], storage: HitStorage | undefined = browserStorage()): void {
  try {
    storage?.setItem(`${KEY}.${account}`, JSON.stringify([...ids].sort()));
  } catch {
    // Blocked storage: the notice comes again next time, which is harmless.
  }
}

/**
 * The compromisedSite ids of a result, dismissed ones too: a finding the person dismissed is not new
 * when it comes back, so restoring it does not announce it.
 */
export function hitIdsOf(result: Pick<ReportResult, 'findings' | 'dismissed'>): string[] {
  const kept = result.findings.filter((finding) => finding.kind === 'compromisedSite').map((finding) => finding.id);
  const dismissed = result.dismissed.filter((id) => id.startsWith('compromisedSite:'));
  return [...new Set([...kept, ...dismissed])].sort();
}

/**
 * Whether the breach list in use is the one the hits may be stored from. With the refresh not asked
 * for, the bundled list is the list. With it asked for, only the server's list is: while it loads, or
 * after it failed or was unusable, the bundled one is in use, and its hits stored now would be
 * announced as new at the next visit that has the refreshed list.
 */
export function hitsStorable(refreshAsked: boolean, breachesFrom: 'server' | 'bundled' | undefined): boolean {
  return !refreshAsked || breachesFrom === 'server';
}

/**
 * The findings of `result` that are new since `before` (the stored ids), and the ids to store now. With
 * nothing stored (the first run) nothing is new.
 */
export function planHits(before: readonly string[] | undefined, result: ReportResult): { fresh: Finding[]; store: string[] } {
  const store = hitIdsOf(result);
  if (before === undefined) return { fresh: [], store };
  const known = before.map((id): Pick<Finding, 'kind' | 'id'> => ({ kind: 'compromisedSite', id }));
  return { fresh: newCompromisedSites(known, result.findings), store };
}
