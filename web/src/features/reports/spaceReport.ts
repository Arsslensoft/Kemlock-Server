// The space report (docs/security-reports.md of kemlock-core, section 13.3): the engine of sections 1
// to 6 run over the items of a space the person manages, with its findings grouped by site and the
// sites a manager marked critical put first. `spaceReport` is a pure function of the engine's input;
// who runs it and over which items is `spaceAccess.ts`, and the critical list is `spaceReportMeta.ts`.
import { report } from './engine';
import type { StrengthEstimator } from './strength/estimator';
import { normalizeCriticalSites } from './spaceReportMeta';
import { type Finding, type ReportInput, type ReportResult, SEVERITY_ORDER, type Severity } from './types';

/** The `domain` of the group that holds the findings on items with no site: any item but a login, and a login with no website. */
export const NO_SITE = '';

/** The findings on one site of a space. */
export interface SiteReport {
  /** The registrable domain, or `NO_SITE`. */
  domain: string;
  /** Whether a manager marked the site critical. `NO_SITE` never is. */
  critical: boolean;
  /** Every finding that names an item of this site, in the engine's order. One that names items of several sites is in each, whole. */
  findings: Finding[];
  /** The items of this site that have a finding, each once, sorted ascending by code unit. */
  itemIds: string[];
}

export interface SpaceReport {
  /** 0 to 100 over the logins the report covers, or null when it covers none. */
  score: number | null;
  /** The sites with findings: critical first, then by the most serious severity, then by how many findings (more first), then by domain. */
  bySite: SiteReport[];
  /** The number of findings of each kind (the engine's, after dismissals). */
  counts: ReportResult['counts'];
}

const rank = (severity: Severity): number => SEVERITY_ORDER.indexOf(severity);

/** The most serious severity among the findings of a site (info for none). */
export function worstSeverity(findings: readonly Finding[]): Severity {
  let worst: Severity = 'info';
  for (const finding of findings) if (rank(finding.severity) < rank(worst)) worst = finding.severity;
  return worst;
}

/** Order of `bySite`: critical, then the worst severity, then more findings, then `NO_SITE` after its ties, then the domain by code unit. */
function compareSites(a: SiteReport, b: SiteReport): number {
  if (a.critical !== b.critical) return a.critical ? -1 : 1;
  const bySeverity = rank(worstSeverity(a.findings)) - rank(worstSeverity(b.findings));
  if (bySeverity !== 0) return bySeverity;
  const byCount = b.findings.length - a.findings.length;
  if (byCount !== 0) return byCount;
  if ((a.domain === NO_SITE) !== (b.domain === NO_SITE)) return a.domain === NO_SITE ? 1 : -1;
  return a.domain < b.domain ? -1 : a.domain > b.domain ? 1 : 0;
}

/**
 * Groups a result by site. For each finding, for each item it names, for each site of that item (a
 * login's `domains`; none puts it under `NO_SITE`): the finding is added to the site once, whole, and
 * the item to the site's `itemIds`. A site with no finding is not listed.
 */
export function groupSpaceReport(input: ReportInput, result: ReportResult, criticalSites: Iterable<string> = []): SpaceReport {
  const critical = new Set(normalizeCriticalSites(criticalSites));
  const domainsOf = new Map(input.logins.map((login) => [login.id, login.domains]));
  const findingsOf = new Map<string, Finding[]>();
  const itemsOf = new Map<string, Set<string>>();
  for (const finding of result.findings) {
    const placed = new Set<string>();
    for (const id of finding.itemIds) {
      const domains = domainsOf.get(id);
      for (const domain of domains === undefined || domains.length === 0 ? [NO_SITE] : domains) {
        if (!placed.has(domain)) {
          placed.add(domain);
          const list = findingsOf.get(domain) ?? [];
          list.push(finding);
          findingsOf.set(domain, list);
        }
        const items = itemsOf.get(domain) ?? new Set<string>();
        items.add(id);
        itemsOf.set(domain, items);
      }
    }
  }
  const bySite = [...findingsOf].map(
    ([domain, findings]): SiteReport => ({
      domain,
      critical: domain !== NO_SITE && critical.has(domain),
      findings,
      itemIds: [...(itemsOf.get(domain) ?? [])].sort(),
    }),
  );
  bySite.sort(compareSites);
  return { score: result.score, bySite, counts: result.counts };
}

/** Runs the engine over `input`, the items of the space the person manages, and groups the findings by site. */
export async function spaceReport(
  input: ReportInput,
  deps: { estimate: StrengthEstimator },
  criticalSites: Iterable<string> = [],
): Promise<SpaceReport> {
  return groupSpaceReport(input, await report(input, deps), criticalSites);
}
