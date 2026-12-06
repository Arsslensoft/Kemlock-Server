// Everything the Space report page needs, joined: the space as the person sees it, the items they
// manage with the passwords their grants hide left out, the bundled lists, the engine's result grouped by
// site, the space's critical sites (sealed report data, opened by the worker), and the change-password
// requests. The page itself (SpaceReportView.tsx) only draws it.
//
// The report runs over the bundled breach and two-step lists and without Pwned Passwords: the person's own
// opt-in for the network checks is the Security page's, and a space report is for the managers' view of
// the space's logins as they stand.
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useCallback, useEffect, useMemo, useState } from 'react';
import { session } from '@/app/services';
import { useSessionState } from '@/app/session';
import { spaceDeps } from '@/features/spaces/deps';
import { openSpaceKeys } from '@/features/spaces/keys';
import { useVault } from '@/features/vault/hooks';
import { type VaultItem, spaceOf } from '@/features/vault/vault';
import { type ChangePasswordRequestDto, isHomeOnly } from '@/api/spaceReports';
import { spaceReportsApi } from './client';
import { loadBundled } from './data';
import { report } from './engine';
import { readLocalDismissals } from './localDismissals';
import { buildInput } from './mapper';
import { canRunSpaceReport, isSpaceAdmin, spaceReportScope } from './spaceAccess';
import { type SpaceReport, groupSpaceReport } from './spaceReport';
import { withSite, withoutSite } from './spaceReportMeta';
import {
  type SpaceReportMetaOutcome,
  type SpaceReportStoreDeps,
  editSpaceReportMeta,
  readSpaceReportState,
  resetSpaceReportMeta,
} from './spaceReportStore';
import { loadEstimator } from './strength';
import type { ReportInput, ReportResult } from './types';
import { useReportSettings } from './useReportSettings';
import { useAskChangePassword, useSpaceAccess, useSpaceRequests } from './useSpaceRequests';

/** How marking a site ended, for the page to say. */
export type MarkOutcome = SpaceReportMetaOutcome['kind'] | 'failed' | 'forbidden' | 'home-only';

/** How asking the editors of an item to change its password ended. */
export type AskOutcome = 'asked' | 'home-only' | 'failed';

export interface SpaceReportPage {
  isLoading: boolean;
  /** The space's name, when it opens. */
  name: string | null;
  /** The person manages nothing here: no report. */
  noAccess: boolean;
  /** The engine failed. */
  failed: boolean;
  /** The grouped report; undefined until it has run. */
  report: SpaceReport | undefined;
  /** The items by id, for the names. */
  items: ReadonlyMap<string, VaultItem>;
  /** An Owner or Admin may mark sites critical (the server takes the write from no one else). */
  canMark: boolean;
  /** The space's critical sites, sorted: those with no finding are not in `report.bySite`. */
  criticalSites: readonly string[];
  /** The critical sites could not be read, so the report is shown without them. */
  metaFailed: boolean;
  /** The critical sites were sealed under an older key of the space that is no longer held: they can only be reset. */
  metaLost: boolean;
  /** Writes an empty list under the space's current key (an Owner or Admin), after the person agreed. */
  reset: () => Promise<MarkOutcome>;
  /** The space is replicated and this server is a replica: its report data and requests are kept at the home server. */
  homeOnly: boolean;
  /** The open change-password requests by lower-case item id. */
  requests: ReadonlyMap<string, ChangePasswordRequestDto>;
  mark: (domain: string, critical: boolean) => Promise<MarkOutcome>;
  ask: (itemId: string) => Promise<AskOutcome>;
}

const storeDeps: SpaceReportStoreDeps = {
  api: spaceReportsApi,
  crypto: spaceDeps.crypto,
  ensureKeys: async (space) => {
    await openSpaceKeys(spaceDeps, space);
  },
};

const NO_SITES: readonly string[] = [];

export const spaceMetaKey = (space: string) => ['space-report-meta', space] as const;

export function useSpaceReport(space: string): SpaceReportPage {
  const client = useQueryClient();
  const account = useSessionState(session).userId ?? '';
  const access = useSpaceAccess(space);
  const view = access.data?.view;
  const { active, isLoading: vaultLoading } = useVault();
  const { settings, isLoading: settingsLoading } = useReportSettings();
  const bundled = useQuery({ queryKey: ['reports', 'lists', 'bundled'], queryFn: loadBundled, staleTime: Number.POSITIVE_INFINITY });
  const requests = useSpaceRequests(space);
  const asking = useAskChangePassword(space);

  const allowed = view !== undefined && canRunSpaceReport(view, view.groups);
  const meta = useQuery({
    queryKey: [...spaceMetaKey(space), view?.space.keyVersion],
    enabled: allowed,
    queryFn: () => readSpaceReportState(storeDeps, space, view?.space.keyVersion ?? 0),
    staleTime: 30_000,
    retry: false,
  });
  const homeOnly = (meta.isError && isHomeOnly(meta.error)) || requests.homeOnly;
  const critical = meta.data?.kind === 'read' ? meta.data.meta.criticalSites : NO_SITES;
  const lost = meta.data?.kind === 'lost' ? meta.data : undefined;

  // The items of this space the person manages, and those whose password their grants hide.
  const scoped = useMemo(() => {
    if (view === undefined || !allowed) return undefined;
    const own = active.filter((item) => spaceOf(item.owner) === space);
    const scope = spaceReportScope(view, view.groups, own);
    return { items: own.filter((item) => scope.itemIds.has(item.id)), hidden: scope.hiddenPasswordIds };
  }, [active, allowed, space, view]);
  const items = useMemo(() => new Map((scoped?.items ?? []).map((item) => [item.id, item])), [scoped]);

  const ready = scoped !== undefined && bundled.data !== undefined && !vaultLoading && !settingsLoading;
  const input: ReportInput | undefined = useMemo(() => {
    if (!ready || !scoped || !bundled.data) return undefined;
    return buildInput(scoped.items, {
      now: Date.now(),
      oldPasswordDays: settings.oldPasswordDays.value,
      data: bundled.data.data,
      hidesPassword: (item) => scoped.hidden.has(item.id),
      localDismissals: readLocalDismissals(account),
    });
  }, [account, bundled.data, ready, scoped, settings.oldPasswordDays.value]);

  const [result, setResult] = useState<{ input: ReportInput; result: ReportResult }>();
  const [failed, setFailed] = useState(false);
  useEffect(() => {
    if (!input) return undefined;
    let live = true;
    void (async () => {
      try {
        const estimate = await loadEstimator();
        const next = await report(input, { estimate });
        if (live) {
          setResult({ input, result: next });
          setFailed(false);
        }
      } catch {
        if (live) setFailed(true);
      }
    })();
    return () => {
      live = false;
    };
  }, [input]);

  // Marking a site only regroups: the engine's result stays.
  const grouped = useMemo(() => (result ? groupSpaceReport(result.input, result.result, critical) : undefined), [critical, result]);

  const keyVersion = view?.space.keyVersion;
  const mark = useCallback(
    async (domain: string, wanted: boolean): Promise<MarkOutcome> => {
      if (keyVersion === undefined) return 'failed';
      try {
        const outcome = await editSpaceReportMeta(storeDeps, {
          space,
          keyVersion,
          change: (current) => (wanted ? withSite(current, domain, Date.now()) : withoutSite(current, domain, Date.now())),
        });
        if (outcome.kind === 'written' || outcome.kind === 'unchanged') {
          await client.invalidateQueries({ queryKey: spaceMetaKey(space) });
        } else if (outcome.kind === 'keys-moved') {
          // The keys were replaced: fetch them again, and the next try seals under the new version.
          await client.invalidateQueries({ queryKey: ['space-access', space] });
        }
        return outcome.kind;
      } catch (error) {
        if (isHomeOnly(error)) return 'home-only';
        return typeof error === 'object' && error !== null && 'status' in error && (error as { status: unknown }).status === 403 ? 'forbidden' : 'failed';
      }
    },
    [client, keyVersion, space],
  );
  const reset = useCallback(async (): Promise<MarkOutcome> => {
    if (keyVersion === undefined || lost === undefined) return 'failed';
    try {
      const outcome = await resetSpaceReportMeta(storeDeps, { space, keyVersion, expectedRevision: lost.revision, now: Date.now() });
      // After a lost race or a replaced key the blob is read again, and the person is asked again if it is still lost.
      await client.invalidateQueries({ queryKey: spaceMetaKey(space) });
      if (outcome.kind === 'keys-moved') await client.invalidateQueries({ queryKey: ['space-access', space] });
      return outcome.kind;
    } catch (error) {
      if (isHomeOnly(error)) return 'home-only';
      return typeof error === 'object' && error !== null && 'status' in error && (error as { status: unknown }).status === 403 ? 'forbidden' : 'failed';
    }
  }, [client, keyVersion, lost, space]);
  const { mutateAsync: askAsync } = asking;
  const ask = useCallback(
    async (itemId: string): Promise<AskOutcome> => {
      try {
        await askAsync(itemId);
        return 'asked';
      } catch (error) {
        return isHomeOnly(error) ? 'home-only' : 'failed';
      }
    },
    [askAsync],
  );

  return {
    isLoading: access.isPending || vaultLoading || settingsLoading || (allowed && (bundled.isPending || meta.isPending)),
    name: access.data?.name ?? null,
    noAccess: access.isError || (view !== undefined && !allowed),
    failed,
    report: grouped,
    items,
    canMark: view !== undefined && isSpaceAdmin(view),
    criticalSites: critical,
    metaFailed: meta.isError && !homeOnly,
    metaLost: lost !== undefined,
    reset,
    homeOnly,
    requests: requests.byItem,
    mark,
    ask,
  };
}
