// Everything the Security page needs, joined: the opened vault, the synced settings, this device's
// confirmation, the lists, the Pwned Passwords answers and the engine's result. The page itself
// (SecurityView.tsx) only draws it.
import { useQuery } from '@tanstack/react-query';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { session } from '@/app/services';
import { useSessionState } from '@/app/session';
import { browserStorage, createDismissedStore } from '@/features/duplicates/dismissed';
import { spaceDeps } from '@/features/spaces/deps';
import { type Issue, analyse as analyseKeys } from '@/features/health/analyse';
import { pwnedCounts } from '@/features/health/hibp';
import { useCanWrite, useVault, useVaultActions, useWritableCollections } from '@/features/vault/hooks';
import { type SaveInput, type VaultItem, loginOf } from '@/features/vault/vault';
import { reportsApi } from './client';
import { type LoadedData, loadBundled, refreshed } from './data';
import { parseFindingId, planDismiss, planMigration, planRestore } from './dismissals';
import { report } from './engine';
import { httpsFields } from './https';
import { isPasswordHidden, loadHiddenCollections } from './hidden';
import {
  type LeakConfirmation,
  forgetOldChoice,
  migrateOldChoice,
  readLeakConfirmation,
  writeLeakConfirmation,
} from './leakConfirmation';
import { addLocalDismissal, readLocalDismissals, removeLocalDismissal } from './localDismissals';
import { buildInput } from './mapper';
import { hitsStorable, planHits, readHitIds, writeHitIds } from './listHits';
import { loadEstimator } from './strength';
import type { Dismissal, Finding, FindingKind, ReportInput, ReportResult } from './types';
import { useReportSettings } from './useReportSettings';

/** The old per-browser "dealt with" list of the Health page. */
const oldDealtWith = createDismissedStore(browserStorage(), 'kemlock.health.dealtWith');
/** The key checks keep a per-browser list: a key's algorithm is not a report finding. */
const keyDealtWith = oldDealtWith;

export interface Security {
  isLoading: boolean;
  /** The engine's answer; undefined until it has run. */
  result: ReportResult | undefined;
  failed: boolean;
  /** Items by id, for the names. */
  items: ReadonlyMap<string, VaultItem>;
  /** Whether the person may change an item (a read-only shared one can only be dismissed on this device). */
  canWrite: (item: VaultItem) => boolean;
  keyIssues: Issue[];
  /** How many logins a breach list hit since the last visit to this page; 0 on a first visit, and after `dismissNewHits`. */
  newHits: number;
  data: LoadedData | undefined;
  /** The synced setting, and this device's answer. */
  leakCheck: boolean;
  confirmation: LeakConfirmation;
  /** Pwned Passwords is on and confirmed here. */
  leakActive: boolean;
  checking: boolean;
  checkFailed: boolean;
  listRefresh: boolean;
  /** The synced setting for when a password counts as old, in days; 0 is off. */
  oldPasswordDays: number;
  /** The operator lets the server fetch the lists. */
  listsFetch: boolean;
  listsFromServer: boolean;
  setLeakCheck: (on: boolean) => Promise<void>;
  confirmHere: (yes: boolean) => void;
  setListRefresh: (on: boolean) => Promise<void>;
  setOldPasswordDays: (days: number) => Promise<void>;
  checkNow: () => void;
  dismiss: (finding: Finding) => Promise<void>;
  restore: (id: string) => Promise<void>;
  switchToHttps: (finding: Finding) => Promise<void>;
  dismissKeyIssue: (issue: Issue) => void;
  dismissNewHits: () => void;
}

export function useSecurity(): Security {
  const { active, isLoading } = useVault();
  const account = useSessionState(session).userId ?? '';
  const { settings, isLoading: settingsLoading, change } = useReportSettings();
  const canWrite = useCanWrite();
  const writable = useWritableCollections();
  const { saveMany } = useVaultActions();
  const { mutateAsync: writeMany } = saveMany;

  const items = useMemo(() => new Map(active.map((item) => [item.id, item])), [active]);

  // ---- this device's confirmation, and the migration of what the Health page kept ------------
  // The answer counts only while its stamp is the synced `leakCheck.changedAt` (leakConfirmation.ts).
  const leakCheck = settings.leakCheck.value;
  const stamp = settings.leakCheck.changedAt;
  // The answer is read at each render (a small value in local storage); `setAnswered` only asks for one.
  const [, setAnswered] = useState(0);
  const [migrated, setMigrated] = useState(false);
  const confirmation: LeakConfirmation = leakCheck ? readLeakConfirmation(account, stamp) : undefined;
  const migrating = useRef(false);
  useEffect(() => {
    if (migrating.current || isLoading || settingsLoading || account === '') return;
    migrating.current = true;
    void (async () => {
      const old = migrateOldChoice(account);
      try {
        if (old === 'on') {
          // The synced value goes first, then the answer is recorded with its new stamp.
          const now =
            !settings.leakCheck.value && settings.leakCheck.changedAt === 0 ? await change({ leakCheck: true }) : settings;
          if (now.leakCheck.value && readLeakConfirmation(account, now.leakCheck.changedAt) === undefined) {
            writeLeakConfirmation(account, 'confirmed', now.leakCheck.changedAt);
          }
        }
        if (old !== undefined) forgetOldChoice(account);
      } catch {
        // The synced setting could not be written; the old answer stays and the next visit tries again.
      }
      setAnswered((n) => n + 1);
      setMigrated(true);
    })();
  }, [account, change, isLoading, settings, settingsLoading]);

  // With the synced setting off the stored answer is no longer needed (docs/security-reports.md, section 7).
  useEffect(() => {
    if (!migrated || settingsLoading || leakCheck) return;
    writeLeakConfirmation(account, undefined, 0);
  }, [account, leakCheck, migrated, settingsLoading]);

  const confirmHere = useCallback(
    (yes: boolean) => {
      writeLeakConfirmation(account, yes ? 'confirmed' : 'declined', stamp);
      setAnswered((n) => n + 1);
    },
    [account, stamp],
  );
  const setLeakCheck = useCallback(
    async (on: boolean) => {
      const next = await change({ leakCheck: on });
      // Whoever turns it on here has just said yes here, under the stamp the write gave the setting; turning
      // it off clears the answer (the effect above).
      if (on) {
        writeLeakConfirmation(account, 'confirmed', next.leakCheck.changedAt);
        setAnswered((n) => n + 1);
      }
    },
    [account, change],
  );
  const leakActive = leakCheck && confirmation === 'confirmed';

  // ---- hidden passwords ----------------------------------------------------------------------
  const hiddenQuery = useQuery({
    queryKey: ['reports', 'hidden', account],
    queryFn: () => loadHiddenCollections(spaceDeps),
    staleTime: 60_000,
    retry: false,
  });
  const hidden = hiddenQuery.data;
  const hidesPassword = useCallback((item: VaultItem) => isPasswordHidden(item, hidden), [hidden]);

  // ---- the lists -----------------------------------------------------------------------------
  const config = useQuery({
    queryKey: ['reports', 'config'],
    queryFn: () => reportsApi.config(),
    staleTime: 60_000,
    retry: false,
  });
  const listsFetch = config.data?.lists.fetch === true;
  const refreshLists = settings.listRefresh.value && listsFetch;
  const bundled = useQuery({ queryKey: ['reports', 'lists', 'bundled'], queryFn: loadBundled, staleTime: Number.POSITIVE_INFINITY });
  // At most daily: the answer is kept for the day, in memory, and a failure leaves the bundled lists in use.
  const fromServer = useQuery({
    queryKey: ['reports', 'lists', 'server', account],
    enabled: refreshLists && bundled.data !== undefined,
    staleTime: 24 * 60 * 60 * 1000,
    retry: false,
    queryFn: () => refreshed(bundled.data as LoadedData, (name) => reportsApi.list(name)),
  });
  const data = refreshLists && fromServer.data ? fromServer.data : bundled.data;
  const listsFromServer = data !== undefined && data.breaches.from === 'server';

  // ---- Pwned Passwords -----------------------------------------------------------------------
  const lookupItems = useMemo(
    () => active.filter((item) => item.kind === 'login' && loginOf(item).password !== '' && !hidesPassword(item)),
    [active, hidesPassword],
  );
  const signature = useMemo(() => lookupItems.map((item) => `${item.id}:${item.revision}`).join(','), [lookupItems]);
  const lookup = useQuery({
    queryKey: ['reports', 'pwned', account, signature],
    enabled: leakActive && signature !== '' && !isLoading && !hiddenQuery.isPending,
    staleTime: Number.POSITIVE_INFINITY,
    retry: false,
    queryFn: async () => {
      const counts = await pwnedCounts(
        lookupItems.map((item) => loginOf(item).password),
        { fetch: (...args) => fetch(...args) },
      );
      // Keep ids and counts only: the passwords are not kept past this function.
      const byItem = new Map<string, number>();
      for (const item of lookupItems) byItem.set(item.id, counts.get(loginOf(item).password) ?? 0);
      return byItem;
    },
  });
  const { refetch: refetchLookup } = lookup;

  // ---- the engine ----------------------------------------------------------------------------
  const [dismissalsVersion, setDismissalsVersion] = useState(0);
  const settingsReady = !isLoading && !settingsLoading && data !== undefined && !hiddenQuery.isPending;
  const input = useMemo(() => {
    if (!settingsReady || !data) return undefined;
    const pwned: Record<string, number> = {};
    if (leakActive && lookup.data) {
      for (const item of lookupItems) {
        const count = lookup.data.get(item.id) ?? 0;
        const password = loginOf(item).password;
        if (count > 0) Object.defineProperty(pwned, password, { value: count, enumerable: true, writable: true, configurable: true });
      }
    }
    return buildInput(active, {
      now: Date.now(),
      oldPasswordDays: settings.oldPasswordDays.value,
      data: data.data,
      pwned,
      hidesPassword,
      localDismissals: readLocalDismissals(account),
    });
    // `dismissalsVersion` re-reads the device-local dismissals after one is added or removed.
  }, [settingsReady, data, active, leakActive, lookup.data, lookupItems, settings.oldPasswordDays.value, hidesPassword, account, dismissalsVersion]);
  const [result, setResult] = useState<ReportResult>();
  // The input the result was worked out from: the notice below waits for the one that has the final lists.
  const [resultFor, setResultFor] = useState<ReportInput>();
  const [failed, setFailed] = useState(false);
  useEffect(() => {
    if (!input) return undefined;
    let live = true;
    void (async () => {
      try {
        const estimate = await loadEstimator();
        const next = await report(input, { estimate });
        if (live) {
          setResult(next);
          setResultFor(input);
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

  // ---- logins a breach list newly hits -----------------------------------------------------------
  // There is no background process here, so the compromisedSite ids of the last visit are compared on
  // load (listHits.ts). It waits for the lists the person asked for, and stores nothing when that
  // refresh fails: the bundled ones would store fewer hits than the refreshed ones and announce the
  // difference at the next visit.
  const listsSettled = hitsStorable(refreshLists, data?.breaches.from);
  const [fresh, setFresh] = useState<ReadonlySet<string>>(new Set());
  useEffect(() => {
    if (!result || resultFor !== input || !listsSettled || account === '') return;
    const plan = planHits(readHitIds(account), result);
    writeHitIds(account, plan.store);
    if (plan.fresh.length > 0) setFresh((held) => new Set([...held, ...plan.fresh.map((finding) => finding.id)]));
  }, [account, input, listsSettled, result, resultFor]);
  const newHits = useMemo(
    () => result?.findings.filter((finding) => finding.kind === 'compromisedSite' && fresh.has(finding.id)).length ?? 0,
    [fresh, result],
  );
  const dismissNewHits = useCallback(() => setFresh(new Set()), []);

  // ---- the key checks (weak or classical key crypto) --------------------------------------------
  // A key that expires is an `expiring` or `expired` finding of the report now (expiry.ts), so the
  // old per-browser "expiring" check is not listed a second time.
  const [keyVersion, setKeyVersion] = useState(0);
  const keyIssues = useMemo(
    () => analyseKeys(active, new Date()).filter((issue) => issue.kind !== 'expiring' && !keyDealtWith.has(issue.id)),
    // `keyVersion` re-reads the list after a click.
    [active, keyVersion],
  );
  const dismissKeyIssue = useCallback((issue: Issue) => {
    keyDealtWith.add(issue.id);
    setKeyVersion((n) => n + 1);
  }, []);

  // ---- dismissing, restoring, migrating --------------------------------------------------------
  const apply = useCallback(
    // A local entry with a dismissal is kept on this device; one without is removed from it.
    async (plan: { writes: SaveInput[]; local: Array<{ itemId: string; kind: FindingKind; entry?: Dismissal }> }) => {
      if (plan.writes.length > 0) await writeMany(plan.writes);
      for (const local of plan.local) {
        if (local.entry) addLocalDismissal(account, local.itemId, local.kind, local.entry);
        else removeLocalDismissal(account, local.itemId, local.kind);
      }
      setDismissalsVersion((n) => n + 1);
    },
    [account, writeMany],
  );
  const dismiss = useCallback(
    (finding: Finding) => apply(planDismiss(finding, items, canWrite, Date.now())),
    [apply, canWrite, items],
  );
  const restore = useCallback(
    async (id: string) => {
      const found = parseFindingId(id);
      if (!found) return;
      await apply(planRestore(found.kind, found.itemIds, items, canWrite));
    },
    [apply, canWrite, items],
  );
  const switchToHttps = useCallback(
    async (finding: Finding) => {
      const flagged = Array.isArray(finding.detail['uris']) ? (finding.detail['uris'] as unknown[]).filter((u): u is string => typeof u === 'string') : [];
      const writes = finding.itemIds.flatMap((id) => {
        const item = items.get(id);
        const fields = item ? httpsFields(item.data, flagged) : undefined;
        return item && fields ? [{ existing: item, kind: item.kind, owner: item.owner, fields }] : [];
      });
      if (writes.length > 0) await writeMany(writes);
    },
    [items, writeMany],
  );

  // What the Health page kept as "dealt with" moves into healthIgnore, once the vault and the
  // collections the person may write are known (a read-only item would be refused with a 403).
  const migratedDealtWith = useRef(false);
  useEffect(() => {
    if (migratedDealtWith.current || isLoading || !writable.isSuccess || account === '') return;
    migratedDealtWith.current = true;
    const old = oldDealtWith.all();
    if (old.length === 0) return;
    void (async () => {
      const plan = planMigration(old, items, canWrite, Date.now());
      try {
        await apply(plan);
        for (const id of plan.done) oldDealtWith.remove(id);
      } catch {
        // Nothing is removed from the old list: the next visit tries again.
      }
    })();
  }, [account, apply, canWrite, isLoading, items, writable.isSuccess]);

  const checkNow = useCallback(() => void refetchLookup(), [refetchLookup]);

  return {
    isLoading: isLoading || settingsLoading || bundled.isPending,
    result,
    failed,
    items,
    canWrite,
    keyIssues,
    newHits,
    data,
    leakCheck,
    confirmation,
    leakActive,
    checking: leakActive && lookup.isFetching,
    checkFailed: leakActive && lookup.isError,
    listRefresh: settings.listRefresh.value,
    oldPasswordDays: settings.oldPasswordDays.value,
    listsFetch,
    listsFromServer,
    setLeakCheck,
    confirmHere,
    setListRefresh: async (on) => {
      await change({ listRefresh: on });
    },
    setOldPasswordDays: async (days) => {
      await change({ oldPasswordDays: days });
    },
    checkNow,
    dismiss,
    restore,
    switchToHttps,
    dismissKeyIssue,
    dismissNewHits,
  };
}
