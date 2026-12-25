import { keepPreviousData, useMutation, useQuery } from '@tanstack/react-query';
import { useState } from 'react';
import {
  type AccountReportPage,
  type AccountReportRow,
  MISSING_KINDS,
  type MissingKind,
  STALE_DAYS_DEFAULT,
  STALE_DAYS_MAX,
  STALE_DAYS_MIN,
} from '@/api/admin';
import { type MessageId, useT } from '@/i18n';
import { Button } from '@/ui/Button';
import { Notice } from '@/ui/Notice';
import { admin } from './client';
import { StatCard } from './Overview';
import { count, day, relative } from './format';
import { useReauth } from './reauth';
import { ErrorNotice, LoadFailed, Loading, PageHead, TextBox } from './ui';
import '@/styles/admin.css';

/** Accounts to a page: the server's default. */
export const PAGE_SIZE = 50;

/** A stale threshold in days, kept between the server's bounds; a whole number. */
export function clampStaleDays(days: number): number {
  if (!Number.isFinite(days)) return STALE_DAYS_DEFAULT;
  return Math.min(STALE_DAYS_MAX, Math.max(STALE_DAYS_MIN, Math.trunc(days)));
}

const CHIPS: Record<MissingKind, MessageId> = {
  twoStep: 'admin.accounts.filter.twoStep',
  recoveryKit: 'admin.accounts.filter.recoveryKit',
  stale: 'admin.accounts.filter.stale',
};

/** One kind more or less in the filter, kept in the order the server names them. */
export function toggleMissing(current: MissingKind[], kind: MissingKind): MissingKind[] {
  return MISSING_KINDS.filter((k) => (k === kind ? !current.includes(k) : current.includes(k)));
}

/** The first and last row numbers of a page, from 1: `0, 0` for no rows. */
export function rangeOf(offset: number, shown: number): [number, number] {
  return shown === 0 ? [0, 0] : [offset + 1, offset + shown];
}

function Yes({ on, yes, no }: { on: boolean; yes: MessageId; no: MessageId }) {
  const t = useT();
  return <span className={on ? 'tag ok' : 'tag warn'}>{t(on ? yes : no)}</span>;
}

function Row({ account, now }: { account: AccountReportRow; now: number }) {
  const t = useT();
  return (
    <tr>
      <td>
        {account.email}
        {account.disabled ? (
          <>
            {' '}
            <span className="tag mute">{t('admin.accounts.disabled')}</span>
          </>
        ) : null}
      </td>
      <td className="hint">
        <time dateTime={new Date(account.createdAt * 1000).toISOString()}>{day(account.createdAt)}</time>
      </td>
      <td>
        <Yes on={account.twoStep} yes="admin.accounts.twoStep.on" no="admin.accounts.twoStep.off" />
        {account.securityKey ? (
          <>
            {' '}
            <span className="tag ok">{t('admin.accounts.securityKey')}</span>
          </>
        ) : null}
      </td>
      <td>
        <Yes on={account.recoveryKit} yes="admin.accounts.kit.on" no="admin.accounts.kit.off" />
      </td>
      <td>{count(account.devices)}</td>
      <td className="hint">
        {account.lastDeviceActivity === null ? (
          t('admin.accounts.noDevice')
        ) : (
          <time
            dateTime={new Date(account.lastDeviceActivity * 1000).toISOString()}
            title={day(account.lastDeviceActivity)}
          >
            {relative(account.lastDeviceActivity, now)}
          </time>
        )}
      </td>
      <td>
        {account.staleDevice ? (
          <span className="tag warn">{t('admin.accounts.stale')}</span>
        ) : (
          <span className="hint">{t('admin.accounts.notStale')}</span>
        )}
      </td>
    </tr>
  );
}

export interface AccountReportViewProps {
  /** Absent while the first page loads. */
  report: AccountReportPage | undefined;
  missing: MissingKind[];
  onMissing: (missing: MissingKind[]) => void;
  staleDays: number;
  /** Called with a threshold already kept between the bounds. */
  onStaleDays: (days: number) => void;
  offset: number;
  onOffset: (offset: number) => void;
  /** Asks the server for the CSV of the filtered accounts. */
  onExport: () => void;
  exporting?: boolean;
  /** The export stopped at the server's row limit. */
  truncated?: boolean;
  error?: unknown;
  /** Unix seconds, for "3 days ago". */
  now?: number;
}

export function AccountReportView({
  report,
  missing,
  onMissing,
  staleDays,
  onStaleDays,
  offset,
  onOffset,
  onExport,
  exporting,
  truncated,
  error,
  now = Date.now() / 1000,
}: AccountReportViewProps) {
  const t = useT();
  // What is typed may be empty or out of range for a moment; the threshold sent never is.
  const [typed, setTyped] = useState<string | undefined>(undefined);
  const accounts = report?.accounts ?? [];
  const total = report?.total ?? 0;
  const [first, last] = rangeOf(offset, accounts.length);
  return (
    <>
      <PageHead
        title={t('admin.accounts')}
        lede={t('admin.accounts.lede')}
        actions={
          <Button size="small" isDisabled={total === 0 || exporting} onPress={onExport}>
            {t('admin.accounts.export')}
          </Button>
        }
      />
      {report ? (
        <div className="stats adm-stats">
          <StatCard icon="users" value={count(report.summary.accounts)} label={t('admin.accounts.stat.accounts')} />
          <StatCard
            icon="mfa"
            value={count(report.summary.missingTwoStep)}
            label={t('admin.accounts.stat.twoStep')}
          />
          <StatCard
            icon="shield"
            value={count(report.summary.missingRecoveryKit)}
            label={t('admin.accounts.stat.recoveryKit')}
          />
          <StatCard
            icon="device"
            value={count(report.summary.stale)}
            label={t('admin.accounts.stat.stale', { days: report.staleDays })}
          />
        </div>
      ) : null}
      <div className="adm-filters">
        <div className="field">
          <span className="fl" id="missing-label">
            {t('admin.accounts.filter.label')}
          </span>
          <div className="chips" role="group" aria-labelledby="missing-label">
            {MISSING_KINDS.map((kind) => (
              <button
                key={kind}
                type="button"
                className="chip"
                aria-pressed={missing.includes(kind)}
                onClick={() => onMissing(toggleMissing(missing, kind))}
              >
                {t(CHIPS[kind])}
              </button>
            ))}
          </div>
        </div>
        <TextBox
          label={t('admin.accounts.staleDays')}
          type="number"
          inputMode="numeric"
          min={STALE_DAYS_MIN}
          max={STALE_DAYS_MAX}
          suffix={t('admin.accounts.days')}
          hint={t('admin.accounts.staleDays.hint', { min: STALE_DAYS_MIN, max: STALE_DAYS_MAX })}
          value={typed ?? String(staleDays)}
          onChange={(value) => {
            setTyped(value);
            // An empty or half-typed box keeps the last good threshold until it is settled.
            if (/^\d+$/.test(value.trim())) onStaleDays(clampStaleDays(Number(value)));
          }}
          placeholder={t('ph.staleDays')}
        />
      </div>
      {error ? <ErrorNotice error={error} /> : null}
      {truncated ? (
        <Notice tone="warn" live>
          <p>{t('admin.accounts.truncated')}</p>
        </Notice>
      ) : null}
      {report ? (
        <div className="card">
          {accounts.length === 0 ? (
            <p className="empty">{t('admin.accounts.none')}</p>
          ) : (
            // It scrolls sideways when narrow, so the keyboard can reach it (WCAG 2.1.1).
            <div className="table-wrap" role="region" aria-label={t('admin.table.label', { name: t('admin.accounts') })} tabIndex={0}>
              <table className="tbl">
                <thead>
                  <tr>
                    <th scope="col">{t('admin.accounts.col.email')}</th>
                    <th scope="col">{t('admin.accounts.col.created')}</th>
                    <th scope="col">{t('admin.accounts.col.twoStep')}</th>
                    <th scope="col">{t('admin.accounts.col.recoveryKit')}</th>
                    <th scope="col">{t('admin.accounts.col.devices')}</th>
                    <th scope="col">{t('admin.accounts.col.activity')}</th>
                    <th scope="col">{t('admin.accounts.col.stale')}</th>
                  </tr>
                </thead>
                <tbody>
                  {accounts.map((account) => (
                    <Row key={account.userId} account={account} now={now} />
                  ))}
                </tbody>
              </table>
            </div>
          )}
          {total > 0 ? (
            <div className="pager">
              <span role="status">{t('admin.accounts.range', { first, last, total })}</span>
              <div className="btns">
                <Button size="small" isDisabled={offset <= 0} onPress={() => onOffset(Math.max(0, offset - PAGE_SIZE))}>
                  {t('admin.accounts.prev')}
                </Button>
                <Button size="small" isDisabled={offset + accounts.length >= total} onPress={() => onOffset(offset + PAGE_SIZE)}>
                  {t('admin.accounts.next')}
                </Button>
              </div>
            </div>
          ) : null}
        </div>
      ) : null}
    </>
  );
}

/** Saves text as a file. Deferred revoke avoids aborting downloads in Safari. */
export function downloadAccountsCsv(text: string): void {
  const url = URL.createObjectURL(new Blob([text], { type: 'text/csv;charset=utf-8' }));
  const link = document.createElement('a');
  link.href = url;
  link.download = `klavidor-accounts-${new Date().toISOString().slice(0, 10)}.csv`;
  link.rel = 'noopener';
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10_000);
}

export default function AccountReport() {
  const [missing, setMissing] = useState<MissingKind[]>([]);
  const [staleDays, setStaleDays] = useState(STALE_DAYS_DEFAULT);
  const [offset, setOffset] = useState(0);
  const { guard, dialog } = useReauth(admin);
  const report = useQuery({
    queryKey: ['admin', 'reports', 'accounts', missing, staleDays, offset],
    queryFn: () => admin.accountReport({ missing, staleDays, limit: PAGE_SIZE, offset }),
    // Keep the table on screen while a changed filter loads, so the filters stay mounted.
    placeholderData: keepPreviousData,
  });
  // The server writes the CSV (up to 100,000 rows) and records the export, which is a write.
  const exportCsv = useMutation({
    mutationFn: async () => {
      const response = await guard((token) => admin.accountReportCsv({ missing, staleDays }, token));
      downloadAccountsCsv(await response.text());
      return response.headers.get('X-Export-Truncated') === 'true';
    },
  });
  if (report.isPending) return <Loading />;
  if (!report.data) return <LoadFailed title="admin.accounts" error={report.error} retrying={report.isFetching} onRetry={() => void report.refetch()} />;
  return (
    <>
      <AccountReportView
        report={report.data}
        missing={missing}
        // A changed filter starts again at the first page.
        onMissing={(next) => {
          setMissing(next);
          setOffset(0);
        }}
        staleDays={staleDays}
        onStaleDays={(days) => {
          setStaleDays(days);
          setOffset(0);
        }}
        offset={offset}
        onOffset={setOffset}
        onExport={() => exportCsv.mutate()}
        exporting={exportCsv.isPending}
        truncated={exportCsv.data === true}
        error={report.error ?? exportCsv.error}
      />
      {dialog}
    </>
  );
}
