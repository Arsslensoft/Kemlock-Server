// The Space report page: the security reports of the items a manager covers in one space, grouped by
// site with the critical sites first. Owners and Admins mark a site critical with its star; a member who
// manages a collection sees which sites are marked but cannot change the list (the server takes that write
// from Owners and Admins only). A login finding about a password has "Ask editors to change the password",
// and a login with an open request shows when it was made. Drawn from `SpaceReportPage` (useSpaceReport.ts);
// nothing here reads the vault or the network.
import { mediumDate } from '@/features/vault/kinds';
import { Link } from '@tanstack/react-router';
import { useState } from 'react';
import { type MessageId, useT } from '@/i18n';
import { Button, buttonClass } from '@/ui/Button';
import { ConfirmDialog } from '@/ui/ConfirmDialog';
import { Icon } from '@/ui/Icon';
import { Notice } from '@/ui/Notice';
import '@/styles/tools.css';
import { itemName } from '@/features/vault/vault';
import { findingDetail } from './findingDetail';
import { ScoreRing } from './ScoreRing';
import { NO_SITE } from './spaceReport';
import { PASSWORD_KINDS, type Severity } from './types';
import type { MarkOutcome, SpaceReportPage } from './useSpaceReport';

const KIND_LABEL: Record<string, MessageId> = {
  exposed: 'reports.stat.exposed',
  compromisedSite: 'reports.stat.compromisedSite',
  reused: 'reports.stat.reused',
  weak: 'reports.stat.weak',
  unsecured: 'reports.stat.unsecured',
  noTwoStep: 'reports.stat.noTwoStep',
  old: 'reports.stat.old',
  expired: 'reports.stat.expired',
  historyReused: 'reports.stat.historyReused',
  passkeyAvailable: 'reports.stat.passkeyAvailable',
  expiring: 'reports.stat.expiring',
  missingFields: 'reports.stat.missingFields',
};

const SEVERITY_LABEL: Record<Severity, MessageId> = {
  critical: 'reports.severity.critical',
  high: 'reports.severity.high',
  medium: 'reports.severity.medium',
  info: 'reports.severity.info',
};

const MARK_FAILED: Partial<Record<MarkOutcome, MessageId>> = {
  'home-only': 'reports.space.homeOnly',
  'keys-moved': 'reports.space.mark.keysMoved',
  'keys-pending': 'reports.space.mark.keysPending',
  contended: 'reports.space.mark.contended',
  forbidden: 'reports.space.mark.forbidden',
  failed: 'reports.space.mark.failed',
};

function tagClass(severity: Severity): string {
  return severity === 'critical' ? 'tag bad' : severity === 'info' ? 'tag' : 'tag warn';
}

export function SpaceReportView({ page, spaceId }: { page: SpaceReportPage; spaceId: string }) {
  const t = useT();
  const [notice, setNotice] = useState<MessageId | undefined>();
  const [busy, setBusy] = useState(false);
  const [resetting, setResetting] = useState(false);
  const [resetFailed, setResetFailed] = useState<MessageId | undefined>();
  const name = (id: string) => {
    const item = page.items.get(id);
    return item ? itemName(item) : id;
  };

  if (page.isLoading) {
    return (
      <p className="empty" role="status">
        {t('main.loading')}
      </p>
    );
  }
  const back = (
    <Link to="/spaces/$spaceId" params={{ spaceId }}>
      {page.name ?? t('reports.space.back')}
    </Link>
  );
  const crumbs = (
    <nav className="crumbs" aria-label={t('space.crumbs')}>
      {back}
      <span aria-hidden="true">/</span> {t('reports.space.title')}
    </nav>
  );
  if (page.noAccess) {
    return (
      <>
        {crumbs}
        <h1 className="page-title">{t('reports.space.title')}</h1>
        <Notice>
          <p>{t('reports.space.noAccess')}</p>
        </Notice>
      </>
    );
  }

  const run = async (action: () => Promise<MessageId | undefined>) => {
    setBusy(true);
    setNotice(undefined);
    try {
      setNotice(await action());
    } finally {
      setBusy(false);
    }
  };
  const mark = (domain: string, critical: boolean) =>
    run(async () => MARK_FAILED[await page.mark(domain, critical)]);
  const ask = (itemId: string) =>
    run(async () => {
      const outcome = await page.ask(itemId);
      return outcome === 'asked' ? undefined : outcome === 'home-only' ? 'reports.space.homeOnly' : 'reports.ask.failed';
    });
  // On a replica the stars and the asks are the home server's, so they are not offered.
  const canMark = page.canMark && !page.homeOnly && !page.metaLost;
  const reset = async () => {
    setBusy(true);
    setResetFailed(undefined);
    try {
      const outcome = await page.reset();
      if (outcome === 'written') setResetting(false);
      else setResetFailed(MARK_FAILED[outcome] ?? 'reports.space.mark.failed');
    } finally {
      setBusy(false);
    }
  };
  const asked = (requestedAt: number) => mediumDate(new Date(requestedAt * 1000));

  const sites = page.report?.bySite ?? [];
  // A critical site with no finding is not a group of the report: it is listed here so it can be unmarked.
  const quiet = page.report === undefined ? [] : page.criticalSites.filter((domain) => !sites.some((site) => site.domain === domain));
  return (
    <>
      {crumbs}
      <div className="hub-head">
        <div>
          <h1 className="page-title">{t('reports.space.title')}</h1>
          <p className="lede">{page.name ? t('reports.space.lede', { space: page.name }) : t('reports.space.ledeUnnamed')}</p>
        </div>
        {page.report ? <ScoreRing score={page.report.score} /> : null}
      </div>
      {page.homeOnly ? (
        <Notice>
          <p>{t('reports.space.homeOnly')}</p>
        </Notice>
      ) : null}
      {page.metaLost && !page.homeOnly ? (
        <Notice tone="warn">
          <p>{t('reports.space.lost')}</p>
          {page.canMark ? (
            <div className="actions">
              <Button size="small" isDisabled={busy} onPress={() => setResetting(true)}>
                {t('reports.space.reset')}
              </Button>
            </div>
          ) : (
            <p>{t('reports.space.lost.hint')}</p>
          )}
        </Notice>
      ) : null}
      {page.metaFailed ? (
        <Notice tone="warn" live>
          <p>{t('reports.space.metaFailed')}</p>
        </Notice>
      ) : null}
      {page.failed ? (
        <Notice tone="error" live>
          <p>{t('reports.failed')}</p>
        </Notice>
      ) : null}
      {notice ? (
        <Notice tone="error" live>
          <p>{t(notice)}</p>
        </Notice>
      ) : null}
      {page.canMark || page.homeOnly || page.metaLost ? null : (
        <Notice>
          <p>{t('reports.space.markAdminsOnly')}</p>
        </Notice>
      )}

      <div className="stack">
        {page.report === undefined ? (
          <p className="empty" role="status">
            {t('main.loading')}
          </p>
        ) : sites.length === 0 ? (
          <section className="card">
            <p className="empty">{t('reports.space.none')}</p>
          </section>
        ) : (
          sites.map((site) => {
            const heading = site.domain === NO_SITE ? t('reports.space.noSite') : site.domain;
            const headId = `h-site-${site.domain === NO_SITE ? 'none' : site.domain}`;
            return (
              <section className="card" key={site.domain} aria-labelledby={headId}>
                <div className="card-head">
                  <h2 id={headId}>{heading}</h2>
                  {site.critical ? <span className="tag bad">{t('reports.space.critical')}</span> : null}
                  <span className="hint">
                    {t('reports.space.counts', { findings: site.findings.length, items: site.itemIds.length })}
                  </span>
                  {site.domain !== NO_SITE && canMark ? (
                    <Button
                      size="small"
                      aria-pressed={site.critical}
                      isDisabled={busy}
                      aria-label={t(site.critical ? 'reports.space.unmarkFor' : 'reports.space.markFor', { domain: site.domain })}
                      onPress={() => void mark(site.domain, !site.critical)}
                    >
                      <Icon name="star" />
                      {t(site.critical ? 'reports.space.unmark' : 'reports.space.mark')}
                    </Button>
                  ) : null}
                </div>
                {site.findings.map((finding) => {
                  const title = finding.itemIds.map(name).join(', ');
                  const first = finding.itemIds[0];
                  // The logins of this finding on this site that the password rules apply to.
                  const askable = PASSWORD_KINDS.includes(finding.kind)
                    ? finding.itemIds.filter((id) => site.itemIds.includes(id) && page.items.get(id)?.kind === 'login')
                    : [];
                  return (
                    <div className="row finding" key={finding.id}>
                      <span className={tagClass(finding.severity)}>{t(SEVERITY_LABEL[finding.severity])}</span>
                      <div className="grow">
                        <div>
                          <b>{t(KIND_LABEL[finding.kind] ?? 'reports.stat.exposed')}</b>: {title}
                        </div>
                        <div className="hint">{findingDetail(t, finding, name)}</div>
                      </div>
                      {first ? (
                        <Link to="/vault/$itemId" params={{ itemId: first }} className={buttonClass({ size: 'small' })}>
                          {t('reports.space.open')}
                        </Link>
                      ) : null}
                      {askable.map((id) => {
                        const request = page.requests.get(id.toLowerCase());
                        if (page.homeOnly) return null;
                        return request ? (
                          <span className="tag" key={id}>
                            {t('reports.ask.requestedOn', { date: asked(request.requestedAt) })}
                          </span>
                        ) : (
                          <Button
                            size="small"
                            key={id}
                            isDisabled={busy}
                            aria-label={t('reports.ask.actionFor', { title: name(id) })}
                            onPress={() => void ask(id)}
                          >
                            {t('reports.ask.action')}
                          </Button>
                        );
                      })}
                    </div>
                  );
                })}
              </section>
            );
          })
        )}

        {quiet.length > 0 ? (
          <section className="card" aria-labelledby="h-quiet">
            <div className="card-head">
              <h2 id="h-quiet">{t('reports.space.quiet', { count: quiet.length })}</h2>
            </div>
            {quiet.map((domain) => (
              <div className="row" key={domain}>
                <div className="grow">{domain}</div>
                {canMark ? (
                  <Button
                    size="small"
                    aria-pressed
                    isDisabled={busy}
                    aria-label={t('reports.space.unmarkFor', { domain })}
                    onPress={() => void mark(domain, false)}
                  >
                    <Icon name="star" />
                    {t('reports.space.unmark')}
                  </Button>
                ) : null}
              </div>
            ))}
          </section>
        ) : null}
      </div>

      <ConfirmDialog
        isOpen={resetting}
        onOpenChange={setResetting}
        title={t('reports.space.reset.title')}
        confirmLabel={t('reports.space.reset')}
        pending={busy}
        error={resetFailed ? t(resetFailed) : undefined}
        onConfirm={() => void reset()}
      >
        {t('reports.space.reset.body')}
      </ConfirmDialog>
    </>
  );
}
