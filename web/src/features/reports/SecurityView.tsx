// The Security hub (canvas: Health, renamed): each report with its count and severity, its findings
// with the ways to deal with them, the checks that use the network, and what the lists came from. It
// is drawn from `Security` (useSecurity.ts); nothing here reads the vault or the network.
import { Link } from '@tanstack/react-router';
import { type ReactNode, useState } from 'react';
import { type MessageId, useT } from '@/i18n';
import { Button, buttonClass } from '@/ui/Button';
import { ConfirmDialog } from '@/ui/ConfirmDialog';
import { Notice } from '@/ui/Notice';
import '@/styles/tools.css';
import type { IssueKind } from '@/features/health/analyse';
import { itemName } from '@/features/vault/vault';
import { parseFindingId } from './dismissals';
import type { Security } from './useSecurity';
import type { Finding, FindingKind, Severity } from './types';

/** The reports of phase 1, in the order the page lists them. */
export const SHOWN_KINDS: readonly FindingKind[] = ['exposed', 'compromisedSite', 'reused', 'weak', 'unsecured', 'noTwoStep'];

const LABELS: Record<string, MessageId> = {
  exposed: 'reports.stat.exposed',
  compromisedSite: 'reports.stat.compromisedSite',
  reused: 'reports.stat.reused',
  weak: 'reports.stat.weak',
  unsecured: 'reports.stat.unsecured',
  noTwoStep: 'reports.stat.noTwoStep',
};

const ACTIONS: Record<string, MessageId> = {
  exposed: 'health.action.change',
  compromisedSite: 'health.action.change',
  reused: 'health.action.show',
  weak: 'health.action.generate',
  unsecured: 'reports.action.open',
  noTwoStep: 'health.action.setup',
};

/** The choices of the "old passwords" setting, in days; 0 is off (the synced `oldPasswordDays`). */
export const OLD_PASSWORD_CHOICES: readonly number[] = [90, 180, 365, 730, 0];

const OLD_PASSWORD_LABEL: Record<number, MessageId> = {
  90: 'reports.old.d90',
  180: 'reports.old.d180',
  365: 'reports.old.d365',
  730: 'reports.old.d730',
  0: 'reports.old.off',
};

const SEVERITY_LABEL: Record<Severity, MessageId> = {
  critical: 'reports.severity.critical',
  high: 'reports.severity.high',
  medium: 'reports.severity.medium',
  info: 'reports.severity.info',
};

const KEY_TAGS: Record<IssueKind, { label: MessageId; bad: boolean; action: MessageId }> = {
  expiring: { label: 'health.tag.expiring', bad: false, action: 'health.action.extend' },
  weakCrypto: { label: 'health.tag.weakCrypto', bad: true, action: 'health.action.replaceKey' },
  notPostQuantum: { label: 'health.tag.notPostQuantum', bad: false, action: 'health.action.upgradeKey' },
};

/** An `https://` address, or undefined: the only links the page makes from data. */
export function httpsLink(url: unknown): string | undefined {
  return typeof url === 'string' && url.startsWith('https://') ? url : undefined;
}

function tagClass(severity: Severity): string {
  return severity === 'critical' ? 'tag bad' : 'tag warn';
}

function External({ href, children }: { href: string; children: ReactNode }) {
  return (
    <a href={href} target="_blank" rel="noopener noreferrer">
      {children}
    </a>
  );
}

export function SecurityView({ security, emailPanel }: { security: Security; emailPanel: ReactNode }) {
  const t = useT();
  const { result } = security;
  const [switching, setSwitching] = useState<Finding | undefined>();
  const [switchFailed, setSwitchFailed] = useState(false);
  const [asking, setAsking] = useState(false);
  const [busy, setBusy] = useState(false);
  const [actionFailed, setActionFailed] = useState<MessageId | undefined>();
  const counts = result?.counts ?? {};
  const total = result?.findings.length ?? 0;
  const name = (id: string) => {
    const item = security.items.get(id);
    return item ? itemName(item) : id;
  };
  const title = (finding: Finding) => finding.itemIds.map(name).join(', ');
  /** Whether the person may rewrite every item of a finding: the web address is changed in the item itself. */
  const writable = (finding: Finding) =>
    finding.itemIds.every((id) => {
      const item = security.items.get(id);
      return item !== undefined && security.canWrite(item);
    });
  /** Runs a dismissal or a restore; a failure is said on the page, not dropped. */
  const attempt = (action: Promise<void>, failed: MessageId) => {
    setActionFailed(undefined);
    action.catch(() => setActionFailed(failed));
  };

  const detail = (finding: Finding): ReactNode => {
    const d = finding.detail;
    switch (finding.kind) {
      case 'exposed':
        return t('reports.detail.exposed', { count: Number(d['count'] ?? 0) });
      case 'compromisedSite': {
        const names = Array.isArray(d['breaches']) ? (d['breaches'] as unknown[]).filter((n): n is string => typeof n === 'string') : [];
        return t('reports.detail.compromisedSite', { count: names.length, names: names.join(', '), date: String(d['breachDate'] ?? '') });
      }
      case 'reused':
        return t('reports.detail.reused', { count: Number(d['size'] ?? finding.itemIds.length) });
      case 'weak':
        return t('reports.detail.weak', { score: Number(d['score'] ?? 0) });
      case 'unsecured': {
        const uris = Array.isArray(d['uris']) ? (d['uris'] as unknown[]).filter((u): u is string => typeof u === 'string') : [];
        return t('reports.detail.unsecured', { uris: uris.join(', ') });
      }
      case 'noTwoStep': {
        const docs = httpsLink(d['documentation']);
        return (
          <>
            {t('reports.detail.noTwoStep', { domain: String(d['domain'] ?? '') })}
            {docs ? (
              <>
                {' '}
                <External href={docs}>{t('reports.action.docs')}</External>
              </>
            ) : null}
          </>
        );
      }
      default:
        return null;
    }
  };

  return (
    <>
      <div>
        <h1 className="page-title">{t('reports.title')}</h1>
        <p className="lede">{t('reports.lede')}</p>
      </div>

      <div className="stats">
        {SHOWN_KINDS.map((kind) => (
          <div className="stat" key={kind}>
            <b>{counts[kind] ?? 0}</b>
            <span>{t(LABELS[kind] as MessageId)}</span>
          </div>
        ))}
      </div>

      {security.leakCheck && security.confirmation === undefined ? (
        <Notice>
          <p>
            <b>{t('reports.leak.device.title')}</b>
          </p>
          <p>{t('reports.leak.device.body')}</p>
          <div className="actions">
            <Button variant="primary" onPress={() => security.confirmHere(true)}>
              {t('reports.leak.device.yes')}
            </Button>
            <Button onPress={() => security.confirmHere(false)}>{t('reports.leak.device.no')}</Button>
          </div>
        </Notice>
      ) : null}

      {security.checkFailed ? (
        <Notice tone="warn" live>
          <p>{t('health.hibp.failed')}</p>
        </Notice>
      ) : null}
      {security.failed ? (
        <Notice tone="error" live>
          <p>{t('reports.failed')}</p>
        </Notice>
      ) : null}
      {actionFailed ? (
        <Notice tone="error" live>
          <p>{t(actionFailed)}</p>
        </Notice>
      ) : null}

      <div className="two-col">
        <div className="stack">
          {result === undefined ? (
            <p className="empty" role="status">
              {t('main.loading')}
            </p>
          ) : total === 0 ? (
            <section className="card" aria-labelledby="h-fix">
              <div className="card-head">
                <h2 id="h-fix">{t('reports.fix', { count: 0 })}</h2>
                {security.checking ? <span className="hint" role="status">{t('health.checking')}</span> : null}
              </div>
              <p className="empty">{t('reports.none')}</p>
            </section>
          ) : (
            SHOWN_KINDS.map((kind) => {
              const findings = result.findings.filter((finding) => finding.kind === kind);
              if (findings.length === 0) return null;
              return (
                <section className="card" key={kind} aria-labelledby={`h-${kind}`}>
                  <div className="card-head">
                    <h2 id={`h-${kind}`}>
                      {t(LABELS[kind] as MessageId)} ({findings.length})
                    </h2>
                    <span className={tagClass(findings[0]?.severity ?? 'info')}>{t(SEVERITY_LABEL[findings[0]?.severity ?? 'info'])}</span>
                    {security.checking && kind === 'exposed' ? <span className="hint" role="status">{t('health.checking')}</span> : null}
                  </div>
                  {findings.map((finding) => {
                    const first = finding.itemIds[0];
                    return (
                      <div className="row" key={finding.id}>
                        <div className="grow">
                          <div>{title(finding)}</div>
                          <div className="hint">{detail(finding)}</div>
                        </div>
                        {first ? (
                          <Link to="/vault/$itemId" params={{ itemId: first }} className={buttonClass({ size: 'small' })}>
                            {t(ACTIONS[kind] as MessageId)}
                          </Link>
                        ) : null}
                        {kind === 'unsecured' && writable(finding) ? (
                          <Button
                            size="small"
                            aria-label={t('reports.action.httpsFor', { title: title(finding) })}
                            onPress={() => {
                              setSwitchFailed(false);
                              setSwitching(finding);
                            }}
                          >
                            {t('reports.action.https')}
                          </Button>
                        ) : null}
                        <Button
                          size="small"
                          aria-label={t('reports.dismissFor', { title: title(finding) })}
                          onPress={() => attempt(security.dismiss(finding), 'reports.dismiss.failed')}
                        >
                          {t('reports.dismiss')}
                        </Button>
                      </div>
                    );
                  })}
                </section>
              );
            })
          )}

          {result && result.dismissed.length > 0 ? (
            <details className="card pad">
              <summary>{t('reports.dismissed.title', { count: result.dismissed.length })}</summary>
              {result.dismissed.map((id) => {
                const found = parseFindingId(id);
                const names = found ? found.itemIds.map(name).join(', ') : id;
                return (
                  <div className="row" key={id}>
                    <span className="tag">{found ? t(LABELS[found.kind] ?? 'reports.stat.exposed') : ''}</span>
                    <div className="grow">{names}</div>
                    <Button size="small" aria-label={t('reports.restoreFor', { title: names })} onPress={() => attempt(security.restore(id), 'reports.restore.failed')}>
                      {t('reports.restore')}
                    </Button>
                  </div>
                );
              })}
            </details>
          ) : null}

          {security.keyIssues.length > 0 ? (
            <section className="card" aria-labelledby="h-keys">
              <div className="card-head">
                <h2 id="h-keys">{t('reports.keys.title', { count: security.keyIssues.length })}</h2>
              </div>
              {security.keyIssues.map((issue) => {
                const tag = KEY_TAGS[issue.kind];
                const first = issue.itemIds[0];
                return (
                  <div className="row" key={issue.id}>
                    <span className={tag.bad ? 'tag bad' : 'tag warn'}>{t(tag.label)}</span>
                    <div className="grow">
                      <div>{issue.title}</div>
                      <div className="hint">{t(issue.detail.id, issue.detail.values)}</div>
                    </div>
                    {first ? (
                      <Link to="/vault/$itemId" params={{ itemId: first }} className={buttonClass({ size: 'small' })}>
                        {t(tag.action)}
                      </Link>
                    ) : null}
                    <Button size="small" aria-label={t('health.dealtWithFor', { title: issue.title })} onPress={() => security.dismissKeyIssue(issue)}>
                      {t('health.dealtWith')}
                    </Button>
                  </div>
                );
              })}
            </section>
          ) : null}
        </div>

        <div className="stack">
          <section className="card" aria-labelledby="h-checks">
            <div className="card-head">
              <h2 id="h-checks">{t('health.checks')}</h2>
            </div>
            <div className="switch-row pad-x">
              <div>
                <label htmlFor="sw-pwn">{t('health.hibp.label')}</label>
                <p className="hint">{t('health.hibp.hint')}</p>
              </div>
              <input
                id="sw-pwn"
                className="sw"
                type="checkbox"
                role="switch"
                checked={security.leakCheck}
                disabled={busy}
                onChange={(event) => {
                  if (event.target.checked) {
                    setAsking(true);
                    return;
                  }
                  setBusy(true);
                  void security.setLeakCheck(false).finally(() => setBusy(false));
                }}
              />
            </div>
            {security.leakActive ? (
              <div className="pad-x actions">
                <Button size="small" isDisabled={security.checking} onPress={security.checkNow}>
                  {t('reports.leak.checkNow')}
                </Button>
              </div>
            ) : null}
            <div className="switch-row pad-x">
              <div>
                <label htmlFor="sw-list">{t('reports.lists.label')}</label>
                <p className="hint">{security.listsFetch ? t('reports.lists.hint') : t('reports.lists.unavailable')}</p>
              </div>
              <input
                id="sw-list"
                className="sw"
                type="checkbox"
                role="switch"
                checked={security.listRefresh}
                disabled={!security.listsFetch || busy}
                onChange={(event) => {
                  setBusy(true);
                  void security.setListRefresh(event.target.checked).finally(() => setBusy(false));
                }}
              />
            </div>
            <div className="switch-row pad-x">
              <div>
                <label htmlFor="sel-old">{t('reports.old.label')}</label>
                <p className="hint">{t('reports.old.hint')}</p>
              </div>
              <select
                id="sel-old"
                value={security.oldPasswordDays}
                disabled={busy}
                onChange={(event) => {
                  setBusy(true);
                  void security.setOldPasswordDays(Number.parseInt(event.target.value, 10)).finally(() => setBusy(false));
                }}
              >
                {(OLD_PASSWORD_CHOICES.includes(security.oldPasswordDays)
                  ? OLD_PASSWORD_CHOICES
                  : [security.oldPasswordDays, ...OLD_PASSWORD_CHOICES]
                ).map((days) => (
                  <option key={days} value={days}>
                    {OLD_PASSWORD_LABEL[days] ? t(OLD_PASSWORD_LABEL[days] as MessageId) : t('reports.old.days', { count: days })}
                  </option>
                ))}
              </select>
            </div>
          </section>

          <section className="card pad stack" aria-labelledby="h-sources">
            <div className="card-head">
              <h2 id="h-sources">{t('reports.sources.title')}</h2>
            </div>
            {security.data ? (
              <p className="hint">
                {t(security.listsFromServer ? 'reports.sources.server' : 'reports.sources.bundled', {
                  date: security.data.breaches.generated ?? '',
                })}
              </p>
            ) : null}
            <p className="hint">
              {t('reports.attr.breach.prefix')} <External href="https://haveibeenpwned.com">{t('reports.attr.breach.link')}</External>
            </p>
            <p className="hint">
              {t('reports.attr.twoFactor.prefix')} <External href="https://2fa.directory">{t('reports.attr.twoFactor.link')}</External>
            </p>
          </section>
        </div>
      </div>

      {emailPanel}

      <ConfirmDialog
        isOpen={asking}
        onOpenChange={setAsking}
        title={t('health.hibp.ask.title')}
        confirmLabel={t('health.hibp.ask.yes')}
        onConfirm={() => {
          setAsking(false);
          setBusy(true);
          void security.setLeakCheck(true).finally(() => setBusy(false));
        }}
      >
        {t('health.hibp.ask.body')}
      </ConfirmDialog>

      <ConfirmDialog
        isOpen={switching !== undefined}
        onOpenChange={(open) => {
          if (!open) setSwitching(undefined);
        }}
        title={t('reports.https.title')}
        confirmLabel={t('reports.action.https')}
        error={switchFailed ? t('reports.https.failed') : undefined}
        onConfirm={() => {
          if (!switching) return;
          void security.switchToHttps(switching).then(
            () => setSwitching(undefined),
            () => setSwitchFailed(true),
          );
        }}
      >
        {switching
          ? t('reports.https.body', {
              title: title(switching),
              count: Array.isArray(switching.detail['uris']) ? switching.detail['uris'].length : 1,
            })
          : null}
      </ConfirmDialog>
    </>
  );
}
