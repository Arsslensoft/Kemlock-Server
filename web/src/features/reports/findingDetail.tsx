// The sentence under a finding on the report pages: what is wrong, in the person's words. The Security
// hub and the space report draw it the same way.
import type { ReactNode } from 'react';
import type { MessageId, Values } from '@/i18n';
import type { Finding } from './types';

const DATED_LABEL: Record<string, MessageId> = {
  card: 'reports.dated.card',
  identity: 'reports.dated.identity',
  passport: 'reports.dated.passport',
  pgpKey: 'reports.dated.pgpKey',
  sshKey: 'reports.dated.sshKey',
};

/** An `https://` address, or undefined: the only links the page makes from data. */
export function httpsLink(url: unknown): string | undefined {
  return typeof url === 'string' && url.startsWith('https://') ? url : undefined;
}

export function External({ href, children }: { href: string; children: ReactNode }) {
  return (
    <a href={href} target="_blank" rel="noopener noreferrer">
      {children}
    </a>
  );
}

/** The label of a dated item's type; a type this build does not know reads as a key. */
function datedType(raw: unknown): MessageId {
  return DATED_LABEL[String(raw)] ?? 'reports.dated.sshKey';
}

type T = (id: MessageId, values?: Values) => string;

/** What a finding says, from its `detail`; `name` gives the title of an item by id. */
export function findingDetail(t: T, finding: Finding, name: (id: string) => string): ReactNode {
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
    case 'old':
      return t('reports.detail.old', { days: Number(d['days'] ?? 0) });
    case 'expired':
    case 'expiring': {
      const type = datedType(d['type']);
      const values = { type: t(type), date: finding.context };
      return finding.kind === 'expired'
        ? t('reports.detail.expired', values)
        : t('reports.detail.expiring', { ...values, days: Number(d['days'] ?? 0) });
    }
    case 'historyReused': {
      const others = Array.isArray(d['with']) ? (d['with'] as unknown[]).filter((id): id is string => typeof id === 'string') : [];
      return t('reports.detail.historyReused', { names: others.map(name).join(', ') });
    }
    case 'passkeyAvailable':
      return t('reports.detail.passkeyAvailable', { domain: String(d['domain'] ?? '') });
    case 'missingFields':
      return t(
        d['password'] === true && d['website'] === true
          ? 'reports.detail.missing.both'
          : d['password'] === true
            ? 'reports.detail.missing.password'
            : 'reports.detail.missing.website',
      );
    default:
      return null;
  }
}
