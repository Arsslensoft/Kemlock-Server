// Where the names of algorithms and protocols live: a section closed at first. Pages say what a
// protection means for the person; this is for whoever wants to know how (docs/crypto.md).
import { Fragment, type ReactNode } from 'react';
import { type MessageId, useT } from '@/i18n';
import '@/styles/tech.css';

export function TechnicalDetails({ children }: { children: ReactNode }) {
  const t = useT();
  return (
    <details className="tech">
      <summary>{t('tech.title')}</summary>
      {children}
    </details>
  );
}

const FACTS: ReadonlyArray<readonly [MessageId, MessageId]> = [
  ['tech.vault', 'tech.vault.value'],
  ['tech.exchange', 'tech.exchange.value'],
  ['tech.signatures', 'tech.signatures.value'],
  ['tech.password', 'tech.password.value'],
  ['tech.signIn', 'tech.signIn.value'],
  ['tech.device', 'tech.device.value'],
  ['tech.leaks', 'tech.leaks.value'],
];

/** What this web vault uses today, for the Security and About pages. */
export function CryptoDetails() {
  const t = useT();
  return (
    <TechnicalDetails>
      <dl>
        {FACTS.map(([name, value]) => (
          <Fragment key={name}>
            <dt>{t(name)}</dt>
            <dd>{t(value)}</dd>
          </Fragment>
        ))}
      </dl>
    </TechnicalDetails>
  );
}
