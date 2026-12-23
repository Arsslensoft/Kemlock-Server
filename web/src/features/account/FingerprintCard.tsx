import { useT } from '@/i18n';
import { Notice } from '@/ui/Notice';

export interface FingerprintCardProps {
  /** The fingerprint of this account's keys; null when this browser can't work it out. */
  fingerprint: string | null;
  /** What the person uses it for on this page. */
  hint: string;
}

/** The account's own key fingerprint, in numbered groups: a new device asks for groups by number. */
export function FingerprintCard({ fingerprint, hint }: FingerprintCardProps) {
  const t = useT();
  return (
    <section className="card" aria-labelledby="h-fp">
      <div className="card-head">
        <h2 id="h-fp">{t('devices.fingerprint.title')}</h2>
      </div>
      {fingerprint ? (
        <ol className="phrase fp-groups">
          {fingerprint
            .trim()
            .split(/\s+/)
            .map((group, i) => (
              <li key={i}>
                <span className="fp-n" aria-hidden="true">
                  {i + 1}
                </span>
                <span className="sr">{t('deviceApproval.fingerprint.group', { n: i + 1 })}: </span>
                <span className="fp-digits">{group}</span>
              </li>
            ))}
        </ol>
      ) : (
        <Notice tone="warn">
          <p>{t('devices.approval.noFingerprint')}</p>
        </Notice>
      )}
      <p className="hint">{hint}</p>
    </section>
  );
}
