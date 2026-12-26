// The page for an address whose item isn't here: deleted, not synced yet, or in a shared space this
// browser keeps closed until its fingerprint is compared.
import { Link } from '@tanstack/react-router';
import { useSyncExternalStore } from 'react';
import { useT } from '@/i18n';
import { manifestKeeper } from '@/manifest/instance';
import { buttonClass } from '@/ui/Button';

export function ItemMissing() {
  const t = useT();
  const warning = useSyncExternalStore(manifestKeeper.subscribe, manifestKeeper.getWarning, manifestKeeper.getWarning);
  // Spaces with items held for want of a check, and spaces whose signed list waits for one.
  const unchecked = new Set([
    ...(warning.unchecked ?? []).map((item) => item.owner),
    ...warning.manifests.filter((entry) => entry.problem === 'uncompared').map((entry) => entry.owner),
  ]).size;
  return (
    <div className="empty">
      <h1 className="page-title">{t('item.missing.title')}</h1>
      <p>{t('item.missing.body')}</p>
      {unchecked > 0 ? (
        <p>
          {t('item.missing.unchecked', { count: unchecked })} <Link to="/spaces">{t('item.missing.spaces')}</Link>
        </p>
      ) : null}
      <Link to="/vault" className={buttonClass({ variant: 'primary' })}>
        {t('nav.all')}
      </Link>
    </div>
  );
}
