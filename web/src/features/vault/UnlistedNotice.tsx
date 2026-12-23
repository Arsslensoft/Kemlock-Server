// Offers to keep the items that carry no signature and that no signed list names (repair.ts). The
// person sees their names first: keeping them is this account vouching for them.
import { useState } from 'react';
import { useT } from '@/i18n';
import { describeError } from '@/lib/errors';
import { Button } from '@/ui/Button';
import { ConfirmDialog } from '@/ui/ConfirmDialog';
import { Notice } from '@/ui/Notice';
import { useCanWrite, useUnlisted } from './hooks';
import { type VaultItem, itemName } from './vault';

/** The most names the dialog lists; the rest are counted. */
const SHOWN = 200;

export function UnlistedNotice() {
  const t = useT();
  const { items, keep } = useUnlisted();
  const canWrite = useCanWrite();
  // What the person was shown, so that exactly that is signed.
  const [reviewing, setReviewing] = useState<VaultItem[] | null>(null);
  const offered = items.filter((item) => !item.readOnlyKey && canWrite(item));
  if (offered.length === 0 && reviewing === null) return null;
  const listed = reviewing ?? [];
  const described = keep.error ? describeError(keep.error) : undefined;
  return (
    <>
      {offered.length > 0 ? (
        <Notice tone="warn">
          <p>{t('repair.notice', { count: offered.length })}</p>
          <div className="actions">
            <Button
              size="small"
              onPress={() => {
                keep.reset();
                setReviewing(offered);
              }}
            >
              {t('repair.review')}
            </Button>
          </div>
        </Notice>
      ) : null}
      <ConfirmDialog
        isOpen={reviewing !== null}
        onOpenChange={(open) => {
          if (!open) setReviewing(null);
        }}
        title={t('repair.title')}
        confirmLabel={t('repair.keep')}
        pending={keep.isPending}
        error={described ? t(described.id, described.values) : undefined}
        onConfirm={() => keep.mutate(listed, { onSuccess: () => setReviewing(null) })}
      >
        <p>{t('repair.body')}</p>
        <ul>
          {listed.slice(0, SHOWN).map((item) => (
            <li key={item.id}>{itemName(item)}</li>
          ))}
        </ul>
        {listed.length > SHOWN ? <p>{t('repair.more', { count: listed.length - SHOWN })}</p> : null}
      </ConfirmDialog>
    </>
  );
}
