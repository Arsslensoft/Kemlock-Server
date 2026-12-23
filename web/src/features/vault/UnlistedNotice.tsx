// Offers to keep the items that carry no signature and that no signed list names (repair.ts). The
// person sees their names first: keeping them is this account vouching for them.
import { useState } from 'react';
import { useT } from '@/i18n';
import { describeError } from '@/lib/errors';
import { Button } from '@/ui/Button';
import { ConfirmDialog } from '@/ui/ConfirmDialog';
import { Notice } from '@/ui/Notice';
import { useCanWrite, useOldCopies, useUnlisted, useUnsignedDeletions } from './hooks';
import type { UnsignedDeletion } from './repair';
import { type VaultItem, itemName } from './vault';

/** The most names the dialog lists; the rest are counted. */
const SHOWN = 200;

/** The items deleted without a signature, each with keep and delete. */
export function DeletionsNoticeView({
  deletions,
  busy = false,
  error,
  onKeep,
  onDelete,
  oldCopies = false,
}: {
  /** These are older copies of deleted items, not deletions without a signature. */
  oldCopies?: boolean;
  deletions: UnsignedDeletion[];
  busy?: boolean;
  error?: string | undefined;
  onKeep(deletion: UnsignedDeletion): void;
  onDelete(deletion: UnsignedDeletion): void;
}) {
  const t = useT();
  if (deletions.length === 0) return null;
  return (
    <Notice tone="warn">
      <p>{t(oldCopies ? 'repair.old.notice' : 'repair.deleted.notice', { count: deletions.length })}</p>
      <p className="hint">{t(oldCopies ? 'repair.old.hint' : 'repair.deleted.hint')}</p>
      <ul>
        {deletions.slice(0, SHOWN).map((deletion) => (
          <li key={deletion.dto.id}>
            {deletion.item ? itemName(deletion.item) : t('repair.deleted.unknown')}{' '}
            {deletion.item ? (
              <Button size="small" isDisabled={busy} onPress={() => onKeep(deletion)}>
                {t('repair.deleted.keep')}
              </Button>
            ) : null}{' '}
            <Button size="small" isDisabled={busy} onPress={() => onDelete(deletion)}>
              {t('repair.deleted.delete')}
            </Button>
          </li>
        ))}
      </ul>
      {error ? <p>{error}</p> : null}
    </Notice>
  );
}

function Deletions() {
  return (
    <>
      <Settle oldCopies={false} {...useUnsignedDeletions()} />
      <Settle oldCopies {...useOldCopies()} />
    </>
  );
}

function Settle({
  oldCopies,
  items,
  keep,
  remove,
}: { oldCopies: boolean } & ReturnType<typeof useUnsignedDeletions>) {
  const t = useT();
  const canWrite = useCanWrite();
  const offered = items.filter((deletion) =>
    deletion.item
      ? !deletion.item.readOnlyKey && canWrite(deletion.item)
      : canWrite({ owner: deletion.dto.owner, collectionId: deletion.dto.collectionId } as VaultItem),
  );
  const failure = keep.error ?? remove.error;
  const described = failure ? describeError(failure) : undefined;
  return (
    <DeletionsNoticeView
      oldCopies={oldCopies}
      deletions={offered}
      busy={keep.isPending || remove.isPending}
      error={described ? t(described.id, described.values) : undefined}
      onKeep={(deletion) => keep.mutate(deletion)}
      onDelete={(deletion) => remove.mutate(deletion)}
    />
  );
}

export function UnlistedNotice() {
  const t = useT();
  const { items, keep } = useUnlisted();
  const canWrite = useCanWrite();
  // What the person was shown, so that exactly that is signed.
  const [reviewing, setReviewing] = useState<VaultItem[] | null>(null);
  const offered = items.filter((item) => !item.readOnlyKey && canWrite(item));
  if (offered.length === 0 && reviewing === null) return <Deletions />;
  const listed = reviewing ?? [];
  const described = keep.error ? describeError(keep.error) : undefined;
  return (
    <>
      <Deletions />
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
