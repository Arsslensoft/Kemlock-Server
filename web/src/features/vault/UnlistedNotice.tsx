// Offers to keep the items that carry no signature and that no signed list names (repair.ts). The
// person reads what is in them first: keeping them is this account vouching for them.
import { useState } from 'react';
import { useT } from '@/i18n';
import { describeError } from '@/lib/errors';
import { Button } from '@/ui/Button';
import { ConfirmDialog } from '@/ui/ConfirmDialog';
import { Notice } from '@/ui/Notice';
import { HeldContent, hasHidden } from './HeldContent';
import { useCanWrite, useHeldItems, useOldCopies, useUnlisted, useUnsignedDeletions } from './hooks';
import type { HeldFound, UnsignedDeletion } from './repair';
import { type VaultItem, itemName, vaultStore } from './vault';

/** The most names a notice lists. */
const SHOWN = 200;
/** The most items one review shows, and so the most that keeping them signs. */
const REVIEWED = 20;

/**
 * What is set aside and this account may not keep (it may only view, or holds the key read-only):
 * it can read it. Nothing is signed.
 */
export function SetAsideView({ items }: { items: VaultItem[] }) {
  const t = useT();
  if (items.length === 0) return null;
  return (
    <Notice tone="warn">
      <p>{t('repair.setAside', { count: items.length })}</p>
      <ul>
        {items.slice(0, SHOWN).map((item) => (
          <li key={item.id}>
            <details>
              <summary>{itemName(item)}</summary>
              {item.data ? <HeldContent data={item.data} /> : null}
            </details>
          </li>
        ))}
      </ul>
    </Notice>
  );
}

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

/**
 * The items held back (vault.ts): keep writes the copy accepted before under the current key, delete
 * removes the item for everyone. Nothing held is opened here. Delete is never the only way out of
 * what the server doesn't say it holds: that is sealed again, or kept by an app.
 */
function HeldItems() {
  const t = useT();
  const canWrite = useCanWrite();
  const { items, keep, remove } = useHeldItems();
  const [deleting, setDeleting] = useState<HeldFound | null>(null);
  if (items.length === 0) return null;
  const nameOf = (held: HeldFound) =>
    held.item ? itemName(held.item) : t(held.seen ? 'repair.held.notOpen' : 'repair.held.unknown');
  /** What a row without the usual two buttons says instead. */
  const advice = (held: HeldFound) => {
    if (held.ahead) return 'repair.held.newer';
    if (held.item) return undefined;
    if (!held.flagged) return 'repair.held.notFlagged';
    return held.seen ? 'repair.held.appCanKeep' : undefined;
  };
  const failure = keep.error ?? remove.error;
  const described = failure ? describeError(failure) : undefined;
  const busy = keep.isPending || remove.isPending;
  return (
    <Notice tone="warn">
      <p>{t('repair.held.notice', { count: items.length })}</p>
      <p className="hint">{t('repair.held.hint')}</p>
      <ul>
        {items.slice(0, SHOWN).map((held) => {
          // By its collection: the accepted copy itself is read-only while this one is held.
          const writable =
            !held.item?.readOnlyKey &&
            canWrite({ owner: held.dto.owner, collectionId: held.item?.collectionId ?? held.dto.collectionId } as VaultItem);
          const note = advice(held);
          return (
            <li key={held.dto.id}>
              {nameOf(held)}{' '}
              {held.item && writable && !held.ahead ? (
                <Button size="small" isDisabled={busy} onPress={() => keep.mutate(held)}>
                  {t('repair.deleted.keep')}
                </Button>
              ) : null}{' '}
              {writable && !held.ahead && (held.item || held.flagged) ? (
                <Button size="small" isDisabled={busy} onPress={() => setDeleting(held)}>
                  {t('repair.deleted.delete')}
                </Button>
              ) : null}
              {note ? <p className="hint">{t(note)}</p> : null}
            </li>
          );
        })}
      </ul>
      {described ? <p>{t(described.id, described.values)}</p> : null}
      <ConfirmDialog
        isOpen={deleting !== null}
        onOpenChange={(open) => {
          if (!open) setDeleting(null);
        }}
        title={deleting ? nameOf(deleting) : ''}
        confirmLabel={t('repair.deleted.delete')}
        pending={remove.isPending}
        onConfirm={() => deleting && remove.mutate(deleting, { onSuccess: () => setDeleting(null) })}
      >
        <p>{t(deleting?.seen && !deleting.item ? 'repair.held.deleteSeen' : 'repair.held.deleteConfirm')}</p>
      </ConfirmDialog>
    </Notice>
  );
}

function Deletions() {
  return (
    <>
      <HeldItems />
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
  // An older copy nothing here accepted is kept only after the person has read it.
  const [reading, setReading] = useState<UnsignedDeletion | null>(null);
  const [seen, setSeen] = useState(false);
  const offered = items.filter((deletion) =>
    deletion.item
      ? !deletion.item.readOnlyKey && canWrite(deletion.item)
      : canWrite({ owner: deletion.dto.owner, collectionId: deletion.dto.collectionId } as VaultItem),
  );
  const unsettled = oldCopies
    ? items.flatMap((deletion) => (deletion.item && !offered.includes(deletion) ? [deletion.item] : []))
    : [];
  const failure = keep.error ?? remove.error;
  const described = failure ? describeError(failure) : undefined;
  return (
    <>
      <DeletionsNoticeView
        oldCopies={oldCopies}
        deletions={offered}
        busy={keep.isPending || remove.isPending}
        error={described ? t(described.id, described.values) : undefined}
        onKeep={(deletion) => {
          if (!oldCopies) return keep.mutate(deletion);
          setSeen(false);
          setReading(deletion);
        }}
        onDelete={(deletion) => remove.mutate(deletion)}
      />
      <ConfirmDialog
        isOpen={reading !== null}
        onOpenChange={(open) => {
          if (!open) setReading(null);
        }}
        title={reading?.item ? itemName(reading.item) : ''}
        confirmLabel={t('repair.deleted.keep')}
        pending={keep.isPending}
        blocked={Boolean(reading?.item?.data && hasHidden(reading.item.data) && !seen)}
        error={described ? t(described.id, described.values) : undefined}
        onConfirm={() => reading && keep.mutate(reading, { onSuccess: () => setReading(null) })}
      >
        {reading?.item?.data && hasHidden(reading.item.data) && !seen ? <p>{t('repair.content.first')}</p> : null}
        {reading?.item?.data ? <HeldContent data={reading.item.data} onShown={() => setSeen(true)} /> : null}
      </ConfirmDialog>
      <SetAsideView items={unsettled} />
    </>
  );
}

export function UnlistedNotice() {
  const t = useT();
  const { items, keep } = useUnlisted();
  const canWrite = useCanWrite();
  // What the person was shown, so that exactly that is signed.
  const [reviewing, setReviewing] = useState<VaultItem[] | null>(null);
  // The items whose hidden values were shown, of those being reviewed.
  const [seen, setSeen] = useState<ReadonlySet<string>>(new Set());
  const offered = items.filter((item) => !item.readOnlyKey && canWrite(item));
  // Held aside and not this account's to keep: in no list it sees, so shown here to read.
  const unsettled = items.filter((item) => !offered.includes(item) && !vaultStore.items.has(item.id));
  if (offered.length === 0 && reviewing === null) {
    return (
      <>
        <Deletions />
        <SetAsideView items={unsettled} />
      </>
    );
  }
  const listed = reviewing ?? [];
  const unseen = listed
    .slice(0, REVIEWED)
    .some((item) => item.data !== null && hasHidden(item.data) && !seen.has(item.id));
  const described = keep.error ? describeError(keep.error) : undefined;
  return (
    <>
      <Deletions />
      <SetAsideView items={unsettled} />
      {offered.length > 0 ? (
        <Notice tone="warn">
          <p>{t('repair.notice', { count: offered.length })}</p>
          <div className="actions">
            <Button
              size="small"
              onPress={() => {
                keep.reset();
                setSeen(new Set());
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
        blocked={unseen}
        error={described ? t(described.id, described.values) : undefined}
        onConfirm={() => keep.mutate(listed.slice(0, REVIEWED), { onSuccess: () => setReviewing(null) })}
      >
        <p>{t('repair.body')}</p>
        {unseen ? <p>{t('repair.content.first')}</p> : null}
        <ul>
          {listed.slice(0, REVIEWED).map((item) => (
            <li key={item.id}>
              <b>{itemName(item)}</b>
              {item.data ? (
                <HeldContent data={item.data} onShown={() => setSeen((before) => new Set(before).add(item.id))} />
              ) : null}
            </li>
          ))}
        </ul>
        {listed.length > REVIEWED ? <p>{t('repair.more', { count: listed.length - REVIEWED })}</p> : null}
      </ConfirmDialog>
    </>
  );
}
