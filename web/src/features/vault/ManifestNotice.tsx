// The warning for what the server serves of the vault against what this account's devices signed
// (src/manifest): older copies of items, items that are gone and deleted items that came back,
// or a signed list that is itself rolled back, forged or withheld. It shows nothing when all
// is as signed.
import { useMutation } from '@tanstack/react-query';
import { useNavigate } from '@tanstack/react-router';
import { useState, useSyncExternalStore } from 'react';
import { type MessageId, useT } from '@/i18n';
import { NotStored, describeError } from '@/lib/errors';
import { manifestKeeper } from '@/manifest/instance';
import type { ManifestProblem, ManifestWarning } from '@/manifest/keeper';
import { Button } from '@/ui/Button';
import { ConfirmDialog } from '@/ui/ConfirmDialog';
import { Notice } from '@/ui/Notice';
import { acceptRestored, useKept, useVault } from './hooks';
import { isHiddenKind } from './kinds';
import { restoreStorage } from './restore';
import type { Unsent } from './restoreOutbox';
import { itemName, vaultStore } from './vault';

/** A space waiting for first contact is no mismatch: it has a notice of its own. */
const PROBLEM: Record<Exclude<ManifestProblem, 'uncompared'>, MessageId> = {
  'rolled-back': 'manifest.notice.manifestRolledBack',
  invalid: 'manifest.notice.manifestInvalid',
  dropped: 'manifest.notice.manifestDropped',
  'former-signer': 'manifest.notice.formerSigner',
};

/** The most names a list shows; the rest are counted by the line above them. */
const SHOWN = 200;

/** The notice for a warning. Takes the warning, so it is shown and tested without the keeper. */
export function ManifestNoticeView({
  warning,
  onRestored,
  onLeaveOut,
  onCompare,
  onSpaces,
  nameOf = (id) => id,
}: {
  warning: ManifestWarning;
  /**
   * The person says the server was restored from a backup; offered when a list is refused for
   * something a restore can explain.
   */
  onRestored?: (() => void) | undefined;
  /** The person has seen what the new list of `owner` leaves out, and says to sign it. */
  onLeaveOut?: ((owner: string) => void) | undefined;
  /** Opens a space whose fingerprint was not compared in this browser yet. */
  onCompare?: ((space: string) => void) | undefined;
  /** Opens the list of spaces, where those not checked yet are checked. */
  onSpaces?: (() => void) | undefined;
  nameOf?: ((id: string) => string) | undefined;
}) {
  const t = useT();
  const leftOut = warning.leftOut ?? [];
  const unchecked = warning.unchecked ?? [];
  const uncheckedSpaces = new Set(unchecked.map((item) => item.owner));
  if (
    warning.manifests.length === 0 &&
    warning.items.length === 0 &&
    unchecked.length === 0 &&
    leftOut.length === 0 &&
    !warning.publishFailed
  ) {
    return null;
  }
  // The title and the advice are for a mismatch; a list that could not be saved says only that.
  const refused = warning.manifests.flatMap(({ problem }) => (problem === 'uncompared' ? [] : [problem]));
  // A space the line about closed items already counts gets no second card.
  const uncompared = warning.manifests
    .filter(({ owner, problem }) => problem === 'uncompared' && !uncheckedSpaces.has(owner))
    .map(({ owner }) => owner);
  const mismatch = refused.length > 0 || warning.items.length > 0;
  const count = (verdict: ManifestWarning['items'][number]['verdict']) =>
    warning.items.filter((item) => item.verdict === verdict).length;
  const problems = [...new Set(refused)];
  const rolledBack = count('rolled-back');
  const missing = count('missing');
  const resurrected = count('resurrected');
  const deleted = count('deleted');
  const implausible = count('implausible');
  const conflict = count('conflict');
  const forged = count('forged');
  const unsigned = count('unsigned');
  const afterRemoval = count('after-removal');
  const compare =
    uncompared.length > 0 ? (
      <Notice tone="info" live>
        <p>
          <b>{t('manifest.uncompared.title', { count: uncompared.length })}</b>
        </p>
        <p>{t('manifest.uncompared.body', { count: uncompared.length })}</p>
        {onCompare ? (
          <div className="actions">
            {uncompared.map((owner, index) => (
              <Button key={owner} size="small" onPress={() => onCompare(owner.slice('space:'.length))}>
                {t('manifest.uncompared.open', { count: uncompared.length, n: index + 1 })}
              </Button>
            ))}
          </div>
        ) : null}
      </Notice>
    ) : null;
  // Not a warning, and not a word that all is well: these are not open until the spaces are checked.
  const closed =
    unchecked.length > 0 ? (
      <Notice tone="info" live>
        <p>{t('manifest.unchecked.notice', { count: unchecked.length, spaces: uncheckedSpaces.size })}</p>
        {onSpaces ? (
          <div className="actions">
            <Button size="small" onPress={onSpaces}>
              {t('manifest.unchecked.open')}
            </Button>
          </div>
        ) : null}
      </Notice>
    ) : null;
  if (!mismatch && leftOut.length === 0 && !warning.publishFailed) {
    return (
      <>
        {closed}
        {compare}
      </>
    );
  }
  return (
    <>
      {closed}
      {compare}
      <Notice tone="warn" live>
        {mismatch ? (
          <p>
            <b>{t('manifest.notice.title')}</b>
          </p>
        ) : null}
        {problems.map((problem) => (
          <p key={problem}>{t(PROBLEM[problem])}</p>
        ))}
        {warning.publishFailed ? <p>{t('manifest.notice.publishFailed')}</p> : null}
        {rolledBack > 0 ? <p>{t('manifest.notice.rolledBack', { count: rolledBack })}</p> : null}
        {missing > 0 ? <p>{t('manifest.notice.missing', { count: missing })}</p> : null}
        {resurrected > 0 ? <p>{t('manifest.notice.resurrected', { count: resurrected })}</p> : null}
        {deleted > 0 ? <p>{t('manifest.notice.deleted', { count: deleted })}</p> : null}
        {implausible > 0 ? <p>{t('manifest.notice.implausible', { count: implausible })}</p> : null}
        {conflict > 0 ? <p>{t('manifest.notice.conflict', { count: conflict })}</p> : null}
        {forged > 0 ? <p>{t('manifest.notice.forged', { count: forged })}</p> : null}
        {unsigned > 0 ? <p>{t('manifest.notice.unsigned', { count: unsigned })}</p> : null}
        {afterRemoval > 0 ? <p>{t('manifest.notice.afterRemoval', { count: afterRemoval })}</p> : null}
        {mismatch ? <p className="hint">{t('manifest.notice.hint')}</p> : null}
        {leftOut.map(({ owner, ids }) => (
          <div key={owner}>
            <p>{t('manifest.leftOut.notice', { count: ids.length })}</p>
            <ul>
              {ids.slice(0, SHOWN).map((id) => (
                <li key={id}>{nameOf(id)}</li>
              ))}
            </ul>
            <p className="hint">{t('manifest.leftOut.body')}</p>
            {onLeaveOut ? (
              <div className="actions">
                <Button size="small" onPress={() => onLeaveOut(owner)}>
                  {t('manifest.leftOut.agree')}
                </Button>
              </div>
            ) : null}
          </div>
        ))}
        {refused.some((problem) => problem !== 'former-signer') && onRestored ? (
          <div className="actions">
            <Button size="small" onPress={onRestored}>
              {t('manifest.notice.restored')}
            </Button>
          </div>
        ) : null}
      </Notice>
    </>
  );
}

const KEPT: Record<'differs' | 'newer' | 'gone' | 'refused' | 'unlisted' | 'waiting' | 'toDelete', MessageId> = {
  differs: 'manifest.restore.differs',
  newer: 'manifest.restore.listedNewer',
  unlisted: 'manifest.restore.unlisted',
  gone: 'manifest.restore.gone',
  refused: 'manifest.restore.refused',
  waiting: 'manifest.restore.waiting',
  toDelete: 'manifest.restore.toDelete',
};

const putByName = (item: Unsent) =>
  itemName({ ...item, format: 'kem1', keyVersion: 1, opened: true, sizes: { ciphertext: 0, itemKey: 0 } });

/** Whether a copy can be kept as a new item: Klavidor's own items are not. */
const copyable = (item: Unsent) => Boolean(item.differs) && !isHiddenKind(item.kind);

/** Why a copy that differs isn't sent. */
const differing = (item: Unsent) => (item.newerListed ? 'newer' : 'differs');

/**
 * Copies this browser holds that the server lacks or has older, with no restore accepted here: sent
 * only as named, or given up.
 */
export function OfferedNoticeView({
  items,
  busy = false,
  error,
  onSend,
  onCopy,
  onDiscard,
}: {
  items: Unsent[];
  busy?: boolean;
  /** Why the last send or copy did not happen. */
  error?: string | undefined;
  onSend(): void;
  /** Keeps as new items those the server has otherwise, or deleted. */
  onCopy(): void;
  onDiscard(): void;
}) {
  const t = useT();
  if (items.length === 0) return null;
  const name = (item: Unsent) => (isHiddenKind(item.kind) ? t('manifest.restore.ownData') : putByName(item));
  // Why one was not sent, once that was tried.
  const line = (item: Unsent) => {
    const state = item.gone ? 'gone' : item.differs ? differing(item) : item.refused ? 'refused' : undefined;
    return state ? t(KEPT[state], { name: name(item) }) : name(item);
  };
  const list = (entries: Unsent[]) => (
    <ul>
      {entries.slice(0, SHOWN).map((item, index) => (
        <li key={`${item.owner}|${item.id}|${index}`}>{line(item)}</li>
      ))}
    </ul>
  );
  const old = items.filter((item) => item.ask);
  const rest = items.filter((item) => !item.ask);
  return (
    <Notice tone="warn" live>
      {old.length > 0 ? (
        <>
          <p>{t('manifest.restore.old', { count: old.length })}</p>
          {list(old)}
        </>
      ) : null}
      {rest.length > 0 ? (
        <>
          <p>{t('manifest.restore.held', { count: rest.length })}</p>
          {list(rest)}
        </>
      ) : null}
      {error ? <p>{error}</p> : null}
      <div className="actions">
        <Button size="small" isDisabled={busy} onPress={onSend}>
          {t('manifest.restore.send')}
        </Button>
        {items.some(copyable) ? (
          <Button size="small" isDisabled={busy} onPress={onCopy}>
            {t('manifest.restore.copy')}
          </Button>
        ) : null}
        <Button size="small" isDisabled={busy} onPress={onDiscard}>
          {t('manifest.restore.discard')}
        </Button>
      </div>
    </Notice>
  );
}

/** What was put by and no key in use opens any more: said, not left in silence. */
export function AsideNoticeView({ count, busy = false, onDiscard }: { count: number; busy?: boolean; onDiscard(): void }) {
  const t = useT();
  if (count === 0) return null;
  return (
    <Notice tone="warn" live>
      <p>{t('manifest.restore.aside')}</p>
      <div className="actions">
        <Button size="small" isDisabled={busy} onPress={onDiscard}>
          {t('manifest.restore.discard')}
        </Button>
      </div>
    </Notice>
  );
}

/** What a restore has still to send, by name, with what can be done about it. */
export function KeptNoticeView({
  items,
  busy = false,
  error,
  onRetry,
  onCopy,
  onDiscard,
  onDeleteAgain,
  onLeave,
  onSendOld,
  onDropOld,
}: {
  items: Unsent[];
  busy?: boolean;
  error?: string | undefined;
  onRetry(): void;
  onCopy(): void;
  onDiscard(): void;
  /** Deletes again what would be many deletions at once, or leaves those items as they are. */
  onDeleteAgain(): void;
  onLeave(): void;
  /** Sends the copies put by long ago that were asked about, or gives them up. */
  onSendOld?(): void;
  onDropOld?(): void;
}) {
  const t = useT();
  if (items.length === 0) return null;
  const state = (item: Unsent) =>
    item.gone
      ? 'gone'
      : item.differs
        ? differing(item)
        : item.refused
          ? 'refused'
          : item.unlisted
            ? 'unlisted'
            : item.deleted
              ? 'toDelete'
              : 'waiting';
  const name = (item: Unsent) => (isHiddenKind(item.kind) ? t('manifest.restore.ownData') : putByName(item));
  const asked = items.filter((item) => item.ask && item.deleted);
  const old = items.filter((item) => item.ask && !item.deleted);
  const rest = items.filter((item) => !item.ask);
  return (
    <Notice tone="warn" live>
      {asked.length > 0 ? (
        <>
          <p>{t('manifest.restore.ask', { count: asked.length })}</p>
          <ul>
            {asked.slice(0, SHOWN).map((item) => (
              <li key={`${item.owner}|${item.id}`}>{name(item)}</li>
            ))}
          </ul>
          <div className="actions">
            <Button size="small" isDisabled={busy} onPress={onDeleteAgain}>
              {t('manifest.restore.deleteAgain')}
            </Button>
            <Button size="small" isDisabled={busy} onPress={onLeave}>
              {t('manifest.restore.leave')}
            </Button>
          </div>
        </>
      ) : null}
      {old.length > 0 ? (
        <>
          <p>{t('manifest.restore.old', { count: old.length })}</p>
          <ul>
            {old.slice(0, SHOWN).map((item, index) => (
              <li key={`${item.owner}|${item.id}|${index}`}>{name(item)}</li>
            ))}
          </ul>
          <div className="actions">
            <Button size="small" isDisabled={busy} onPress={() => onSendOld?.()}>
              {t('manifest.restore.send')}
            </Button>
            <Button size="small" isDisabled={busy} onPress={() => onDropOld?.()}>
              {t('manifest.restore.discard')}
            </Button>
          </div>
        </>
      ) : null}
      {rest.length > 0 ? <p>{t('manifest.restore.kept', { count: rest.length })}</p> : null}
      <ul>
        {rest.slice(0, SHOWN).map((item, index) => (
          <li key={`${item.owner}|${item.id}|${index}`}>{t(KEPT[state(item)], { name: name(item) })}</li>
        ))}
      </ul>
      {error ? <p>{error}</p> : null}
      <div className="actions">
        <Button size="small" isDisabled={busy} onPress={onRetry}>
          {t('manifest.restore.retry')}
        </Button>
        {items.some(copyable) ? (
          <Button size="small" isDisabled={busy} onPress={onCopy}>
            {t('manifest.restore.copy')}
          </Button>
        ) : null}
        <Button size="small" isDisabled={busy} onPress={onDiscard}>
          {t('manifest.restore.discard')}
        </Button>
      </div>
    </Notice>
  );
}

function shownName(id: string, unknown: string): string {
  const item = vaultStore.items.get(id) ?? vaultStore.beforeFullSync.get(id);
  return item && item.data !== null ? itemName(item) : unknown;
}

export function ManifestNotice() {
  const warning = useSyncExternalStore(
    manifestKeeper.subscribe,
    manifestKeeper.getWarning,
    manifestKeeper.getWarning,
  );
  const t = useT();
  const navigate = useNavigate();
  const [asking, setAsking] = useState(false);
  const [discarding, setDiscarding] = useState(false);
  const [deletedAgain, setDeletedAgain] = useState<string[]>([]);
  const kept = useKept();
  // Spaces the last try left alone, and spaces nothing is read of for now.
  const [chainFirst, setChainFirst] = useState(0);
  useVault();
  const waiting = new Set([...vaultStore.waiting.values()].map((dto) => dto.owner)).size;
  const notStored = useSyncExternalStore(restoreStorage.subscribe, restoreStorage.failed, restoreStorage.failed);
  const accept = useMutation({
    mutationFn: (unstored: boolean) =>
      acceptRestored(
        warning.manifests
          .filter((entry) => entry.problem !== 'former-signer' && entry.problem !== 'uncompared')
          .map((entry) => entry.owner),
        { unstored },
      ),
    onSuccess: (result) => {
      setDeletedAgain(result.deletedAgain);
      setChainFirst(result.waiting?.length ?? 0);
      setAsking(false);
    },
  });
  const unstored = accept.error instanceof NotStored;
  const described = accept.error ? describeError(accept.error) : undefined;
  const failure =
    kept.retry.error ??
    kept.copy.error ??
    kept.discard.error ??
    kept.remove.error ??
    kept.leave.error ??
    kept.drop.error ??
    kept.sendAsked.error ??
    kept.dropAsked.error;
  const keptError = failure ? describeError(failure) : undefined;
  // Said on the offer itself: nothing else is on screen while what it offers is all there is.
  const offerFailure = kept.send.error ?? kept.copyOffered.error;
  const offerError = offerFailure ? describeError(offerFailure) : undefined;
  return (
    <>
      <ManifestNoticeView
        warning={warning}
        onRestored={() => {
          accept.reset();
          setAsking(true);
        }}
        onLeaveOut={(owner) => void manifestKeeper.agreeLeftOut(owner)}
        onCompare={(spaceId) => void navigate({ to: '/spaces/$spaceId', params: { spaceId } })}
        onSpaces={() => void navigate({ to: '/spaces' })}
        nameOf={(id) => shownName(id, t('manifest.leftOut.unknown', { id: id.slice(0, 8) }))}
      />
      {notStored ? (
        <Notice tone="warn" live>
          <p>{t('manifest.restore.notStored')}</p>
        </Notice>
      ) : null}
      {chainFirst > 0 ? (
        <Notice tone="warn" live>
          <p>{t('manifest.restore.chainFirst', { count: chainFirst })}</p>
        </Notice>
      ) : null}
      {waiting > 0 ? (
        <Notice tone="warn" live>
          <p>{t('manifest.restore.spacesWaiting', { count: waiting })}</p>
        </Notice>
      ) : null}
      <OfferedNoticeView
        items={kept.offered}
        busy={kept.send.isPending || kept.copyOffered.isPending || kept.drop.isPending}
        error={offerError ? t(offerError.id, offerError.values) : undefined}
        onSend={() => kept.send.mutate(undefined, { onSuccess: (result) => setChainFirst(result.waiting?.length ?? 0) })}
        onCopy={() => kept.copyOffered.mutate()}
        onDiscard={() => kept.drop.mutate()}
      />
      <AsideNoticeView count={kept.aside} busy={kept.dropAside.isPending} onDiscard={() => kept.dropAside.mutate()} />
      <KeptNoticeView
        items={kept.items}
        busy={accept.isPending || kept.retry.isPending || kept.copy.isPending || kept.remove.isPending}
        error={keptError ? t(keptError.id, keptError.values) : undefined}
        onRetry={() => kept.retry.mutate(undefined, { onSuccess: (result) => setDeletedAgain(result.deletedAgain) })}
        onCopy={() => kept.copy.mutate()}
        onDiscard={() => setDiscarding(true)}
        onDeleteAgain={() => kept.remove.mutate(undefined, { onSuccess: (result) => setDeletedAgain(result.deletedAgain) })}
        onLeave={() => kept.leave.mutate()}
        onSendOld={() => kept.sendAsked.mutate()}
        onDropOld={() => kept.dropAsked.mutate()}
      />
      {deletedAgain.length > 0 ? (
        <Notice tone="warn" live>
          <p>{t('manifest.restore.deletedAgain', { count: deletedAgain.length })}</p>
          <ul>
            {deletedAgain.slice(0, SHOWN).map((name, index) => (
              <li key={index}>{name}</li>
            ))}
          </ul>
        </Notice>
      ) : null}
      <ConfirmDialog
        isOpen={asking}
        onOpenChange={setAsking}
        title={t('manifest.restore.title')}
        confirmLabel={t(unstored ? 'manifest.restore.anyway' : 'manifest.restore.confirm')}
        pending={accept.isPending}
        error={described ? t(described.id, described.values) : undefined}
        onConfirm={() => accept.mutate(unstored)}
      >
        <p>{t('manifest.restore.body')}</p>
      </ConfirmDialog>
      <ConfirmDialog
        isOpen={discarding}
        onOpenChange={setDiscarding}
        title={t('manifest.restore.discardTitle')}
        confirmLabel={t('manifest.restore.discard')}
        pending={kept.discard.isPending}
        onConfirm={() => kept.discard.mutate(undefined, { onSuccess: () => setDiscarding(false) })}
      >
        <p>{t('manifest.restore.discardBody')}</p>
      </ConfirmDialog>
    </>
  );
}
