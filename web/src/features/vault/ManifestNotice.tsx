// The warning for what the server serves of the vault against what this account's devices signed
// (src/manifest): older copies of items, items that are gone and deleted items that came back,
// or a signed list that is itself rolled back, forged or withheld. It shows nothing when all
// is as signed.
import { useMutation } from '@tanstack/react-query';
import { useState, useSyncExternalStore } from 'react';
import { type MessageId, useT } from '@/i18n';
import { describeError } from '@/lib/errors';
import { manifestKeeper } from '@/manifest/instance';
import type { ManifestProblem, ManifestWarning } from '@/manifest/keeper';
import { Button } from '@/ui/Button';
import { ConfirmDialog } from '@/ui/ConfirmDialog';
import { Notice } from '@/ui/Notice';
import { acceptRestored, useKept } from './hooks';
import type { Unsent } from './restoreOutbox';
import { itemName, vaultStore } from './vault';

const PROBLEM: Record<ManifestProblem, MessageId> = {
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
  nameOf?: ((id: string) => string) | undefined;
}) {
  const t = useT();
  const leftOut = warning.leftOut ?? [];
  if (warning.manifests.length === 0 && warning.items.length === 0 && leftOut.length === 0 && !warning.publishFailed) {
    return null;
  }
  // The title and the advice are for a mismatch; a list that could not be saved says only that.
  const mismatch = warning.manifests.length > 0 || warning.items.length > 0;
  const count = (verdict: ManifestWarning['items'][number]['verdict']) =>
    warning.items.filter((item) => item.verdict === verdict).length;
  const problems = [...new Set(warning.manifests.map((entry) => entry.problem))];
  const rolledBack = count('rolled-back');
  const missing = count('missing');
  const resurrected = count('resurrected');
  const deleted = count('deleted');
  const implausible = count('implausible');
  const conflict = count('conflict');
  const forged = count('forged');
  const unsigned = count('unsigned');
  const afterRemoval = count('after-removal');
  return (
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
      {warning.manifests.some((entry) => entry.problem !== 'former-signer') && onRestored ? (
        <div className="actions">
          <Button size="small" onPress={onRestored}>
            {t('manifest.notice.restored')}
          </Button>
        </div>
      ) : null}
    </Notice>
  );
}

const KEPT: Record<'differs' | 'refused' | 'waiting' | 'toDelete', MessageId> = {
  differs: 'manifest.restore.differs',
  refused: 'manifest.restore.refused',
  waiting: 'manifest.restore.waiting',
  toDelete: 'manifest.restore.toDelete',
};

/** What a restore has still to send, by name, with what can be done about it. */
export function KeptNoticeView({
  items,
  busy = false,
  error,
  onRetry,
  onCopy,
  onDiscard,
}: {
  items: Unsent[];
  busy?: boolean;
  error?: string | undefined;
  onRetry(): void;
  onCopy(): void;
  onDiscard(): void;
}) {
  const t = useT();
  if (items.length === 0) return null;
  const state = (item: Unsent) =>
    item.differs ? 'differs' : item.refused ? 'refused' : item.deleted ? 'toDelete' : 'waiting';
  return (
    <Notice tone="warn" live>
      <p>{t('manifest.restore.kept', { count: items.length })}</p>
      <ul>
        {items.slice(0, SHOWN).map((item) => (
          <li key={`${item.owner}|${item.id}`}>
            {t(KEPT[state(item)], {
              name: itemName({ ...item, format: 'kem1', keyVersion: 1, opened: true, sizes: { ciphertext: 0, itemKey: 0 } }),
            })}
          </li>
        ))}
      </ul>
      {error ? <p>{error}</p> : null}
      <div className="actions">
        <Button size="small" isDisabled={busy} onPress={onRetry}>
          {t('manifest.restore.retry')}
        </Button>
        {items.some((item) => item.differs) ? (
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
  const [asking, setAsking] = useState(false);
  const [discarding, setDiscarding] = useState(false);
  const [deletedAgain, setDeletedAgain] = useState<string[]>([]);
  const kept = useKept();
  const accept = useMutation({
    mutationFn: () =>
      acceptRestored(
        warning.manifests.filter((entry) => entry.problem !== 'former-signer').map((entry) => entry.owner),
      ),
    onSuccess: (result) => {
      setDeletedAgain(result.deletedAgain);
      setAsking(false);
    },
  });
  const described = accept.error ? describeError(accept.error) : undefined;
  const failure = kept.retry.error ?? kept.copy.error ?? kept.discard.error;
  const keptError = failure ? describeError(failure) : undefined;
  return (
    <>
      <ManifestNoticeView
        warning={warning}
        onRestored={() => {
          accept.reset();
          setAsking(true);
        }}
        onLeaveOut={(owner) => void manifestKeeper.agreeLeftOut(owner)}
        nameOf={(id) => shownName(id, t('manifest.leftOut.unknown', { id: id.slice(0, 8) }))}
      />
      <KeptNoticeView
        items={kept.items}
        busy={accept.isPending || kept.retry.isPending || kept.copy.isPending}
        error={keptError ? t(keptError.id, keptError.values) : undefined}
        onRetry={() => kept.retry.mutate(undefined, { onSuccess: (result) => setDeletedAgain(result.deletedAgain) })}
        onCopy={() => kept.copy.mutate()}
        onDiscard={() => setDiscarding(true)}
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
        confirmLabel={t('manifest.restore.confirm')}
        pending={accept.isPending}
        error={described ? t(described.id, described.values) : undefined}
        onConfirm={() => accept.mutate()}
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
