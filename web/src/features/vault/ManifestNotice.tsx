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
import { acceptRestored } from './hooks';

const PROBLEM: Record<ManifestProblem, MessageId> = {
  'rolled-back': 'manifest.notice.manifestRolledBack',
  invalid: 'manifest.notice.manifestInvalid',
  dropped: 'manifest.notice.manifestDropped',
};

/** The notice for a warning. Takes the warning, so it is shown and tested without the keeper. */
export function ManifestNoticeView({
  warning,
  onRestored,
}: {
  warning: ManifestWarning;
  /** The person says the server was restored from a backup; offered when a list is refused. */
  onRestored?: (() => void) | undefined;
}) {
  const t = useT();
  if (warning.manifests.length === 0 && warning.items.length === 0 && !warning.publishFailed) return null;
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
      {problems.length > 0 && onRestored ? (
        <div className="actions">
          <Button size="small" onPress={onRestored}>
            {t('manifest.notice.restored')}
          </Button>
        </div>
      ) : null}
    </Notice>
  );
}

export function ManifestNotice() {
  const warning = useSyncExternalStore(
    manifestKeeper.subscribe,
    manifestKeeper.getWarning,
    manifestKeeper.getWarning,
  );
  const t = useT();
  const [asking, setAsking] = useState(false);
  const [failed, setFailed] = useState<number>(0);
  const accept = useMutation({
    mutationFn: () => acceptRestored(warning.manifests.map((entry) => entry.owner)),
    onSuccess: (result) => {
      setFailed(result.failed);
      setAsking(false);
    },
  });
  const described = accept.error ? describeError(accept.error) : undefined;
  return (
    <>
      <ManifestNoticeView
        warning={warning}
        onRestored={() => {
          accept.reset();
          setAsking(true);
        }}
      />
      {failed > 0 ? (
        <Notice tone="warn" live>
          <p>{t('manifest.restore.notSent', { count: failed })}</p>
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
    </>
  );
}
