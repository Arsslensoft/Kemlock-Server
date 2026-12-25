// For a space's owner and admins: files that count against its quota although no item names them,
// with a way to remove them.
import { useQuery } from '@tanstack/react-query';
import { useState, useSyncExternalStore } from 'react';
import { api } from '@/app/services';
import { createFilesApi, listSpaceFiles } from '@/api/files';
import { itemName, vaultStore } from '@/features/vault/vault';
import { readBack, unsentRestore, useCanWrite, useKept, useVault } from '@/features/vault/hooks';
import { useFormatSize } from '@/features/vault/details/useFormatSize';
import { useT } from '@/i18n';
import { manifestKeeper } from '@/manifest/instance';
import { spaceWritesHeld } from '@/spaces/holds';
import { Button } from '@/ui/Button';
import { ConfirmDialog } from '@/ui/ConfirmDialog';
import { Notice } from '@/ui/Notice';
import { describeAccountError } from '../account/errors';
import { useRun } from '../account/useRun';
import { type RemoveDeps, type SpaceCopy, removeUnnamed, unnamedFiles } from './files';

export function SpaceFiles({ spaceId }: { spaceId: string }) {
  const t = useT();
  const size = useFormatSize();
  const query = useQuery({ queryKey: ['spaces', spaceId, 'files'], queryFn: () => listSpaceFiles(api, spaceId) });
  // Renders again when the vault or the signed lists say something new.
  const vault = useVault();
  const warning = useSyncExternalStore(manifestKeeper.subscribe, manifestKeeper.getWarning, manifestKeeper.getWarning);
  const canWrite = useCanWrite();
  const kept = useKept();
  const { run, pending, error, clearError } = useRun(describeAccountError);
  const [asking, setAsking] = useState<{ fileId: string; item: string; size: string }>();
  const [refused, setRefused] = useState<'unread' | 'kept'>();

  const copy = (synced: boolean, unsent: SpaceCopy['unsent']): SpaceCopy => ({
    synced: synced && vaultStore.cursor !== undefined,
    store: vaultStore,
    warning: manifestKeeper.getWarning(),
    unsent,
    writesHeld: spaceWritesHeld(spaceId),
  });
  // A server without the list, or nothing to remove: no card.
  const left = unnamedFiles(
    spaceId,
    query.data ?? [],
    { ...copy(!vault.isLoading && !vault.error, kept.all), warning },
    Date.now(),
  );
  if (left.length === 0 && !refused && !asking) return null;

  // Read again before a delete: the hook's list may not have arrived yet.
  let unsent: SpaceCopy['unsent'] = [];
  const deps: RemoveDeps = {
    async readAgain() {
      if (!(await readBack())) return false;
      await manifestKeeper.recheck(`space:${spaceId}`);
      // `verify` keeps its last answer when the server can't be reached: this one throws.
      await manifestKeeper.acceptedManifest(`space:${spaceId}`);
      unsent = await unsentRestore();
      return true;
    },
    listFiles: () => listSpaceFiles(api, spaceId),
    copy: () => copy(true, unsent),
    remove: (itemId, fileId) => createFilesApi(api).remove(itemId, fileId),
    now: () => Date.now(),
  };
  const remove = (fileId: string) =>
    void run(async () => {
      const outcome = await removeUnnamed(deps, spaceId, fileId);
      setRefused(outcome === 'removed' ? undefined : outcome);
      setAsking(undefined);
      await query.refetch();
    });
  return (
    <section className="card" aria-labelledby="h-space-files">
      <div className="card-head">
        <h2 id="h-space-files">{t('space.files.title')}</h2>
      </div>
      <p className="hint">{t('space.files.hint')}</p>
      {refused ? (
        <Notice tone="warn" live>
          <p>{t(refused === 'unread' ? 'space.files.unread' : 'space.files.kept')}</p>
        </Notice>
      ) : null}
      <ul className="plain">
        {left.map(({ file, item }) => (
          <li className="row" key={file.fileId}>
            <span className="grow">{t('space.files.entry', { item: itemName(item), size: size(file.size) })}</span>
            {canWrite(item) ? (
              <Button
                isDisabled={pending}
                onPress={() => {
                  clearError();
                  setRefused(undefined);
                  setAsking({ fileId: file.fileId, item: itemName(item), size: size(file.size) });
                }}
              >
                {t('space.files.remove')}
              </Button>
            ) : (
              <span className="hint">{t('space.files.noEdit')}</span>
            )}
          </li>
        ))}
      </ul>
      <ConfirmDialog
        isOpen={asking !== undefined}
        onOpenChange={(open) => {
          if (!open) setAsking(undefined);
        }}
        title={t('space.files.confirm.title')}
        confirmLabel={t('space.files.remove')}
        pending={pending}
        error={error ? t(error.id, error.values) : undefined}
        onConfirm={() => {
          if (asking) remove(asking.fileId);
        }}
      >
        <p>{asking ? t('space.files.confirm.body', { item: asking.item, size: asking.size }) : null}</p>
      </ConfirmDialog>
    </section>
  );
}
