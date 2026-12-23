// For a space's owner and admins: files that count against its quota although no item names them
// (a save that failed after its upload), with a way to remove them.
import { useQuery } from '@tanstack/react-query';
import { api } from '@/app/services';
import { createFilesApi, listSpaceFiles } from '@/api/files';
import { itemName, vaultStore } from '@/features/vault/vault';
import { useFormatSize } from '@/features/vault/details/useFormatSize';
import { useT } from '@/i18n';
import { Button } from '@/ui/Button';
import { Notice } from '@/ui/Notice';
import { describeAccountError } from '../account/errors';
import { useRun } from '../account/useRun';
import { unnamedFiles } from './files';

export function SpaceFiles({ spaceId }: { spaceId: string }) {
  const t = useT();
  const size = useFormatSize();
  const query = useQuery({ queryKey: ['spaces', spaceId, 'files'], queryFn: () => listSpaceFiles(api, spaceId) });
  const { run, pending, error } = useRun(describeAccountError);
  // A server without the list, or nothing to remove: no card.
  const left = unnamedFiles(query.data ?? [], (id) => vaultStore.items.get(id), Date.now());
  if (left.length === 0) return null;
  const remove = (itemId: string, fileId: string) =>
    void run(async () => {
      await createFilesApi(api).remove(itemId, fileId);
      await query.refetch();
    });
  return (
    <section className="card" aria-labelledby="h-space-files">
      <div className="card-head">
        <h2 id="h-space-files">{t('space.files.title')}</h2>
      </div>
      <p className="hint">{t('space.files.hint')}</p>
      {error ? (
        <Notice tone="error" live>
          <p>{t(error.id, error.values)}</p>
        </Notice>
      ) : null}
      <ul>
        {left.map(({ file, item }) => (
          <li key={file.fileId}>
            {t('space.files.entry', { item: itemName(item), size: size(file.size) })}{' '}
            <Button isDisabled={pending} onPress={() => remove(file.itemId, file.fileId)}>
              {t('space.files.remove')}
            </Button>
          </li>
        ))}
      </ul>
    </section>
  );
}
