import { Link } from '@tanstack/react-router';
import { useState } from 'react';
import { useT } from '@/i18n';
import { describeError } from '@/lib/errors';
import { ErrorText } from '@/ui/ErrorText';
import { Button } from '@/ui/Button';
import { ConfirmDialog } from '@/ui/ConfirmDialog';
import { Notice } from '@/ui/Notice';
import '@/styles/lists.css';
import { useCanWrite, useListedVault, useVaultActions } from './hooks';
import { kindLabel, shortDate, tileLetter, timeAgo } from './kinds';
import { inVault, knownVault } from './listFilters';
import { VaultPill, VaultSelect } from './VaultSelect';
import { useVaultFilter } from './vaultFilter';
import { type Vaults, useVaults } from './vaults';
import { type VaultItem, goneOn, itemName } from './vault';

type Pending = { type: 'empty' } | { type: 'one'; item: VaultItem } | null;

const PAGE_SIZE = 25;

/** The Trash's rows: what was deleted, from which vault, when, and when it goes for good. */
export function TrashTable({
  rows,
  vaults,
  restoring = false,
  canWrite = () => true,
  onRestore,
  onDelete,
}: {
  rows: VaultItem[];
  vaults: Vaults;
  restoring?: boolean;
  /** An item of a space the person only views can be neither restored nor deleted. */
  canWrite?: (item: VaultItem) => boolean;
  onRestore: (item: VaultItem) => void;
  onDelete: (item: VaultItem) => void;
}) {
  const t = useT();
  return (
    <div className="table-wrap">
      {/* On a phone each row becomes a block, its buttons under the name. */}
      <table className="tbl folds">
        <thead>
          <tr>
            <th scope="col">{t('table.name')}</th>
            <th scope="col" className="wide-only">{t('table.kind')}</th>
            <th scope="col" className="wide-only">{t('lists.trash.from')}</th>
            <th scope="col" className="wide-only">{t('trash.deleted')}</th>
            <th scope="col">{t('trash.goneOn')}</th>
            <th scope="col">
              <span className="sr">{t('table.actions')}</span>
            </th>
          </tr>
        </thead>
        <tbody>
          {rows.map((item) => {
            const name = itemName(item);
            const gone = goneOn(item);
            return (
              <tr key={item.id}>
                <td>
                  <Link to="/vault/$itemId" params={{ itemId: item.id }} className="name">
                    <span className="tile" aria-hidden="true">
                      {tileLetter(name)}
                    </span>
                    <span>{name}</span>
                  </Link>
                </td>
                <td className="wide-only">{t(kindLabel(item.kind))}</td>
                <td className="wide-only">
                  <VaultPill label={vaults.labelOf(item.owner)} />
                </td>
                <td className="when wide-only">{timeAgo(item.data?.trashedAt)}</td>
                <td className="when" data-label={t('trash.goneOn')}>
                  {gone ? shortDate(gone) : '—'}
                </td>
                <td>
                  <div className="actions end">
                    <Button
                      size="small"
                      isDisabled={restoring || !canWrite(item)}
                      aria-label={t('trash.restoreItem', { name })}
                      onPress={() => onRestore(item)}
                    >
                      {t('action.restore')}
                    </Button>
                    <Button
                      size="small"
                      isDisabled={!canWrite(item)}
                      aria-label={t('trash.deleteItem', { name })}
                      onPress={() => onDelete(item)}
                    >
                      {t('trash.deleteNow')}
                    </Button>
                  </div>
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

export default function Trash() {
  const t = useT();
  const { trashed, isLoading } = useListedVault();
  const { restore, remove, empty } = useVaultActions();
  const [confirm, setConfirm] = useState<Pending>(null);
  const vaults = useVaults(trashed);
  const [chosen, setVault] = useVaultFilter('trash');
  const vault = knownVault(chosen, vaults.options);
  const canWrite = useCanWrite();
  const [page, setPage] = useState(1);
  const failure = restore.error ?? remove.error ?? empty.error;
  const confirmFailure = remove.error ?? empty.error;
  const confirmError = confirmFailure ? describeError(confirmFailure) : null;
  /** Opens the dialog on a clean slate, so an earlier failure doesn't greet it. */
  function ask(next: Pending) {
    remove.reset();
    empty.reset();
    setConfirm(next);
  }
  // Newest first, within the vault the filter picks. "Empty trash" empties what the filter shows,
  // every page of it, less what the person may not delete: one refused item would fail its batch.
  const sorted = trashed
    .filter((item) => inVault(item, vault))
    .sort((a, b) => String(b.data?.trashedAt ?? '').localeCompare(String(a.data?.trashedAt ?? '')));
  const deletable = sorted.filter(canWrite);
  const pages = Math.max(1, Math.ceil(sorted.length / PAGE_SIZE));
  const current = Math.min(page, pages);
  const rows = sorted.slice((current - 1) * PAGE_SIZE, current * PAGE_SIZE);

  return (
    <>
      <div className="page-head">
        <div>
          <h1 className="page-title">{t('trash.title')}</h1>
          <p className="lede">{t('trash.lede')}</p>
        </div>
        <Button
          variant="danger"
          isDisabled={deletable.length === 0}
          onPress={() => ask({ type: 'empty' })}
        >
          {t('trash.empty')}
        </Button>
      </div>

      {failure && confirm === null ? (
        <Notice tone="error" live>
          <p>
            <ErrorText error={failure} />
          </p>
        </Notice>
      ) : null}

      <VaultSelect
        value={vault}
        options={vaults.options}
        onChange={(next) => {
          setVault(next);
          setPage(1);
        }}
      />

      <div className="card">
        {isLoading ? (
          <p className="empty" role="status">
            {t('main.loading')}
          </p>
        ) : sorted.length === 0 ? (
          <div className="empty">
            <h2>{trashed.length > 0 ? t('lists.trash.vaultNone.title') : t('trash.none.title')}</h2>
            <p>{trashed.length > 0 ? t('lists.trash.vaultNone.body') : t('trash.none.body')}</p>
          </div>
        ) : (
          <>
            <TrashTable
              rows={rows}
              vaults={vaults}
              restoring={restore.isPending}
              canWrite={canWrite}
              onRestore={(item) => restore.mutate(item)}
              onDelete={(item) => ask({ type: 'one', item })}
            />
            {pages > 1 ? (
              <div className="pager">
                <span>{t('main.showing', { shown: rows.length, total: sorted.length })}</span>
                <div className="btns">
                  <Button size="small" isDisabled={current <= 1} onPress={() => setPage(current - 1)}>
                    {t('action.previous')}
                  </Button>
                  <Button size="small" isDisabled={current >= pages} onPress={() => setPage(current + 1)}>
                    {t('action.next')}
                  </Button>
                </div>
              </div>
            ) : null}
          </>
        )}
      </div>

      <ConfirmDialog
        isOpen={confirm !== null}
        onOpenChange={(open) => {
          if (open) return;
          remove.reset();
          empty.reset();
          setConfirm(null);
        }}
        title={confirm?.type === 'empty' ? t('trash.confirmEmpty.title') : t('trash.confirmOne.title')}
        confirmLabel={confirm?.type === 'empty' ? t('trash.empty') : t('trash.deleteNow')}
        pending={remove.isPending || empty.isPending}
        error={confirmError ? t(confirmError.id, confirmError.values) : undefined}
        onConfirm={() => {
          if (confirm?.type === 'empty') {
            empty.mutate(deletable, { onSuccess: () => setConfirm(null) });
          } else if (confirm?.type === 'one') {
            remove.mutate(confirm.item, { onSuccess: () => setConfirm(null) });
          }
        }}
      >
        <p>
          {confirm?.type === 'empty'
            ? t('trash.confirmEmpty.body', { count: deletable.length })
            : t('trash.confirmOne.body')}
        </p>
      </ConfirmDialog>
    </>
  );
}
