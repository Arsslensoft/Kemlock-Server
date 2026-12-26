// New item (`/vault/new?kind=<kind>`), a copy (`/vault/new?copyOf=<item id>`) and edit
// (`/vault/$itemId/edit`): one form for each kind of item, filled in or not. The kind is in the
// address, so a New menu entry, a chip and a link all open the same page. The form is in forms/;
// what it makes is saved by saveFlow.ts.
import { Link, useCanGoBack, useNavigate, useParams, useRouter, useSearch } from '@tanstack/react-router';
import { useEffect, useRef, useState } from 'react';
import { isApiError } from '@/api/errors';
import { session } from '@/app/services';
import { useStillHere } from '@/app/stillHere';
import { type MessageId, useT } from '@/i18n';
import { describeError } from '@/lib/errors';
import { Button, buttonClass } from '@/ui/Button';
import { Notice } from '@/ui/Notice';
import '@/styles/itemForms.css';
import { type AttachmentEntry, serverFileIds } from './attachments';
import { canCopy, copyFields, copySeed } from './copyDraft';
import { KindForm } from './forms';
import { FormEnvContext } from './forms/env';
import type { Described } from './forms/parts';
import { hasUnsavedItemForm } from './forms/unsaved';
import { itemFiles, useHidesSecrets, useVaultActions, useVaultItem, useWritableCollections } from './hooks';
import { KIND_ORDER, type KnownKind, isEditable, isKnownKind, kindLabel } from './kinds';
import { formLinks, incomingLinks } from './links';
import { hasSecrets } from './secrets';
import { type FormResult, UploadError, asNewItem, saveWithExtras } from './saveFlow';
import { TWIN_MESSAGES, twinOf } from './twins';
import { useItemFormEnv } from './useItemFormEnv';
import { type VaultItem, itemName, vaultStore } from './vault';

const TITLES: Record<KnownKind, MessageId> = {
  login: 'itemForm.title.login',
  note: 'itemForm.title.note',
  file: 'itemForm.title.file',
  otp: 'itemForm.title.otp',
  'backup-codes': 'itemForm.title.backup-codes',
  passkey: 'itemForm.title.passkey',
  card: 'itemForm.title.card',
  identity: 'itemForm.title.identity',
  contact: 'itemForm.title.contact',
  certificate: 'itemForm.title.certificate',
  'ssh-key': 'itemForm.title.ssh-key',
  'pgp-key': 'itemForm.title.pgp-key',
};

export default function NewItem() {
  const t = useT();
  const navigate = useNavigate();
  const router = useRouter();
  const canGoBack = useCanGoBack();
  const { itemId } = useParams({ strict: false }) as { itemId?: string };
  const search = useSearch({ strict: false }) as { kind?: KnownKind; copyOf?: string };
  const { item, isLoading } = useVaultItem(itemId);
  const copying = useVaultItem(search.copyOf);
  const { save, remove, readBack } = useVaultActions();
  // Where a new item goes: '' is the account's own vault, otherwise `<space id>/<collection id>`. Until
  // the person picks, a copy goes where its original is, when they may write there.
  const [picked, setWhere] = useState<string | undefined>(undefined);
  const collections = useWritableCollections();
  const hidesSecrets = useHidesSecrets();
  const [pending, setPending] = useState(false);
  const busyRef = useRef(false);
  const [error, setError] = useState<Described>();
  const stillHere = useStillHere();
  // The item an earlier try saved before something after it failed, and the files it sent: Save goes
  // on from them, so the item is never made twice and no file is sent twice.
  const [savedItem, setSavedItem] = useState<VaultItem>();
  // Snapshot of the revision this edit form opened with. Keeping `existing` pinned to it prevents
  // a background or 409 refetch from silently advancing the base revision and overwriting remote
  // edits on a second Save without the person's explicit choice.
  const [baseItem, setBaseItem] = useState<VaultItem | undefined>(() => (itemId ? item : undefined));
  const [staleConflict, setStaleConflict] = useState(false);
  const [formKey, setFormKey] = useState(0);
  const [uploaded, setUploaded] = useState<AttachmentEntry[]>([]);
  const [linkFailures, setLinkFailures] = useState<string[]>([]);
  const editing = itemId !== undefined;

  useEffect(() => {
    if (!editing) {
      setBaseItem(undefined);
      setStaleConflict(false);
      return;
    }
    if (item && (!baseItem || baseItem.id !== item.id)) {
      setBaseItem(item);
      setStaleConflict(false);
    }
  }, [editing, item, baseItem]);

  const copyOf = search.copyOf;
  const found = copyOf !== undefined ? copying.item : undefined;
  // An item that can't be read, or that is not copied (a passkey, a file, one whose password its space hides), has
  // nothing to fill a form from.
  const source = found && canCopy(found) && !(hidesSecrets(found) && hasSecrets(found)) ? found : undefined;
  const chosen = search.kind ?? (source && isKnownKind(source.kind) ? source.kind : undefined);
  // The item left the vault while its form holds unsaved changes: the form stays, and Save keeps
  // what it holds as a new item.
  const gone = editing && !isLoading && item === undefined && baseItem?.id === itemId && hasUnsavedItemForm();
  const shown = item ?? (gone ? baseItem : undefined);
  const kind: KnownKind = editing && shown && isKnownKind(shown.kind) ? shown.kind : (chosen ?? 'login');
  const pinnedExisting = editing ? (savedItem ?? (baseItem?.id === itemId ? baseItem : item)) : savedItem;
  const existing = pinnedExisting;
  const remoteChanged =
    editing &&
    item !== undefined &&
    existing !== undefined &&
    item.id === existing.id &&
    item.revision > existing.revision;
  const hasConflict = staleConflict || remoteChanged;
  const sourceHome =
    source?.collectionId && source.kind !== 'contact'
      ? collections.data?.find((c) => c.collectionId === source.collectionId)
      : undefined;
  const where = picked ?? (sourceHome ? `${sourceHome.spaceId}/${sourceHome.collectionId}` : '');
  const env = useItemFormEnv(existing?.id, existing !== undefined && hidesSecrets(existing));
  /** The id this form's new item is made under, the same for every try. */
  const formId = useRef<string | undefined>(undefined);
  // What the item had when the form opened: what it links to now is compared with the links, and the
  // files it keeps with the files, so an end or a file that failed once is dealt with by the next Save.
  const opened = useRef<{ links: string[]; files: string[] } | undefined>(undefined);
  if (opened.current === undefined && (!editing || item)) {
    const incoming = item ? incomingLinks(item.id, env.items) : [];
    opened.current = {
      links: [...new Set([...formLinks(item?.data), ...incoming])].sort(),
      files: serverFileIds(item?.data),
    };
  }

  if ((editing && isLoading) || (copyOf !== undefined && copying.isLoading)) {
    return (
      <p className="empty" role="status">
        {t('main.loading')}
      </p>
    );
  }
  // Saving an item that couldn't be opened would replace its body with what the form holds.
  const unreadable = (editing && item?.data === null) || found?.data === null;
  if ((editing && (!shown || !isEditable(shown.kind) || shown.data === null)) || (copyOf !== undefined && !source)) {
    return (
      <div className="empty">
        <h1 className="page-title">{t('item.missing.title')}</h1>
        <p>{unreadable ? t('item.unreadable') : t('newItem.cantEdit')}</p>
        <Link to="/vault" className={buttonClass({ variant: 'primary' })}>
          {t('nav.all')}
        </Link>
      </div>
    );
  }

  // Cancel goes back to where the person came from (a filtered list, Trash, a space); only a page
  // opened directly, with nothing behind it, falls back to the list or the item.
  const cancel = () => {
    if (canGoBack) router.history.back();
    else
      void (editing && item
        ? navigate({ to: '/vault/$itemId', params: { itemId: item.id }, replace: true })
        : navigate({ to: '/vault', replace: true }));
  };

  // A contact is one person's own statement: it stays in the account's own vault. A passkey is
  // made by a website, so nothing is saved from its page and there is nowhere to pick.
  const picksWhere = kind !== 'contact' && kind !== 'passkey';
  // What replaces a deleted item goes where that one was, when this person may still write there.
  const target = gone
    ? collections.data?.find((c) => c.collectionId === baseItem?.collectionId)
    : picksWhere
      ? collections.data?.find((c) => `${c.spaceId}/${c.collectionId}` === where)
      : undefined;
  const owner = target ? `space:${target.spaceId}` : `user:${session.getState().userId ?? ''}`;
  const collectionId = target?.collectionId;
  const heldIn = item?.collectionId
    ? collections.data?.find((c) => c.collectionId === item.collectionId)
    : undefined;
  // A copy keeps what the original held that this page doesn't show, such as keys another app wrote.
  const seed = source ? copySeed(source) : undefined;
  const incoming = item ? incomingLinks(item.id, env.items) : [];

  function reloadLatest() {
    if (!item) return;
    setBaseItem(item);
    setSavedItem(undefined);
    setUploaded([]);
    setStaleConflict(false);
    setError(undefined);
    const refreshedIncoming = incomingLinks(item.id, env.items);
    opened.current = {
      links: [...new Set([...formLinks(item.data), ...refreshedIncoming])].sort(),
      files: serverFileIds(item.data),
    };
    setFormKey((k) => k + 1);
  }

  function acknowledgeOverwrite() {
    if (!item) return;
    setBaseItem(item);
    setSavedItem(undefined);
    setStaleConflict(false);
    setError(undefined);
  }

  async function submit(result: FormResult) {
    formId.current ??= globalThis.crypto.randomUUID();
    if (busyRef.current) return;
    busyRef.current = true;
    setPending(true);
    setError(undefined);
    setLinkFailures([]);
    try {
      // Once deleted elsewhere, only an item an earlier try made here is updated.
      const writes = gone ? (savedItem && savedItem.id !== itemId ? savedItem : undefined) : existing;
      const twin = await twinOf(
        { kind, fields: result.fields, owner: writes?.owner ?? owner, before: writes, selfId: gone ? itemId : formId.current },
        env.items,
      );
      const message = TWIN_MESSAGES[kind];
      if (twin && message) {
        setError({ id: message, values: { name: itemName(twin) } });
        return;
      }
      const outcome = await saveWithExtras(
        {
          save: (input) => save.mutateAsync(input),
          lookup: (id) => vaultStore.items.get(id),
          files: itemFiles,
          removeItem: (made) => remove.mutateAsync(made),
          refresh: readBack,
        },
        {
          existing: writes,
          kind,
          owner,
          collectionId,
          result:
            gone && baseItem
              ? asNewItem(result, baseItem, writes)
              : writes
                ? result
                : { ...result, fields: copyFields(seed, result.fields) },
          linksBefore: gone ? [] : (opened.current?.links ?? []),
          filesBefore: gone ? [] : (opened.current?.files ?? []),
          uploaded,
          id: formId.current,
        },
      );
      if (outcome.linkFailures.length > 0) {
        // Saved; the link could not be written on these. Save again tries them again.
        setSavedItem(outcome.item);
        setUploaded([]);
        setLinkFailures(outcome.linkFailures);
        return;
      }
      // The form is replaced by the item, so Back after Save doesn't reopen the form.
      if (stillHere()) void navigate({ to: '/vault/$itemId', params: { itemId: outcome.item.id }, replace: true });
    } catch (caught) {
      if (caught instanceof UploadError) {
        setSavedItem(caught.saved);
        setUploaded(caught.uploaded);
        // Rolled back: its id is spent.
        if (!caught.saved) formId.current = undefined;
        if (isApiError(caught.reason, 'stale-revision')) setStaleConflict(true);
        setError(describeError(caught.reason));
      } else {
        if (isApiError(caught, 'stale-revision')) setStaleConflict(true);
        setError(describeError(caught));
      }
    } finally {
      busyRef.current = false;
      setPending(false);
    }
  }

  return (
    <>
      <nav className="crumbs" aria-label={t('item.breadcrumb')}>
        <Link to="/vault">{t('nav.all')}</Link>
        <span aria-hidden="true">/</span>
        <span aria-current="page">{editing ? t('newItem.edit') : t('newItem.crumb')}</span>
      </nav>
      <div>
        <h1 className="page-title">{editing ? t('newItem.editTitle') : t(TITLES[kind])}</h1>
        <p className="lede">{t('newItem.lede')}</p>
      </div>

      {editing || copyOf !== undefined ? null : (
        <div className="chips" role="group" aria-label={t('newItem.kind')}>
          {KIND_ORDER.map((option) => (
            <button
              key={option}
              type="button"
              className="chip"
              aria-pressed={kind === option}
              onClick={() => {
                // Another kind is another form: what an earlier try saved stays saved.
                setSavedItem(undefined);
                setUploaded([]);
                setError(undefined);
                setLinkFailures([]);
                void navigate({ to: '/vault/new', search: { kind: option }, replace: true });
              }}
            >
              {t(kindLabel(option))}
            </button>
          ))}
        </div>
      )}

      {editing && item?.collectionId ? (
        <p className="hint">
          {heldIn
            ? t('newItem.where.in', { collection: `${heldIn.spaceName}: ${heldIn.collectionName}` })
            : t('newItem.where.inSpace')}
        </p>
      ) : null}
      {!editing && picksWhere && collections.data && collections.data.length > 0 ? (
        <div className="field form-wide">
          <label htmlFor="item-where">{t('newItem.where')}</label>
          <select id="item-where" value={where} onChange={(event) => setWhere(event.target.value)}>
            <option value="">{t('newItem.where.vault')}</option>
            {collections.data.map((c) => (
              <option key={`${c.spaceId}/${c.collectionId}`} value={`${c.spaceId}/${c.collectionId}`}>
                {t('newItem.where.collection', { space: c.spaceName, collection: c.collectionName })}
              </option>
            ))}
          </select>
        </div>
      ) : null}

      {gone ? (
        <Notice tone="warn" live>
          <p>{t('newItem.deleted')}</p>
        </Notice>
      ) : null}

      {hasConflict ? (
        <Notice tone="warn" live>
          <p>{t('newItem.conflict')}</p>
          {item ? (
            <div className="actions">
              <Button size="small" onPress={reloadLatest}>
                {t('newItem.conflict.reload')}
              </Button>
              {remoteChanged ? (
                <Button size="small" onPress={acknowledgeOverwrite}>
                  {t('newItem.conflict.overwrite')}
                </Button>
              ) : null}
            </div>
          ) : null}
        </Notice>
      ) : null}

      {linkFailures.length > 0 ? (
        <Notice tone="warn" live>
          <p>{t('itemForm.links.failed', { names: linkFailures.join(', ') })}</p>
        </Notice>
      ) : null}

      <FormEnvContext.Provider value={env}>
        <KindForm
          key={formKey}
          kind={kind}
          item={editing ? existing : item}
          existing={existing}
          seed={seed}
          incoming={incoming}
          submitLabel={t('action.save')}
          pending={pending}
          error={error}
          onCancel={cancel}
          onSubmit={(result) => void submit(result)}
        />
      </FormEnvContext.Provider>
    </>
  );
}
