// One item, read-only. Edit is the only main button; everything else (websites and rules, move to a
// space, make a copy, what the server holds, move to Trash) is in the `⋯` menu. A round lock beside
// the title carries the end-to-end encryption note, and the record the server keeps opens in a
// dialog. The first card ends with the item's custom fields; linked items are their own card.
//
// What the page offers follows the item and the person: one in the Trash or one that can't be read
// has little, and one the person may only read (a collection they can view) has no Edit, Move or Trash.
import { Link, getRouteApi, useNavigate } from '@tanstack/react-router';
import { useCallback, useState } from 'react';
import { useT } from '@/i18n';
import { ErrorText } from '@/ui/ErrorText';
import { Button, IconButton, buttonClass } from '@/ui/Button';
import { CopyButton } from '@/ui/CopyButton';
import { Icon } from '@/ui/Icon';
import { LockBadge } from '@/ui/LockBadge';
import { Notice } from '@/ui/Notice';
import { isHomeOnly } from '@/api/spaceReports';
import { canManageCollection } from '@/features/reports/spaceAccess';
import { useAskChangePassword, useSpaceAccess, useSpaceRequests } from '@/features/reports/useSpaceRequests';
import '@/styles/item.css';
import { useBackToList } from './backNav';
import { readCustomFields, resolveAdminFields } from './customFields';
import { CustomFieldRows } from './details/CustomFieldRows';
import { AttachmentsCard } from './details/FileDetails';
import { KindDetails } from './details/KindDetails';
import type { AttachedFile } from './details/files';
import { downloadFile } from './details/fileDownload';
import { otpParamsOf } from './details/otp';
import { itemFiles, useAdminFields, useCanWrite, useHidesSecrets, useVault, useVaultActions, useVaultItem } from './hooks';
import { siteInfoOf } from './itemLinks';
import { itemNote, tagsOf } from './members';
import { ItemMenu, type ItemAction } from './ItemMenu';
import { LinkedItems } from './LinkedItems';
import { MoveDialog } from './MoveDialog';
import { passkeySite } from './move';
import { ServerHolds } from './ServerHolds';
import { canCopy } from './copyDraft';
import { hasSecrets } from './secrets';
import { hostOfUrl, isEditable, isWebUrl, kindLabel, tileLetter, timeAgo, mediumDate } from './kinds';
import { isTrashed, itemName, loginOf, noteOf, spaceOf } from './vault';
import { readWebsites } from './websites';

const route = getRouteApi('/_vault/vault/$itemId');

function PasswordRow({ password }: { password: string }) {
  const t = useT();
  const [shown, setShown] = useState(false);
  return (
    <div className="row">
      <div className="grow">
        <div className="lbl">{t('item.password')}</div>
        <div className="mono">{shown ? password : '••••••••••••••••••••'}</div>
      </div>
      <IconButton
        aria-label={shown ? t('item.hidePassword') : t('item.showPassword')}
        onPress={() => setShown((value) => !value)}
      >
        <Icon name={shown ? 'eyeOff' : 'eye'} />
      </IconButton>
      <CopyButton value={password} secret label={t('item.copyPassword')} />
    </div>
  );
}

export default function Item() {
  const t = useT();
  const backToList = useBackToList();
  const navigate = useNavigate();
  const { itemId } = route.useParams();
  const { item, isLoading } = useVaultItem(itemId);
  const { all } = useVault();
  const canWrite = useCanWrite();
  const hidesSecrets = useHidesSecrets();
  const adminFields = useAdminFields();
  const { trash, restore, link, save } = useVaultActions();
  const [dialog, setDialog] = useState<'server' | 'move' | null>(null);
  const failure = trash.error ?? restore.error ?? save?.error;
  // The change-password request on a login of a space: the editors see a banner while it stands, and a
  // manager (who may ask) can ask when there is none.
  const space = item ? spaceOf(item.owner) : null;
  const requests = useSpaceRequests(item?.kind === 'login' ? space : null);
  const access = useSpaceAccess(item?.kind === 'login' ? space : null);
  const ask = useAskChangePassword(space);
  const request = item ? requests.byItem.get(item.id.toLowerCase()) : undefined;
  // On a replica of a replicated space the requests are kept at the home server: nothing to read or ask.
  const homeOnly = requests.homeOnly === true || (ask.isError && isHomeOnly(ask.error));
  const managed = space !== null && access.data !== undefined && canManageCollection(access.data.view, access.data.view.groups, item?.collectionId);
  const download = useCallback((file: AttachedFile) => downloadFile(itemFiles, itemId, file), [itemId]);

  if (isLoading) {
    return (
      <p className="empty" role="status">
        {t('main.loading')}
      </p>
    );
  }
  if (!item) {
    return (
      <div className="empty">
        <h1 className="page-title">{t('item.missing.title')}</h1>
        <p>{t('item.missing.body')}</p>
        <Link to="/vault" className={buttonClass({ variant: 'primary' })}>
          {t('nav.all')}
        </Link>
      </div>
    );
  }

  const name = itemName(item);
  const trashed = isTrashed(item);
  // Its space hides its password and hidden fields from this person: they are neither shown nor copied.
  const hidden = hidesSecrets(item);
  const login = item.kind === 'login' ? loginOf(item) : undefined;
  const notes = item.kind === 'note' ? noteOf(item) : itemNote(item.kind, item.data);
  const ageText = timeAgo(item.data?.updatedAt);
  const tags = tagsOf(item.data);
  // The admin's fields show under the name and type the admin has for them now.
  const custom = resolveAdminFields(readCustomFields(item.data), adminFields);
  const customRows = custom.length > 0 ? <CustomFieldRows fields={custom} hideSecrets={hidden} /> : null;
  // A login's websites, wherever its body keeps them (`uris`, `websites` or `urls`).
  const websites = login ? readWebsites(item.data).map((rule) => rule.uri).filter((uri) => uri !== '') : [];
  // An MFA code or backup codes show their own websites, or their linked login's, read-only.
  const sites = item.kind === 'otp' || item.kind === 'backup-codes' ? siteInfoOf(item, all) : undefined;
  const readable = item.data !== null;
  const writable = canWrite(item);
  // Changing an item takes an item that can be read, is not in the Trash and that this person may write.
  const canChange = readable && writable && !trashed;
  // A counter code stays the same until its counter moves, which is a change to the item.
  const otp = item.kind === 'otp' && canChange ? otpParamsOf(item.data) : undefined;
  const nextCode =
    otp?.type === 'hotp'
      ? {
          pending: save.isPending,
          run: () => save.mutate({ existing: item, kind: item.kind, owner: item.owner, fields: { counter: otp.counter + 1 } }),
        }
      : undefined;

  function onAction(action: ItemAction) {
    if (!item) return;
    switch (action) {
      case 'websites':
        void navigate({ to: '/vault/$itemId/websites', params: { itemId: item.id } });
        break;
      case 'copy':
        if (isEditable(item.kind)) void navigate({ to: '/vault/new', search: { kind: item.kind, copyOf: item.id } });
        break;
      case 'move':
        setDialog('move');
        break;
      case 'server':
        setDialog('server');
        break;
      case 'ask':
        if (!ask.isPending) ask.mutate(item.id);
        break;
      case 'trash':
        if (!trash.isPending) trash.mutate(item, { onSuccess: backToList });
        break;
    }
  }

  return (
    <>
      <nav className="crumbs" aria-label={t('item.breadcrumb')}>
        <Link
          to="/vault"
          onClick={(event) => {
            if (event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
            event.preventDefault();
            backToList();
          }}
        >
          {t('nav.all')}
        </Link>
        <span aria-hidden="true">/</span>
        <Link to="/vault" search={{ kind: item.kind }}>
          {t(kindLabel(item.kind))}
        </Link>
        <span aria-hidden="true">/</span>
        <span aria-current="page">{name}</span>
      </nav>

      <div className="page-head">
        <span className="tile big" aria-hidden="true">
          {tileLetter(name)}
        </span>
        <div className="head-title">
          <div className="title-row">
            <h1 className="page-title">{name}</h1>
            {item.unsignedKey ? null : <LockBadge />}
          </div>
          <p className="lede">
            {t('item.meta', { kind: t(kindLabel(item.kind)), revision: item.revision })}
            {ageText ? ` · ${ageText}` : ''}
          </p>
        </div>
        <div className="item-actions">
          {trashed ? (
            writable ? (
              <Button variant="primary" isDisabled={restore.isPending} onPress={() => restore.mutate(item)}>
                <Icon name="restore" />
                {t('action.restore')}
              </Button>
            ) : null
          ) : canChange && isEditable(item.kind) ? (
            <Link to="/vault/$itemId/edit" params={{ itemId: item.id }} className={buttonClass({ variant: 'primary' })}>
              <Icon name="edit" />
              {t('action.edit')}
            </Link>
          ) : null}
          <ItemMenu
            name={name}
            trashing={trash.isPending}
            entries={{
              websites: item.kind === 'login' && canChange,
              move: canChange,
              // A person who may only read an item can copy it; an item in the Trash is restored first.
              copy: !trashed && canCopy(item) && isEditable(item.kind) && !(hidden && hasSecrets(item)),
              ask: login !== undefined && managed && !trashed && request === undefined && !homeOnly,
              trash: canChange,
            }}
            onAction={onAction}
          />
        </div>
      </div>

      {trashed ? (
        <Notice tone="warn">
          <p>{t('item.inTrash')}</p>
        </Notice>
      ) : null}
      {item.kind === 'passkey' && space !== null && !trashed ? (
        <Notice>
          <p>{t('item.passkey.shared', { site: passkeySite(item) })}</p>
        </Notice>
      ) : null}
      {request !== undefined && login !== undefined && !trashed && (writable || managed) ? (
        <Notice tone="warn" live>
          <b>{t('reports.ask.banner.title')}</b>
          <p>{t('reports.ask.banner.body')}</p>
          <p>{t('reports.ask.banner.since', { date: mediumDate(new Date(request.requestedAt * 1000)) })}</p>
        </Notice>
      ) : null}
      {homeOnly && login !== undefined && managed && !trashed ? (
        <Notice>
          <p>{t('reports.space.homeOnly')}</p>
        </Notice>
      ) : null}
      {ask.isError && !homeOnly ? (
        <Notice tone="error" live>
          <p>{t('reports.ask.failed')}</p>
        </Notice>
      ) : null}
      {failure ? (
        <Notice tone="error" live>
          <p>
            <ErrorText error={failure} />
          </p>
        </Notice>
      ) : null}
      {item.data === null ? (
        <Notice tone="warn">
          <p>{t(space ? 'item.unreadableSpace' : 'item.unreadable')}</p>
        </Notice>
      ) : null}
      {item.unsignedKey ? (
        <Notice tone="warn">
          <b>{t('item.unsignedKey.title')}</b>
          <p>{t('item.unsignedKey.body')}</p>
        </Notice>
      ) : null}
      {item.held ? (
        <Notice tone="warn">
          <b>{t('item.held.title')}</b>
          <p>{t('item.held.body')}</p>
        </Notice>
      ) : null}
      {item.readOnlyKey ? (
        <Notice tone="warn">
          <b>{t(item.readOnlyKey === 'former' ? 'item.formerKey.title' : 'item.untrustedKey.title')}</b>
          <p>{t(item.readOnlyKey === 'former' ? 'item.formerKey.body' : 'item.untrustedKey.body')}</p>
        </Notice>
      ) : null}
      {readable && !writable && !trashed ? (
        <Notice>
          <p>{t(hidden && hasSecrets(item) ? 'detail.readOnlyHidden' : 'detail.readOnly')}</p>
        </Notice>
      ) : null}

      {/* Of an item that can't be read there is nothing to show: empty cards would say it holds nothing. */}
      {login && readable ? (
        <section className="card" aria-labelledby="h-signin">
          <div className="card-head">
            <h2 id="h-signin">{t('item.signIn')}</h2>
          </div>
          <div className="row">
            <div className="grow">
              <div className="lbl">{t('item.username')}</div>
              <div>{login.username || '—'}</div>
            </div>
            {login.username ? <CopyButton value={login.username} label={t('item.copyUsername')} /> : null}
          </div>
          {login.password && hidden ? (
            <div className="row">
              <div className="grow">
                <div className="lbl">{t('item.password')}</div>
                <div className="muted">{t('item.passwordHidden')}</div>
              </div>
            </div>
          ) : login.password ? (
            <PasswordRow password={login.password} />
          ) : null}
          {websites.length > 0 ? (
            <div className="row">
              <div className="grow">
                <div className="lbl">{t('item.website')}</div>
                {websites.map((url) => (
                  <div key={url}>
                    {isWebUrl(url) ? (
                      <a href={url} target="_blank" rel="noreferrer noopener">
                        {hostOfUrl(url)}
                      </a>
                    ) : (
                      <span className="mono">{url}</span>
                    )}
                  </div>
                ))}
              </div>
            </div>
          ) : null}
          {customRows}
        </section>
      ) : null}

      {readable && item.kind !== 'login' && item.kind !== 'note' ? (
        <KindDetails item={item} extra={customRows} download={download} sites={sites} nextCode={nextCode} />
      ) : null}

      {item.kind === 'note' && (notes || custom.length > 0) ? (
        <section className="card" aria-labelledby="h-text">
          <div className="card-head">
            <h2 id="h-text">{t('item.text')}</h2>
          </div>
          <div className="row">
            <p className="grow pre-wrap">{notes}</p>
          </div>
          {customRows}
        </section>
      ) : null}
      {readable && item.kind === 'note' ? <AttachmentsCard data={item.data} download={download} /> : null}

      {item.kind !== 'note' && notes ? (
        <section className="card" aria-labelledby="h-notes">
          <div className="card-head">
            <h2 id="h-notes">{t('item.notes')}</h2>
          </div>
          <div className="row">
            <p className="grow pre-wrap">{notes}</p>
          </div>
        </section>
      ) : null}

      {tags.length > 0 ? (
        <section className="card" aria-labelledby="h-tags">
          <div className="card-head">
            <h2 id="h-tags">{t('item.tags')}</h2>
          </div>
          <div className="row">
            <p className="grow wrap">{tags.join(', ')}</p>
          </div>
        </section>
      ) : null}

      {readable ? (
        <LinkedItems
          item={item}
          all={all}
          canWrite={canWrite}
          readOnly={!canChange}
          onLink={async (other) => {
            await link.mutateAsync({ a: item, b: other, linked: true });
          }}
          onUnlink={async (other) => {
            await link.mutateAsync({ a: item, b: other, linked: false });
          }}
        />
      ) : null}

      {dialog === 'server' ? <ServerHolds item={item} name={name} onClose={() => setDialog(null)} /> : null}
      {dialog === 'move' ? <MoveDialog item={item} name={name} onClose={() => setDialog(null)} /> : null}
    </>
  );
}
