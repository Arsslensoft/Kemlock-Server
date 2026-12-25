// The grantor's vault as their emergency contact reads it: a list and one item's page, with no way
// to change anything. It lives in this component's state alone, so closing it, locking or signing
// out (which leave the page) forgets it.
import { useCallback, useEffect, useState } from 'react';
import type { EmergencyApi } from '@/api/emergency';
import { useT } from '@/i18n';
import { Button } from '@/ui/Button';
import { Notice } from '@/ui/Notice';
import { CustomFieldRows } from '@/features/vault/details/CustomFieldRows';
import { AttachmentsCard } from '@/features/vault/details/FileDetails';
import { KindDetails } from '@/features/vault/details/KindDetails';
import { downloadFile } from '@/features/vault/details/fileDownload';
import type { AttachedFile } from '@/features/vault/details/files';
import { Card, Row, SecretRow } from '@/features/vault/details/rows';
import { readCustomFields } from '@/features/vault/customFields';
import { kindLabel } from '@/features/vault/kinds';
import { itemNote, tagsOf } from '@/features/vault/members';
import { type VaultItem, isTrashed, itemName, loginOf, noteOf } from '@/features/vault/vault';
import { readWebsites } from '@/features/vault/websites';
import { type EmergencyVaultCrypto, type GrantorVault, type ReleasedGrant, readGrantorVault } from './emergencyVault';

export interface EmergencyVaultProps {
  grant: ReleasedGrant;
  api: Pick<EmergencyApi, 'items' | 'file'>;
  crypto: EmergencyVaultCrypto;
  onClose: () => void;
}

function EmergencyItem({ item, download }: { item: VaultItem; download: (file: AttachedFile) => Promise<void> }) {
  const t = useT();
  const login = item.kind === 'login' ? loginOf(item) : undefined;
  const custom = readCustomFields(item.data);
  const customRows = custom.length > 0 ? <CustomFieldRows fields={custom} /> : null;
  const notes = item.kind === 'note' ? noteOf(item) : itemNote(item.kind, item.data);
  const websites = login ? readWebsites(item.data).map((rule) => rule.uri).filter((uri) => uri !== '') : [];
  const tags = tagsOf(item.data);
  return (
    <>
      {isTrashed(item) ? (
        <Notice tone="warn">
          <p>{t('emergency.view.trashedItem')}</p>
        </Notice>
      ) : null}
      {login ? (
        <Card id="h-em-signin" title={t('item.signIn')} custom={false}>
          {login.username ? (
            <Row label={t('item.username')} copy={login.username} copyLabel={t('item.copyUsername')}>
              <div className="wrap">{login.username}</div>
            </Row>
          ) : null}
          {login.password ? <SecretRow label={t('item.password')} value={login.password} /> : null}
          {websites.length > 0 ? (
            <Row label={t('item.website')}>
              {websites.map((url) => (
                <div key={url} className="wrap">
                  {url}
                </div>
              ))}
            </Row>
          ) : null}
          {customRows}
        </Card>
      ) : item.kind === 'note' ? (
        <Card id="h-em-text" title={t('item.text')} custom={false}>
          <div className="row">
            <p className="grow pre-wrap">{notes}</p>
          </div>
          {customRows}
        </Card>
      ) : (
        <KindDetails item={item} extra={customRows} download={download} />
      )}
      {item.kind === 'note' ? <AttachmentsCard data={item.data} download={download} /> : null}
      {item.kind !== 'note' && notes ? (
        <Card id="h-em-notes" title={t('item.notes')} custom={false}>
          <div className="row">
            <p className="grow pre-wrap">{notes}</p>
          </div>
        </Card>
      ) : null}
      {tags.length > 0 ? (
        <Card id="h-em-tags" title={t('item.tags')} custom={false}>
          <div className="row">
            <p className="grow wrap">{tags.join(', ')}</p>
          </div>
        </Card>
      ) : null}
    </>
  );
}

export function EmergencyVault({ grant, api, crypto, onClose }: EmergencyVaultProps) {
  const t = useT();
  const { grantId, grantorId, sealedKey } = grant;
  const [vault, setVault] = useState<GrantorVault | 'loading' | 'failed'>('loading');
  const [openId, setOpenId] = useState<string | null>(null);

  useEffect(() => {
    let closed = false;
    setVault('loading');
    readGrantorVault({ api, crypto }, { grantId, grantorId, sealedKey }, () => closed).then(
      (read) => {
        if (!closed && read) setVault(read);
      },
      () => {
        if (!closed) setVault('failed');
      },
    );
    return () => {
      closed = true;
    };
  }, [api, crypto, grantId, grantorId, sealedKey]);

  const download = useCallback(
    (file: AttachedFile) => downloadFile({ download: (_item, fileId) => api.file(grantId, fileId) }, '', file),
    [api, grantId],
  );

  const open = typeof vault === 'object' ? vault.items.find((item) => item.id === openId) : undefined;

  return (
    <div className="em-vault">
      <div className="actions">
        {open ? <Button onPress={() => setOpenId(null)}>{t('emergency.view.back')}</Button> : null}
        <Button onPress={onClose}>{t('emergency.view.close')}</Button>
      </div>
      {vault === 'loading' ? (
        <p className="empty" role="status">
          {t('emergency.view.loading')}
        </p>
      ) : vault === 'failed' ? (
        <Notice tone="error" live>
          <p>{t('emergency.view.failed')}</p>
        </Notice>
      ) : open ? (
        <>
          <h3 className="lbl">{itemName(open)}</h3>
          <EmergencyItem key={open.id} item={open} download={download} />
        </>
      ) : (
        <>
          {vault.unreadable > 0 ? (
            <Notice tone="warn">
              <p>{t('emergency.view.unreadable', { n: vault.unreadable })}</p>
            </Notice>
          ) : null}
          {vault.items.length === 0 ? (
            <p className="empty">{t('emergency.view.empty')}</p>
          ) : (
            // What they threw away comes last, and says so.
            [...vault.items]
              .sort((a, b) => Number(isTrashed(a)) - Number(isTrashed(b)) || itemName(a).localeCompare(itemName(b)))
              .map((item) => (
                <div className="row" key={item.id}>
                  <div className="grow">
                    <div className="wrap">{itemName(item)}</div>
                    <div className="hint">{t(kindLabel(item.kind))}</div>
                  </div>
                  {isTrashed(item) ? <span className="tag warn">{t('emergency.view.inTrash')}</span> : null}
                  <Button
                    size="small"
                    aria-label={t('emergency.view.openNamed', { name: itemName(item) })}
                    onPress={() => setOpenId(item.id)}
                  >
                    {t('emergency.view.open')}
                  </Button>
                </div>
              ))
          )}
        </>
      )}
    </div>
  );
}
