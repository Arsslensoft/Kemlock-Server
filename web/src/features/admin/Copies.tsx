// Which servers hold a copy of a vault whose home is this one: chosen while pairing, and here at any
// time after.
import { useState } from 'react';
import type { FedVault, Peer, ShareableVault } from '@/api/admin';
import { useT } from '@/i18n';
import { AppDialog } from '@/ui/AppDialog';
import { Button } from '@/ui/Button';
import { bytes } from './format';
import { vaultName } from './vaultName';
import { CheckBox, SelectBox } from './ui';

export function CopiesDialog({
  vault,
  shareable,
  peers,
  onSave,
  onClose,
}: {
  /** The vault to change, or `null` to choose one of `shareable`. */
  vault: FedVault | null;
  shareable: ShareableVault[] | undefined;
  peers: Peer[];
  /** The servers in the order apps turn to them; none at all makes the vault local again. */
  onSave: (owner: string, replicas: string[]) => void;
  onClose: () => void;
}) {
  const t = useT();
  const was = vault?.replicas ?? [];
  const [owner, setOwner] = useState(vault?.id ?? '');
  const [chosen, setChosen] = useState<string[]>(was);
  // A server this one no longer trusts gets nothing new; one that has a copy can always be taken off.
  const servers = peers.filter(
    (peer) => was.includes(peer.serverId) || (peer.state !== 'revoked' && peer.state !== 'contested'),
  );
  // A server taken off has its copy deleted, whether or not others are left.
  const removed = was.filter((id) => !chosen.includes(id));
  const stops = removed.length > 0;
  const removedNames = removed.map((id) => peers.find((peer) => peer.serverId === id)?.name ?? id).join(', ');
  const name = vault ? vaultName(vault, t) : '';
  const nothingLeft = vault === null && shareable?.length === 0;
  return (
    <AppDialog
      isOpen
      onOpenChange={(open) => {
        if (!open) onClose();
      }}
      title={vault ? t('admin.fed.copies.title', { name }) : t('admin.fed.copies.titleNew')}
      footer={
        <>
          <Button onPress={onClose}>{t('action.cancel')}</Button>
          <Button
            variant={stops ? 'danger' : 'primary'}
            isDisabled={owner === '' || (chosen.length === 0 && !stops) || chosen.join() === was.join()}
            onPress={() => onSave(owner, chosen)}
          >
            {t(stops ? 'admin.fed.copies.stop' : 'admin.fed.copies.save')}
          </Button>
        </>
      }
    >
      <p className="muted">{t(nothingLeft ? 'admin.fed.copies.nothingLeft' : 'admin.fed.copies.body')}</p>
      {vault === null && !nothingLeft ? (
        <SelectBox
          label={t('admin.fed.col.vault')}
          value={owner}
          onChange={setOwner}
          options={[
            { value: '', label: t('admin.fed.copies.pick') },
            ...(shareable ?? []).map((v) => ({
              value: v.id,
              label: `${vaultName(v, t)} · ${
                v.kind === 'personal' ? t('admin.fed.personal') : t('admin.fed.space', { members: v.members ?? 0 })
              } · ${bytes(v.sizeBytes)}`,
            })),
          ]}
        />
      ) : null}
      {nothingLeft ? null : (
        <div className="stack" role="group" aria-labelledby="h-copies">
          <h3 id="h-copies" className="group-title">
            {t('admin.fed.copies.servers')}
          </h3>
          {servers.map((peer) => {
            const place = chosen.indexOf(peer.serverId);
            return (
              <CheckBox
                key={peer.serverId}
                label={place >= 0 && chosen.length > 1 ? `${place + 1}. ${peer.name}` : peer.name}
                hint={peer.address}
                checked={place >= 0}
                onChange={(on) =>
                  setChosen((list) => (on ? [...list, peer.serverId] : list.filter((id) => id !== peer.serverId)))
                }
              />
            );
          })}
        </div>
      )}
      {vault === null && chosen.length > 0 && shareable?.some((v) => v.id === owner && v.kind !== 'personal') ? (
        <p className="hint">{t('admin.pair.shareSpace')}</p>
      ) : null}
      {stops ? <p role="status">{t('admin.fed.copies.stopBody', { servers: removedNames })}</p> : null}
    </AppDialog>
  );
}
