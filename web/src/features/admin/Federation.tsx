import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Fragment, useState } from 'react';
import { type AddressChange, type FedVault, type FederationOverview, type KeyRotation, type Peer, type PeerState, type ShareableVault, type UnpairLoss, type UnpairReport, isCopyFromAnotherServer, unpairWouldLose } from '@/api/admin';
import { type MessageId, useT } from '@/i18n';
import { Button } from '@/ui/Button';
import { ConfirmDialog } from '@/ui/ConfirmDialog';
import { Notice } from '@/ui/Notice';
import { readEvery } from '../../app/readEvery';
import { admin } from './client';
import { runBy } from './runBy';
import { vaultName } from './vaultName';
import { CopiesDialog } from './Copies';
import { clock, dateTime, bytes, relative, shortId, span } from './format';
import { type LabelsOf, KeyBadge } from './keys';
import { type AdminNav, useAdminNav } from './nav';
import { useReauth } from './reauth';
import { CheckBox, ErrorNotice, LoadFailed, Loading, PageHead, Toggle } from './ui';

// `unpaired`: a vault names a server this one is not paired with.
const STATE: Record<PeerState | 'unpaired', MessageId> = {
  online: 'admin.fed.state.online',
  degraded: 'admin.fed.state.degraded',
  offline: 'admin.fed.state.offline',
  'catching-up': 'admin.fed.state.catchingUp',
  revoked: 'admin.fed.state.revoked',
  contested: 'admin.fed.state.contested',
  refused: 'admin.fed.state.refused',
  unpaired: 'admin.fed.state.unpaired',
};

/** The promotions held for a vault: every one the server lists, or the one older servers show. */
function held(vault: FedVault) {
  if (vault.heldPromotions && vault.heldPromotions.length > 0) return vault.heldPromotions;
  return vault.heldDemotion ? [vault.heldDemotion] : [];
}

/** Whether a held promotion is a second home. Older servers only name the one at the vault's epoch. */
function isSplit(vault: FedVault, promotion: { epoch: number; split?: boolean }) {
  return promotion.split ?? promotion.epoch === vault.epoch;
}

/** The held promotions that can be accepted: all but a second home. */
function acceptable(vault: FedVault) {
  return held(vault).filter((promotion) => !isSplit(vault, promotion));
}

/** An offer that waits: who asks, and for a vault held here, which servers it adds and removes. */
function Offer({
  vault,
  changes,
  nameOf,
  now,
}: {
  vault: FedVault;
  changes: { home: string | null; adds: string[]; removes: string[]; order: string[] | null } | null;
  nameOf: (id: string) => string;
  now: number | undefined;
}) {
  const t = useT();
  const request = vault.request;
  if (!request) return null;
  // A name can be any text a peer chose: the id beside it says which server is meant.
  const named = (ids: string[]) => ids.map((id) => `${nameOf(id)} (${shortId(id)})`).join(', ');
  return (
    <>
      <div>{t(changes ? 'admin.fed.asks.change' : 'admin.fed.asks')}</div>
      {changes?.home ? <div>{t('admin.fed.asks.home', { server: named([changes.home]) })}</div> : null}
      {changes && changes.adds.length > 0 ? <div>{t('admin.fed.asks.adds', { servers: named(changes.adds) })}</div> : null}
      {changes && changes.removes.length > 0 ? (
        <div>{t('admin.fed.asks.removes', { servers: named(changes.removes) })}</div>
      ) : null}
      {changes && !changes.home && changes.adds.length === 0 && changes.removes.length === 0 ? (
        <div>{changes.order ? t('admin.fed.asks.order', { servers: named(changes.order) }) : t('admin.fed.asks.same')}</div>
      ) : null}
      <div className="adm-cell-sub">
        {request.by} · {relative(request.at, now)}
      </div>
    </>
  );
}

/** A server's address and country, without the address where the name over it already says all of it. */
function ServerPlace({ server }: { server: { name: string; address: string; country?: string | null } }) {
  const address = server.address === `https://${server.name}` ? '' : server.address;
  if (!address && !server.country) return null;
  return (
    <div className="adm-cell-sub adm-break">
      {address ? <span className="mono">{address}</span> : null}
      {address && server.country ? ' · ' : ''}
      {server.country}
    </div>
  );
}

function stateTag(state: PeerState): string {
  return state === 'online'
    ? 'tag ok'
    : state === 'offline' || state === 'revoked' || state === 'contested'
      ? 'tag bad'
      : 'tag warn';
}

export interface FederationViewProps {
  overview: FederationOverview;
  onNavigate: (nav: AdminNav) => void;
  onSetLogs: (peer: Peer, send: boolean, pull: boolean) => void;
  onCheckKeys: () => void;
  onRunConsistency: () => void;
  onPromote: (vault: FedVault, homeIsDown: boolean) => void;
  onAccept: (vault: FedVault) => void;
  onDecline: (vault: FedVault) => void;
  /**
   * Accepts the promotion held for a vault: at the vault's home it hands the home to the server
   * that signed it, and at a replica it makes that server the home here.
   */
  onAcceptDemotion?: (vault: FedVault, newHomeId: string) => void;
  /** Drops the promotion held for a vault without applying it. */
  onRefuseDemotion?: (vault: FedVault, newHomeId: string) => void;
  /** The address changes that came with peers' key rotations and wait for the admin. */
  addressChanges?: AddressChange[] | undefined;
  /** Follows the peer to the addresses its rotation brought. */
  onApproveAddresses?: (change: AddressChange) => void;
  /** Keeps the addresses this server knew. */
  onRefuseAddresses?: (change: AddressChange) => void;
  /** Peer key rotations held for the admin: the new key's fingerprint, to compare before accepting. */
  rotations?: KeyRotation[] | undefined;
  /** Pins the held key of the peer (the one with this fingerprint). */
  onAcceptRotation?: (rotation: KeyRotation) => void;
  /** Drops the held key without pinning it. */
  onRefuseRotation?: (rotation: KeyRotation) => void;
  /** The vault whose plain accept was refused because the account is a copy from another server. */
  rehomeFor?: string | undefined;
  /** Accepts the offer and takes over as the vault's home. */
  onAcceptRehome?: (vault: FedVault) => void;
  /** Trusts a contested peer again. */
  onClearContest?: (peer: Peer) => void;
  /** Ends the pairing with a peer, asking it to delete when it is still trusted. */
  onUnpair?: (peer: Peer) => void;
  /** An unpairing that was refused: it would lose what only the other server holds. */
  wouldLose?: (UnpairLoss & { peer: Peer }) | undefined;
  onUnpairAnyway?: (peer: Peer) => void;
  onKeepPairing?: () => void;
  /** What the last unpairing did. */
  unpaired?: { name: string; report: UnpairReport };
  /** The vaults homed here that no other server holds yet. */
  shareable?: ShareableVault[] | undefined;
  /** Sets which servers copy a vault, in the order apps turn to them; none makes it local again. */
  onSetCopies?: (owner: string, replicas: string[]) => void;
  labelsOf?: LabelsOf;
  busy?: boolean;
  error?: unknown;
  now?: number;
}

export function FederationView({
  overview,
  onNavigate,
  onSetLogs,
  onCheckKeys,
  onRunConsistency,
  onPromote,
  onAccept,
  onDecline,
  onAcceptDemotion,
  onRefuseDemotion,
  addressChanges,
  onApproveAddresses,
  onRefuseAddresses,
  rotations,
  onAcceptRotation,
  onRefuseRotation,
  rehomeFor,
  onAcceptRehome,
  onClearContest,
  onUnpair,
  wouldLose,
  onUnpairAnyway,
  onKeepPairing,
  unpaired,
  shareable,
  onSetCopies,
  labelsOf,
  busy,
  error,
  now,
}: FederationViewProps) {
  const t = useT();
  const { self, peers, vaults, consistency } = overview;
  const [promoting, setPromoting] = useState<string | null>(null);
  const [down, setDown] = useState(false);
  // The contested peer whose Unpair was pressed, until the dialog is answered.
  const [unpairing, setUnpairing] = useState<Peer | null>(null);
  // The vault whose copies are being chosen, or "new" for one no other server holds yet.
  const [copying, setCopying] = useState<FedVault | 'new' | null>(null);
  const ended = overview.ended ?? [];
  const nameOf = (id: string) =>
    id === self.serverId
      ? self.name
      : (peers.find((p) => p.serverId === id)?.name ?? ended.find((e) => e.peerId === id)?.name ?? id.slice(0, 8));
  /** A vault as the table below names it. */
  const nameOfVault = (id: string) => {
    const vault = vaults.find((v) => v.id === id);
    return vaultName(vault ?? { id, kind: id.startsWith('space:') ? 'space' : 'personal' }, t);
  };
  const stateOf = (id: string): PeerState | 'unpaired' =>
    id === self.serverId ? self.state : (peers.find((p) => p.serverId === id)?.state ?? 'unpaired');
  /** What accepting an offer for a vault already held changes: the admin accepts these by name. */
  const changesOf = (vault: FedVault) => {
    const terms = vault.request?.newVault ? undefined : vault.request?.terms;
    if (!terms) return null;
    const others = (ids: string[]) => ids.filter((id) => id !== self.serverId);
    const adds = others(terms.replicas).filter((id) => !vault.replicas.includes(id));
    const removes = others(vault.replicas).filter((id) => !terms.replicas.includes(id));
    const order = terms.replicas.join() === vault.replicas.join() ? null : terms.replicas;
    return { home: terms.home === vault.homeId ? null : terms.home, adds, removes, order };
  };
  // The server that showed the code never had the other one's address typed in: when it is on a
  // private network it waits here for the admin, and until then the other server can't be called.
  const firstCall = (change: AddressChange) =>
    change.addresses.length === 1 && peers.some((p) => p.serverId === change.peerId && p.address === change.addresses[0]);
  const toAllow = (addressChanges ?? []).filter(firstCall);
  const moved = (addressChanges ?? []).filter((change) => !firstCall(change));
  const waits = (peer: Peer) => peer.state === 'offline' && toAllow.some((change) => change.peerId === peer.serverId);
  const offline = peers.filter((p) => p.state === 'offline' && !waits(p));
  const refusing = peers.filter((p) => p.state === 'refused');
  const promoted = vaults.find((v) => v.id === promoting);
  // A server that was told to delete its copy and kept it, and one that stopped copying here
  // while this server kept the vault: both are for the admin to settle.
  const keptBy = vaults.flatMap((vault) => (vault.withdrawing ?? []).flatMap((w) => (w.kept ? [{ vault, peerId: w.peerId, kept: w.kept }] : [])));
  // Two homes are only there while this server still is one.
  const stopped = vaults.flatMap((vault) =>
    (vault.stoppedBy ?? []).flatMap((s) =>
      s.kept !== 'home' || vault.homeId === self.serverId ? [{ vault, peerId: s.peerId, kept: s.kept }] : [],
    ),
  );
  const KEPT = {
    home: 'home',
    'own-account': 'account',
    unsynced: 'unsynced',
    sends: 'sends',
    other: 'other',
    'too-large': 'tooLarge',
    paused: 'paused',
    failed: 'failed',
  } as const;

  return (
    <>
      <PageHead
        title={t('admin.federation')}
        lede={t('admin.fed.lede', { name: self.name })}
        actions={
          <Button variant="primary" onPress={() => onNavigate({ to: 'pair' })}>
            {t('admin.fed.pair')}
          </Button>
        }
      />
      {error ? <ErrorNotice error={error} /> : null}

      {toAllow.map((change) => (
        <div className="adm-banner" role="status" key={change.peerId}>
          <p>
            <b>{t('admin.fed.allow', { name: nameOf(change.peerId), address: change.addresses[0] ?? '' })}</b>{' '}
            {t('admin.fed.allowBody')}
          </p>
          {onApproveAddresses ? (
            <Button
              size="small"
              variant="primary"
              isDisabled={busy}
              aria-label={t('admin.fed.allow.of', { name: nameOf(change.peerId) })}
              onPress={() => onApproveAddresses(change)}
            >
              {t('admin.fed.allow.button')}
            </Button>
          ) : null}
        </div>
      ))}

      {offline.map((peer) => (
        <div className="adm-banner" role="status" key={peer.serverId}>
          <p>
            <b>
              {t('admin.fed.offline', {
                name: peer.name,
                since: peer.offlineSince === null ? '' : dateTime(peer.offlineSince),
              })}
            </b>{' '}
            {t('admin.fed.offlineBody', { name: peer.name })}
          </p>
        </div>
      ))}

      {refusing.map((peer) => (
        <div className="adm-banner bad" role="status" key={peer.serverId}>
          <p>
            <b>{t('admin.fed.refused', { name: peer.name })}</b> {t('admin.fed.refusedBody', { name: peer.name })}
          </p>
        </div>
      ))}

      {ended
        .filter((e) => e.byPeer)
        .map((e) => (
          <div className="adm-banner" role="status" key={e.peerId}>
            <p>
              <b>{t('admin.fed.ended', { name: e.name })}</b> {t('admin.fed.endedBody', { name: e.name })}
            </p>
          </div>
        ))}

      {unpaired ? (
        <div className="adm-banner" role="status">
          <p>
            {unpaired.report.asked
              ? t('admin.fed.unpaired.asked', {
                  name: unpaired.name,
                  vaults: unpaired.report.peerDeleted?.vaults ?? 0,
                  items: unpaired.report.peerDeleted?.items ?? 0,
                })
              : unpaired.report.noAnswer
                ? t('admin.fed.unpaired.noAnswer', { name: unpaired.name })
                : t('admin.fed.unpaired.notAsked', { name: unpaired.name })}
          </p>
        </div>
      ) : null}

      {keptBy.map(({ vault, peerId, kept }) => (
        <div className={kept === 'home' ? 'adm-banner bad' : 'adm-banner'} role={kept === 'home' ? 'alert' : 'status'} key={`${vault.id} ${peerId}`}>
          <p>
            <b>{t(`admin.fed.withdraw.${KEPT[kept]}`, { peer: nameOf(peerId), vault: nameOfVault(vault.id) })}</b>{' '}
            {t(`admin.fed.withdraw.${KEPT[kept]}Body`, { peer: nameOf(peerId) })}
          </p>
        </div>
      ))}

      {stopped.map(({ vault, peerId, kept }) => {
        // A copy that waits for the home to take what it holds is no conflict.
        const waits = kept === 'unsynced' || kept === 'sends';
        return (
          <div className={waits ? 'adm-banner' : 'adm-banner bad'} role={waits ? 'status' : 'alert'} key={`${vault.id} ${peerId}`}>
            <p>
              <b>{t('admin.fed.stopped.title', { peer: nameOf(peerId), vault: nameOfVault(vault.id) })}</b>{' '}
              {t(`admin.fed.stopped.${waits ? kept : kept === 'home' ? 'home' : 'account'}`, { peer: nameOf(peerId) })}
            </p>
          </div>
        );
      })}

      <section className="card" aria-labelledby="h-peers">
        <div className="adm-head">
          <h2 id="h-peers">{t('admin.fed.peers')}</h2>
          <Button size="small" isDisabled={busy} onPress={onCheckKeys}>
            {t('admin.fed.check')}
          </Button>
        </div>
        <p className="hint adm-pad">{t('admin.fed.peersHint')}</p>
        {/* It scrolls sideways when narrow, so the keyboard can reach it (WCAG 2.1.1). */}
        <div className="table-wrap" role="region" aria-label={t('admin.table.label', { name: t('admin.fed.peers') })} tabIndex={0}>
          <table className="tbl folds adm-pinned adm-fed">
            <thead>
              <tr>
                <th scope="col">{t('admin.fed.col.server')}</th>
                <th scope="col">{t('admin.fed.col.state')}</th>
                <th scope="col">{t('admin.fed.col.last')}</th>
                <th scope="col">{t('admin.fed.col.key')}</th>
                <th scope="col">{t('admin.fed.col.logs')}</th>
                <th scope="col">
                  <span className="sr">{t('table.actions')}</span>
                </th>
              </tr>
            </thead>
            <tbody>
              <tr>
                <td>
                  <div>
                    {self.name} <span className="hint adm-whole">{t('admin.fed.thisServer')}</span>
                  </div>
                  <ServerPlace server={self} />
                  <div className="adm-cell-sub">{t('admin.fed.runByYou')}</div>
                </td>
                <td data-label={t('admin.fed.col.state')}>
                  <span className={stateTag(self.state)}>{t(STATE[self.state])}</span>
                </td>
                <td data-label={t('admin.fed.col.last')}>{t('admin.fed.now')}</td>
                <td data-label={t('admin.fed.col.key')}>
                  <KeyBadge identityKey={self.identityKey} labelsOf={labelsOf} />
                  <div className="adm-cell-sub">{t('admin.fed.itsOwn')}</div>
                </td>
                <td data-label={t('admin.fed.col.logs')} className="adm-cell-sub">{t('admin.fed.logs.perPeer')}</td>
                <td>
                  <div className="adm-row-actions">
                    <Button size="small" onPress={() => onNavigate({ to: 'peer' })}>
                      {t('admin.fed.security.self')}
                    </Button>
                  </div>
                </td>
              </tr>
              {peers.map((peer) => (
                <tr key={peer.serverId}>
                  <td>
                    <div>{peer.name}</div>
                    <ServerPlace server={peer} />
                    <div className="adm-cell-sub">
                      {t(...runBy(peer))}
                    </div>
                  </td>
                  <td data-label={t('admin.fed.col.state')}>
                    {waits(peer) ? (
                      <span className="tag warn">{t('admin.fed.state.allow')}</span>
                    ) : (
                      <span className={stateTag(peer.state)}>{t(STATE[peer.state])}</span>
                    )}
                    <div className="adm-cell-sub">
                      {peer.lastSeen === null
                        ? t('admin.fed.lastSeen.never')
                        : t('admin.fed.lastSeen', { when: relative(peer.lastSeen, now) })}
                      {peer.latencyMs !== null && peer.state !== 'offline'
                        ? ` · ${t('admin.fed.latency', { ms: peer.latencyMs })}`
                        : ''}
                    </div>
                    {peer.lagSeconds === null ? null : (
                      <div className="adm-cell-sub">
                        {t('admin.fed.lag', {
                          lag: peer.lagChanges
                            ? t('admin.fed.lag.changes', { span: span(peer.lagSeconds), changes: peer.lagChanges })
                            : span(peer.lagSeconds),
                        })}
                      </div>
                    )}
                    {peer.mismatch ? (
                      <div>
                        <span className="tag bad">{t('admin.fed.mismatch.tag')}</span>
                      </div>
                    ) : null}
                    {peer.unverified > 0 ? (
                      <div>
                        <span className="tag warn">{t('admin.fed.unverified.tag')}</span>
                        <div className="adm-cell-sub">{t('admin.fed.unverified', { count: peer.unverified })}</div>
                      </div>
                    ) : null}
                    {!peer.signedWrites || !peer.pastBundles ? (
                      <div>
                        <span className="tag warn">{t('admin.fed.upgrade.tag')}</span>
                        <div className="adm-cell-sub">
                          {t(peer.signedWrites ? 'admin.fed.upgrade.bundles' : 'admin.fed.upgrade.signed')}
                        </div>
                      </div>
                    ) : null}
                  </td>
                  <td data-label={t('admin.fed.col.last')}>
                    {peer.lastChangeAt === null ? '—' : relative(peer.lastChangeAt, now)}
                    {peer.lastChangeVault ? <div className="adm-cell-sub adm-break">{nameOfVault(peer.lastChangeVault)}</div> : null}
                  </td>
                  <td data-label={t('admin.fed.col.key')}>
                    <KeyBadge identityKey={peer.identityKey} labelsOf={labelsOf} />
                    <div className="adm-cell-sub">
                      {t('admin.fed.pinned', { date: dateTime(peer.pinnedAt) })}
                    </div>
                  </td>
                  <td data-label={t('admin.fed.col.logs')}>
                    <div className="stack">
                      <Toggle
                        label={t('admin.fed.logs.send')}
                        checked={peer.sendLogs}
                        onChange={(value) => onSetLogs(peer, value, peer.pullLogs)}
                      />
                      <Toggle
                        label={t('admin.fed.logs.pull')}
                        checked={peer.pullLogs}
                        onChange={(value) => onSetLogs(peer, peer.sendLogs, value)}
                      />
                      <div className="adm-cell-sub">
                        {peer.theySendLogs && !peer.pullLogs
                          ? t('admin.fed.logs.sendsNotPulled')
                          : peer.sendLogs && peer.pullLogs
                            ? t('admin.fed.logs.both')
                            : t('admin.fed.logs.off')}
                      </div>
                    </div>
                  </td>
                  <td>
                    <div className="adm-row-actions">
                      <Button
                        size="small"
                        aria-label={t('admin.fed.security.of', { name: peer.name })}
                        onPress={() => onNavigate({ to: 'peer', peerId: peer.serverId })}
                      >
                        {t('admin.fed.security')}
                      </Button>
                      {peer.mismatch ? (
                        <Button
                          size="small"
                          variant="danger"
                          aria-label={t('admin.fed.mismatch.of', { name: peer.name })}
                          onPress={() => onNavigate({ to: 'mismatch', peerId: peer.serverId })}
                        >
                          {t('admin.fed.mismatch.open')}
                        </Button>
                      ) : null}
                      {peer.state !== 'contested' && onUnpair ? (
                        <Button
                          size="small"
                          variant="danger"
                          isDisabled={busy}
                          // Only a revoked server is unpaired so that it can be paired again.
                          aria-label={t(peer.state === 'revoked' ? 'admin.fed.contested.unpair.of' : 'admin.fed.unpair.of', {
                            peer: peer.name,
                          })}
                          onPress={() => setUnpairing(peer)}
                        >
                          {t('admin.fed.contested.unpair')}
                        </Button>
                      ) : null}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      <section className="card" aria-labelledby="h-vaults">
        <div className="adm-head">
          <h2 id="h-vaults">{t('admin.fed.vaults')}</h2>
          {onSetCopies && peers.length > 0 ? (
            <Button size="small" isDisabled={busy} onPress={() => setCopying('new')}>
              {t('admin.fed.copies.add')}
            </Button>
          ) : null}
        </div>
        <p className="hint adm-pad">{t('admin.fed.vaultsHint')}</p>
        {/* It scrolls sideways when narrow, so the keyboard can reach it (WCAG 2.1.1). */}
        {vaults.length === 0 ? (
          <p className="empty">{t('admin.fed.vaultsNone')}</p>
        ) : (
        <div className="table-wrap" role="region" aria-label={t('admin.table.label', { name: t('admin.fed.vaults') })} tabIndex={0}>
          <table className="tbl folds adm-pinned adm-fed">
            <thead>
              <tr>
                <th scope="col">{t('admin.fed.col.vault')}</th>
                <th scope="col">{t('admin.fed.col.owner')}</th>
                <th scope="col">{t('admin.fed.col.home')}</th>
                <th scope="col">{t('admin.fed.col.replicas')}</th>
                <th scope="col">{t('admin.fed.col.size')}</th>
                <th scope="col">{t('admin.fed.col.requests')}</th>
                <th scope="col">
                  <span className="sr">{t('table.actions')}</span>
                </th>
              </tr>
            </thead>
            <tbody>
              {vaults.map((vault) => {
                const name = nameOfVault(vault.id);
                const homeHere = vault.homeId === self.serverId;
                return (
                  <tr key={vault.id}>
                    <td>
                      <div className="adm-break">{name}</div>
                      <span className={vault.federated ? 'tag ok' : 'tag'}>
                        {vault.federated ? t('admin.fed.federated') : t('admin.fed.local')}
                      </span>
                    </td>
                    <td data-label={t('admin.fed.col.owner')}>
                      <div>
                        {vault.kind === 'personal'
                          ? t('admin.fed.personal')
                          : vault.members === null
                            ? t('admin.fed.spaceOnly')
                            : t('admin.fed.space', { members: vault.members })}
                      </div>
                      <div className="adm-cell-sub adm-break">
                        {vault.waitingChanges > 0
                          ? t('admin.fed.waiting', { n: vault.waitingChanges })
                          : vault.kind === 'personal' && vault.ownerEmail !== name
                            ? (vault.ownerEmail ?? '')
                            : ''}
                      </div>
                      {vault.homeStoppedSharing ? (
                        <div className="adm-cell-sub">{t('admin.fed.unshared', { home: nameOf(vault.homeId) })}</div>
                      ) : null}
                    </td>
                    <td data-label={t('admin.fed.col.home')}>
                      <div>{nameOf(vault.homeId)}</div>
                      <div className="adm-cell-sub">
                        {homeHere ? t('admin.fed.thisServer') : t(STATE[stateOf(vault.homeId)])}
                      </div>
                    </td>
                    <td data-label={t('admin.fed.col.replicas')}>
                      {vault.replicas.length === 0
                        ? t('admin.fed.none')
                        : vault.replicas.map((id, index) => (
                            <Fragment key={id}>
                              <span className="tag mute">
                                {index + 1} {nameOf(id)}
                              </span>
                              {vault.unaccepted?.[id] ? (
                                <div className="adm-cell-sub">{t(`admin.fed.offer.${vault.unaccepted[id]}`)}</div>
                              ) : null}
                            </Fragment>
                          ))}
                      {(vault.withdrawing ?? [])
                        .filter((w) => !w.kept)
                        .map((w) => (
                          <div className="adm-cell-sub" key={w.peerId}>
                            {t('admin.fed.withdraw.waiting', { peer: nameOf(w.peerId) })}
                          </div>
                        ))}
                    </td>
                    <td data-label={t('admin.fed.col.size')} className="mono">{vault.sizeBytes === null ? '—' : bytes(vault.sizeBytes)}</td>
                    <td data-label={t('admin.fed.col.requests')}>
                      {held(vault).map((promotion) =>
                        isSplit(vault, promotion) ? (
                          <div key={promotion.newHomeId}>
                            <span className="tag warn">{t('admin.fed.split.tag')}</span>
                            <div className="adm-cell-sub">{t('admin.fed.split', { peer: nameOf(promotion.newHomeId) })}</div>
                          </div>
                        ) : (
                          <div key={promotion.newHomeId}>
                            <div>{t('admin.fed.demotion.asks', { peer: nameOf(promotion.newHomeId) })}</div>
                            <div className="adm-cell-sub">
                              {t('admin.fed.demotion.sub')} · {relative(promotion.at, now)}
                            </div>
                            {homeHere ? (
                              <div className="adm-cell-sub">{t('admin.fed.demotion.explain', { peer: nameOf(promotion.newHomeId) })}</div>
                            ) : null}
                          </div>
                        ),
                      )}
                      {vault.request ? <Offer vault={vault} changes={changesOf(vault)} nameOf={nameOf} now={now} /> : null}
                      {held(vault).length === 0 && !vault.request ? t('admin.fed.none') : null}
                    </td>
                    <td>
                      <div className="adm-row-actions">
                        {acceptable(vault).map((promotion) => (
                          <Fragment key={promotion.newHomeId}>
                            {onAcceptDemotion ? (
                              <Button
                                size="small"
                                isDisabled={busy}
                                aria-label={
                                  homeHere
                                    ? t('admin.fed.demotion.accept.of', { name, peer: nameOf(promotion.newHomeId) })
                                    : t('admin.fed.promotion.accept.of', { name, peer: nameOf(promotion.newHomeId) })
                                }
                                onPress={() => onAcceptDemotion(vault, promotion.newHomeId)}
                              >
                                {homeHere ? t('admin.fed.demotion.accept') : t('admin.fed.promotion.accept')}
                              </Button>
                            ) : null}
                            {onRefuseDemotion ? (
                              <Button
                                size="small"
                                isDisabled={busy}
                                aria-label={t('admin.fed.promotion.refuse.of', { name, peer: nameOf(promotion.newHomeId) })}
                                onPress={() => onRefuseDemotion(vault, promotion.newHomeId)}
                              >
                                {t('admin.fed.promotion.refuse')}
                              </Button>
                            ) : null}
                          </Fragment>
                        ))}
                        {homeHere && onSetCopies ? (
                          <Button
                            size="small"
                            isDisabled={busy}
                            aria-label={t('admin.fed.copies.change.of', { name })}
                            onPress={() => setCopying(vault)}
                          >
                            {t('admin.fed.copies.change')}
                          </Button>
                        ) : null}
                        {/* A request to change the set of a vault held here doesn't take promoting away. */}
                        {vault.federated && !homeHere && !vault.request?.newVault ? (
                          <Button
                            size="small"
                            aria-expanded={promoting === vault.id}
                            aria-controls="promote"
                            aria-label={t('admin.fed.promote.of', { name })}
                            onPress={() => {
                              setPromoting(vault.id);
                              setDown(false);
                            }}
                          >
                            {t('admin.fed.promote')}
                          </Button>
                        ) : null}
                        {vault.request ? (
                          <>
                            <Button
                              size="small"
                              variant="primary"
                              isDisabled={busy}
                              aria-label={t('admin.fed.accept.of', { name })}
                              onPress={() => onAccept(vault)}
                            >
                              {t('admin.fed.accept')}
                            </Button>
                            <Button
                              size="small"
                              isDisabled={busy}
                              aria-label={t('admin.fed.decline.of', { name })}
                              onPress={() => onDecline(vault)}
                            >
                              {t('admin.fed.decline')}
                            </Button>
                            {rehomeFor === vault.id && onAcceptRehome && vault.noWayIn ? (
                              <div className="adm-banner bad" role="alert">
                                <p>{t('admin.fed.noWayIn', { self: self.name })}</p>
                              </div>
                            ) : null}
                            {rehomeFor === vault.id && onAcceptRehome ? (
                              <Button
                                size="small"
                                variant="primary"
                                isDisabled={busy}
                                aria-label={t('admin.fed.acceptRehome.of', { name })}
                                onPress={() => onAcceptRehome(vault)}
                              >
                                {t('admin.fed.acceptRehome')}
                              </Button>
                            ) : null}
                          </>
                        ) : null}
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
        )}

        {promoted ? (
          <div id="promote" role="region" aria-labelledby="h-promote" className="adm-pad">
            <h3 id="h-promote">
              {t('admin.fed.promote.title', {
                self: self.name,
                vault: nameOfVault(promoted.id),
              })}
            </h3>
            <p>
              {t('admin.fed.promote.takes', {
                self: self.name,
                waiting: promoted.waitingNote ?? t('admin.fed.promote.nothingWaiting'),
              })}
            </p>
            <p>
              {t('admin.fed.promote.epoch', {
                from: promoted.epoch,
                to: promoted.epoch + 1,
                old: nameOf(promoted.homeId),
              })}
            </p>
            <p>{t('admin.fed.promote.apps')}</p>
            <p>{t('admin.fed.promote.signedOut', { old: nameOf(promoted.homeId) })}</p>
            {/* What a space's new home can't carry on to a server added after it. */}
            {promoted.kind === 'space' ? <p>{t('admin.fed.promote.lateSignOut')}</p> : null}
            {promoted.kind === 'space' && promoted.epoch > 1 ? <p>{t('admin.fed.promote.chain')}</p> : null}
            <p>{t('admin.fed.promote.brokenInto', { old: nameOf(promoted.homeId) })}</p>
            {promoted.noWayIn ? (
              <div className="adm-banner bad" role="alert">
                <p>{t('admin.fed.noWayIn', { self: self.name })}</p>
              </div>
            ) : null}
            <CheckBox
              label={t('admin.fed.promote.down', { old: nameOf(promoted.homeId) })}
              hint={t('admin.fed.promote.downHint')}
              checked={down}
              onChange={setDown}
            />
            <div className="actions">
              <Button size="small" onPress={() => setPromoting(null)}>
                {t('action.cancel')}
              </Button>
              <Button
                size="small"
                variant="primary"
                isDisabled={busy}
                onPress={() => {
                  onPromote(promoted, down);
                  setPromoting(null);
                }}
              >
                {t('admin.fed.promote')}
              </Button>
            </div>
          </div>
        ) : null}
      </section>

      {peers.some((p) => p.state === 'contested') ? (
        <section className="card" aria-labelledby="h-contested">
          <div className="adm-head">
            <h2 id="h-contested">{t('admin.fed.contested.title')}</h2>
          </div>
          <p className="hint adm-pad">{t('admin.fed.contested.hint')}</p>
          <ul className="adm-list">
            {peers
              .filter((p) => p.state === 'contested')
              .map((peer) => (
                <li key={peer.serverId}>
                  <div>
                    <b>{peer.name}</b>
                    <div className="adm-cell-sub">{t('admin.fed.contested.sub')}</div>
                  </div>
                  <div className="adm-row-actions">
                    {onClearContest ? (
                      <Button
                        size="small"
                        isDisabled={busy}
                        aria-label={t('admin.fed.contested.trust.of', { peer: peer.name })}
                        onPress={() => onClearContest(peer)}
                      >
                        {t('admin.fed.contested.trust')}
                      </Button>
                    ) : null}
                    {onUnpair ? (
                      <Button
                        size="small"
                        variant="danger"
                        isDisabled={busy}
                        aria-label={t('admin.fed.contested.unpair.of', { peer: peer.name })}
                        onPress={() => setUnpairing(peer)}
                      >
                        {t('admin.fed.contested.unpair')}
                      </Button>
                    ) : null}
                  </div>
                </li>
              ))}
          </ul>
        </section>
      ) : null}

      {rotations && rotations.length > 0 ? (
        <section className="card" aria-labelledby="h-rotations">
          <div className="adm-head">
            <h2 id="h-rotations">{t('admin.fed.rotations.title')}</h2>
          </div>
          <p className="hint adm-pad">{t('admin.fed.rotations.hint')}</p>
          <ul className="adm-list">
            {rotations.map((rotation) => (
              <li key={`${rotation.peerId}:${rotation.fingerprint}`}>
                <div>
                  <b>{nameOf(rotation.peerId)}</b>
                  <div className="adm-cell-sub">
                    {t('admin.fed.rotations.held', { when: relative(rotation.heldAt, now) })}
                  </div>
                  <div className="mono" aria-label={t('admin.fed.rotations.fingerprint.of', { peer: nameOf(rotation.peerId) })}>
                    {rotation.fingerprint}
                  </div>
                </div>
                <div className="adm-row-actions">
                  {onAcceptRotation ? (
                    <Button
                      size="small"
                      isDisabled={busy}
                      aria-label={t('admin.fed.rotations.accept.of', { peer: nameOf(rotation.peerId) })}
                      onPress={() => onAcceptRotation(rotation)}
                    >
                      {t('admin.fed.rotations.accept')}
                    </Button>
                  ) : null}
                  {onRefuseRotation ? (
                    <Button
                      size="small"
                      isDisabled={busy}
                      aria-label={t('admin.fed.rotations.refuse.of', { peer: nameOf(rotation.peerId) })}
                      onPress={() => onRefuseRotation(rotation)}
                    >
                      {t('admin.fed.rotations.refuse')}
                    </Button>
                  ) : null}
                </div>
              </li>
            ))}
          </ul>
        </section>
      ) : null}

      {moved.length > 0 ? (
        <section className="card" aria-labelledby="h-addresses">
          <div className="adm-head">
            <h2 id="h-addresses">{t('admin.fed.addresses.title')}</h2>
          </div>
          <p className="hint adm-pad">{t('admin.fed.addresses.hint')}</p>
          <ul className="adm-list">
            {moved.map((change) => (
              <li key={change.peerId}>
                <div>
                  <b>{nameOf(change.peerId)}</b>
                  <div className="adm-cell-sub">
                    {t('admin.fed.addresses.now', { addresses: change.addresses.join(', ') })} ·{' '}
                    {relative(change.receivedAt, now)}
                  </div>
                </div>
                <div className="adm-row-actions">
                  {onApproveAddresses ? (
                    <Button
                      size="small"
                      isDisabled={busy}
                      aria-label={t('admin.fed.addresses.approve.of', { peer: nameOf(change.peerId) })}
                      onPress={() => onApproveAddresses(change)}
                    >
                      {t('admin.fed.addresses.approve')}
                    </Button>
                  ) : null}
                  {onRefuseAddresses ? (
                    <Button
                      size="small"
                      isDisabled={busy}
                      aria-label={t('admin.fed.addresses.refuse.of', { peer: nameOf(change.peerId) })}
                      onPress={() => onRefuseAddresses(change)}
                    >
                      {t('admin.fed.addresses.refuse')}
                    </Button>
                  ) : null}
                </div>
              </li>
            ))}
          </ul>
        </section>
      ) : null}

      <div className="adm-split">
        <section className="card" aria-labelledby="h-check">
          <div className="adm-head">
            <h2 id="h-check">{t('admin.fed.consistency')}</h2>
            <Button size="small" isDisabled={busy} onPress={onRunConsistency}>
              {t('admin.fed.runNow')}
            </Button>
          </div>
          <p className="hint adm-pad">{t('admin.fed.consistencyHint')}</p>
          <ul className="adm-list">
            {consistency.map((entry) => (
              <li key={`${entry.peerId}-${entry.at}`}>
                <time dateTime={new Date(entry.at * 1000).toISOString()}>{clock(entry.at)}</time>
                <div>
                  {t(entry.ok ? 'admin.fed.consistency.match' : 'admin.fed.consistency.differ', {
                    peer: nameOf(entry.peerId),
                    vaults: entry.vaults.map(nameOfVault).join(', '),
                  })}
                </div>
              </li>
            ))}
          </ul>
        </section>
        <section className="card" aria-labelledby="h-never">
          <div className="adm-head">
            <h2 id="h-never">{t('admin.fed.never')}</h2>
          </div>
          <p className="adm-pad">{t('admin.fed.neverBody')}</p>
          <div className="adm-pad">
            <Notice tone="info">
              <p>{t('admin.fed.neverNote')}</p>
            </Notice>
          </div>
        </section>
      </div>
      {copying !== null && onSetCopies ? (
        <CopiesDialog
          vault={copying === 'new' ? null : copying}
          shareable={shareable}
          peers={peers}
          onClose={() => setCopying(null)}
          onSave={(owner, replicas) => {
            onSetCopies(owner, replicas);
            setCopying(null);
          }}
        />
      ) : null}

      <ConfirmDialog
        isOpen={unpairing !== null}
        onOpenChange={(open) => {
          if (!open) setUnpairing(null);
        }}
        title={t('admin.fed.contested.unpair.title', { peer: unpairing?.name ?? '' })}
        confirmLabel={t('admin.fed.contested.unpair')}
        onConfirm={() => {
          if (unpairing && onUnpair) onUnpair(unpairing);
          setUnpairing(null);
        }}
      >
        <p>
          {t(
            unpairing?.state === 'revoked'
              ? 'admin.fed.unpair.revokedBody'
              : unpairing?.state === 'contested'
                ? 'admin.fed.contested.unpair.body'
                : 'admin.fed.unpair.body',
            { peer: unpairing?.name ?? '' },
          )}
        </p>
      </ConfirmDialog>

      <ConfirmDialog
        isOpen={wouldLose !== undefined}
        onOpenChange={(open) => {
          if (!open) onKeepPairing?.();
        }}
        title={t('admin.fed.unpair.lose.title', { peer: wouldLose?.peer.name ?? '' })}
        confirmLabel={t('admin.fed.unpair.anyway')}
        onConfirm={() => {
          if (wouldLose) onUnpairAnyway?.(wouldLose.peer);
        }}
      >
        {wouldLose ? (
          <>
            <p>
              {/* A peer that turns this server away is up: waiting for it brings nothing. */}
              {t(
                stateOf(wouldLose.peer.serverId) === 'refused'
                  ? 'admin.fed.unpair.lose.refused'
                  : wouldLose.unreachable
                    ? 'admin.fed.unpair.lose.unreachable'
                    : 'admin.fed.unpair.lose.body',
                { peer: wouldLose.peer.name },
              )}
            </p>
            <ul>
              {wouldLose.vaults.map((id) => (
                <li key={id}>{nameOfVault(id)}</li>
              ))}
            </ul>
          </>
        ) : null}
      </ConfirmDialog>
    </>
  );
}

export default function Federation() {
  const queryClient = useQueryClient();
  const navigate = useAdminNav();
  const { guard, dialog } = useReauth(admin);
  const overview = useQuery({
    queryKey: ['admin', 'federation'],
    queryFn: () => admin.federation(),
    refetchInterval: readEvery(15_000),
  });
  const refresh = () => queryClient.invalidateQueries({ queryKey: ['admin', 'federation'] });
  const logs = useMutation({
    mutationFn: (v: { peer: Peer; send: boolean; pull: boolean }) =>
      guard((grant) => admin.setLogs(v.peer.serverId, v.send, v.pull, grant)),
    onSuccess: refresh,
  });
  const check = useMutation({ mutationFn: () => guard((grant) => admin.checkKeys(grant)), onSuccess: refresh });
  const consistency = useMutation({ mutationFn: () => guard((grant) => admin.runConsistency(grant)), onSuccess: refresh });
  const promote = useMutation({
    mutationFn: (v: { vault: FedVault; homeIsDown: boolean }) =>
      guard((grant) => admin.promote(v.vault.id, { homeIsDown: v.homeIsDown }, grant)),
    onSuccess: refresh,
  });
  // The vault whose plain accept was refused because the account is a copy from another server: the
  // admin may then accept and move the vault's home here.
  const [rehomeFor, setRehomeFor] = useState<string | undefined>(undefined);
  const accept = useMutation({
    mutationFn: (vault: FedVault) => guard((grant) => admin.federate(vault.id, grant, false, vault.request?.terms)),
    onSuccess: () => {
      setRehomeFor(undefined);
      return refresh();
    },
    onError: (error, vault) => {
      if (isCopyFromAnotherServer(error)) setRehomeFor(vault.id);
      // The offer may have changed under the admin: show what is offered now.
      return refresh();
    },
  });
  const acceptRehome = useMutation({
    mutationFn: (vault: FedVault) => guard((grant) => admin.federate(vault.id, grant, true, vault.request?.terms)),
    onSuccess: () => {
      setRehomeFor(undefined);
      return refresh();
    },
  });
  const rotations = useQuery({
    queryKey: ['admin', 'federation', 'rotations'],
    queryFn: () => admin.rotations(),
    refetchInterval: 15_000,
  });
  const acceptRotation = useMutation({
    mutationFn: (rotation: KeyRotation) =>
      guard((grant) => admin.acceptRotation(rotation.peerId, grant, rotation.fingerprint)),
    onSuccess: refresh,
  });
  const refuseRotation = useMutation({
    mutationFn: (rotation: KeyRotation) =>
      guard((grant) => admin.refuseRotation(rotation.peerId, grant, rotation.fingerprint)),
    onSuccess: refresh,
  });
  const decline = useMutation({
    mutationFn: (vault: FedVault) => guard((grant) => admin.declineFederation(vault.id, grant)),
    onSuccess: refresh,
  });
  const clearContest = useMutation({
    mutationFn: (peer: Peer) => guard((grant) => admin.clearContest(peer.serverId, grant)),
    onSuccess: refresh,
  });
  const unpair = useMutation({
    mutationFn: ({ peer, anyway }: { peer: Peer; anyway: boolean }) => guard((grant) => admin.unpairPeer(peer.serverId, grant, anyway)),
    // A refused unpairing has still taken back what it could.
    onSettled: refresh,
  });
  const unpairLoss = unpairWouldLose(unpair.error);
  const addressChanges = useQuery({
    queryKey: ['admin', 'federation', 'address-changes'],
    queryFn: () => admin.addressChanges(),
    refetchInterval: 15_000,
  });
  const approveAddresses = useMutation({
    mutationFn: (change: AddressChange) => guard((grant) => admin.approveAddressChange(change.peerId, change.addresses, grant)),
    onSuccess: refresh,
    onError: refresh,
  });
  const refuseAddresses = useMutation({
    mutationFn: (change: AddressChange) => guard((grant) => admin.refuseAddressChange(change.peerId, grant)),
    onSuccess: refresh,
  });
  const demotion = useMutation({
    mutationFn: (v: { vault: FedVault; newHomeId: string }) =>
      guard((grant) => admin.acceptDemotion(v.vault.id, grant, v.newHomeId)),
    onSuccess: refresh,
  });
  const refuseDemotion = useMutation({
    mutationFn: (v: { vault: FedVault; newHomeId: string }) =>
      guard((grant) => admin.refuseDemotion(v.vault.id, grant, v.newHomeId)),
    onSuccess: refresh,
  });
  const shareable = useQuery({
    queryKey: ['admin', 'federation', 'shareable'],
    queryFn: () => admin.shareable(),
    enabled: (overview.data?.peers.length ?? 0) > 0,
  });
  const copies = useMutation({
    mutationFn: (v: { owner: string; replicas: string[] }) =>
      guard((grant) => admin.setVaultPolicy(v.owner, v.replicas.length > 0 ? 'federated' : 'local', v.replicas, grant)),
    onSuccess: refresh,
  });
  if (overview.isPending) return <Loading />;
  if (!overview.data) return <LoadFailed title="admin.federation" error={overview.error} retrying={overview.isFetching} onRetry={() => void overview.refetch()} />;
  return (
    <>
      <FederationView
        overview={overview.data}
        // "Last seen" is told as of the last answer, so it moves on though nothing else changed.
        now={overview.dataUpdatedAt / 1000}
        onNavigate={navigate}
        onSetLogs={(peer, send, pull) => logs.mutate({ peer, send, pull })}
        onCheckKeys={() => check.mutate()}
        onRunConsistency={() => consistency.mutate()}
        onPromote={(vault, homeIsDown) => promote.mutate({ vault, homeIsDown })}
        onAccept={(vault) => accept.mutate(vault)}
        rehomeFor={rehomeFor}
        onAcceptRehome={(vault) => acceptRehome.mutate(vault)}
        rotations={rotations.data}
        onAcceptRotation={(rotation) => acceptRotation.mutate(rotation)}
        onRefuseRotation={(rotation) => refuseRotation.mutate(rotation)}
        onDecline={(vault) => decline.mutate(vault)}
        onAcceptDemotion={(vault, newHomeId) => demotion.mutate({ vault, newHomeId })}
        onRefuseDemotion={(vault, newHomeId) => refuseDemotion.mutate({ vault, newHomeId })}
        addressChanges={addressChanges.data}
        onApproveAddresses={(change) => approveAddresses.mutate(change)}
        onRefuseAddresses={(change) => refuseAddresses.mutate(change)}
        onClearContest={(peer) => clearContest.mutate(peer)}
        onUnpair={(peer) => unpair.mutate({ peer, anyway: false })}
        wouldLose={unpairLoss && unpair.variables ? { ...unpairLoss, peer: unpair.variables.peer } : undefined}
        onUnpairAnyway={(peer) => unpair.mutate({ peer, anyway: true })}
        onKeepPairing={() => unpair.reset()}
        unpaired={unpair.data && unpair.variables ? { name: unpair.variables.peer.name, report: unpair.data } : undefined}
        shareable={shareable.data}
        onSetCopies={(owner, replicas) => copies.mutate({ owner, replicas })}
        busy={
          logs.isPending ||
          check.isPending ||
          consistency.isPending ||
          promote.isPending ||
          accept.isPending ||
          acceptRehome.isPending ||
          acceptRotation.isPending ||
          refuseRotation.isPending ||
          demotion.isPending ||
          refuseDemotion.isPending ||
          approveAddresses.isPending ||
          refuseAddresses.isPending ||
          clearContest.isPending ||
          unpair.isPending ||
          copies.isPending
        }
        error={
          logs.error ??
          check.error ??
          consistency.error ??
          promote.error ??
          (isCopyFromAnotherServer(accept.error) ? undefined : accept.error) ??
          acceptRehome.error ??
          acceptRotation.error ??
          refuseRotation.error ??
          decline.error ??
          demotion.error ??
          refuseDemotion.error ??
          approveAddresses.error ??
          refuseAddresses.error ??
          clearContest.error ??
          (unpairLoss ? undefined : unpair.error) ??
          copies.error
        }
      />
      {dialog}
    </>
  );
}
