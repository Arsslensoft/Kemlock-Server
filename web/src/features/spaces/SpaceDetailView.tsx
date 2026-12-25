import { type FormEvent, useState } from 'react';
import type {
  CollectionPermission,
  CustomPermission,
  MemberViewDto,
  OffboardedDto,
  SpaceRole,
} from '@/api/spaces';
import { CUSTOM_PERMISSIONS, COLLECTION_PERMISSIONS, ROLES } from '@/api/spaces';
import { useT } from '@/i18n';
import type { Fingerprint } from '@/sharing/bundle';
import { Button } from '@/ui/Button';
import type { SpaceTrust } from './chain';
import type { RestorePreview } from './restore';
import { ConfirmDialog } from '@/ui/ConfirmDialog';
import { Notice } from '@/ui/Notice';
import { canRunSpaceReport } from '@/features/reports/spaceAccess';
import { FingerprintToCompare, TypeLastGroup } from '@/ui/TypeLastGroup';
import '@/styles/account.css';
import { CheckList, SelectInput, TextInput } from '../account/controls';
import type { Described } from '../account/errors';
import {
  type InviteInput,
  type ReplaceProgress,
  type Replaced,
  type Resealed,
  type SpaceDetail,
  canManageUsers,
  canReplaceKeys,
  isOnlyOwner,
  keysAwaitReplacement,
  memberLabel,
} from './model';
import { type Done, succeeded, useAsk } from './outcome';
import { SpaceStructure, type StructureActions } from './SpaceStructure';

export interface ConfirmState {
  member: MemberViewDto;
  /** undefined while it is being worked out, null when the bundle can't be read. */
  fingerprint: Fingerprint | null | undefined;
  /** `pin`: only compare, so this browser trusts the confirmations they made; default `confirm`. */
  mode?: 'confirm' | 'pin';
}

export interface SpaceActions extends StructureActions {
  /** The person compared the fingerprint first contact asked for and it matched. */
  acceptFirstContact?: () => void;
  /** Reads what a restored server's shorter chain changes, to be shown (`review`). */
  reviewRestore?: () => void;
  /** The person read the review and takes the server's copy. */
  acceptRestore?: () => void;
  dismissRestore?: () => void;
  /** The person keeps the members a restored server brought back. */
  keepReturned?: (members: string[]) => void;
  /** The person chose to open an unchained space's unsigned keys as unverified and read-only. */
  acceptUnsigned?: () => void;
  /** Replaces the keys that wait for it, for a space with a verified chain. */
  replaceKeys?: () => void;
  /** Seals again the items still under an old key version. */
  resealItems?: () => void;
  /** Signs the `fence` of a space whose home moved here: an Owner's press, never on its own. */
  confirmMove?: () => void;
  invite: (input: InviteInput) => Done;
  accept: () => void;
  startConfirm: (member: MemberViewDto) => void;
  /** Compares a member's fingerprint without confirming them, so their confirmations are trusted here. */
  startPin?: (member: MemberViewDto) => void;
  /** An owner or admin seals the space's keys again, signed, so no box is left that nobody signed. */
  reseal?: () => Done;
  cancelConfirm: () => void;
  confirm: () => void;
  changeRole: (user: string, role: SpaceRole, custom: CustomPermission[]) => Done;
  revoke: (user: string) => Done;
  restore: (user: string) => void;
  remove: (user: string) => Done;
  /** Leaves the space, or declines its invitation. */
  leave?: () => Done;
}

export interface SpaceDetailViewProps {
  detail: SpaceDetail | undefined;
  /** What accepting a restored server's chain would change, once asked for. */
  review?: RestorePreview | null;
  loading: boolean;
  loadError?: Described | undefined;
  confirming: ConfirmState | null;
  busy: boolean;
  error?: Described | undefined;
  /** What the last revoke or removal left exposed. */
  offboarded: { name: string; outcome: OffboardedDto } | null;
  /** How far a key replacement is, while one runs. */
  replacing?: ReplaceProgress | null;
  /** What the last key replacement did. */
  replaced?: Replaced | null;
  /** How many items are still under an old key version of their collection. */
  toReseal?: number;
  /** What the last sealing again did. */
  resealed?: Resealed | null;
  cryptoAvailable: boolean;
  /** Set once this visit has confirmed a move of the space's home. */
  moveConfirmed?: boolean;
  actions: SpaceActions;
  onBack: () => void;
  /** Opens the space report; offered to the people who manage the space or one of its collections. */
  onReport?: () => void;
}

function InviteForm({
  detail,
  busy,
  onInvite,
}: {
  detail: SpaceDetail;
  busy: boolean;
  /** Resolves true when the invitation went out; the form keeps its input otherwise. */
  onInvite: (input: InviteInput) => Promise<boolean>;
}) {
  const t = useT();
  const [email, setEmail] = useState('');
  const [role, setRole] = useState<SpaceRole>('member');
  const [custom, setCustom] = useState<string[]>([]);
  const [collections, setCollections] = useState<string[]>([]);
  const [permission, setPermission] = useState<CollectionPermission>('view');

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (email.trim() === '') return;
    const sent = await onInvite({
      email,
      role,
      custom: custom as CustomPermission[],
      grants: collections.map((collection) => ({ collection, permission })),
    });
    if (sent) setEmail('');
  }

  return (
    <form className="panel-body narrow-form" noValidate onSubmit={submit} aria-label={t('space.invite.title')}>
      <h3 className="lbl">{t('space.invite.title')}</h3>
      <TextInput label={t('space.invite.email')} type="email" value={email} onChange={setEmail} required placeholder={t('ph.email')} />
      <SelectInput
        label={t('space.invite.role')}
        value={role}
        onChange={(value) => setRole(value as SpaceRole)}
        options={ROLES.map((r) => ({ value: r, label: t(`space.role.${r}`) }))}
      />
      {role === 'custom' ? (
        <CheckList
          legend={t('space.invite.custom')}
          options={CUSTOM_PERMISSIONS.map((p) => ({ value: p, label: t(`space.custom.${p}`) }))}
          selected={custom}
          onChange={setCustom}
        />
      ) : null}
      {detail.collections.length > 0 ? (
        <>
          <CheckList
            legend={t('space.invite.collections')}
            options={detail.collections.map((c) => ({
              value: c.id,
              label: c.title ?? t('space.collection.locked'),
            }))}
            selected={collections}
            onChange={setCollections}
          />
          <SelectInput
            label={t('space.invite.permission')}
            value={permission}
            onChange={(value) => setPermission(value as CollectionPermission)}
            options={COLLECTION_PERMISSIONS.map((p) => ({
              value: p,
              label: t(`space.permission.${p}`),
            }))}
          />
        </>
      ) : null}
      <div className="actions">
        <Button type="submit" variant="primary" isDisabled={busy}>
          {t('space.invite.submit')}
        </Button>
      </div>
    </form>
  );
}

function RoleEditor({
  member,
  busy,
  onSave,
  onCancel,
}: {
  member: MemberViewDto;
  busy: boolean;
  onSave: (role: SpaceRole, custom: CustomPermission[]) => Promise<boolean>;
  onCancel: () => void;
}) {
  const t = useT();
  const name = member.name || member.email;
  const [role, setRole] = useState<SpaceRole>(member.role);
  const [custom, setCustom] = useState<string[]>(member.custom);
  return (
    <div className="panel-body" role="group" aria-label={t('space.role.edit', { name })}>
      <SelectInput
        label={t('space.role.for', { name })}
        value={role}
        onChange={(value) => setRole(value as SpaceRole)}
        options={ROLES.map((r) => ({ value: r, label: t(`space.role.${r}`) }))}
      />
      {role === 'custom' ? (
        <CheckList
          legend={t('space.invite.custom')}
          options={CUSTOM_PERMISSIONS.map((p) => ({ value: p, label: t(`space.custom.${p}`) }))}
          selected={custom}
          onChange={setCustom}
        />
      ) : null}
      <div className="actions">
        <Button onPress={onCancel}>{t('action.cancel')}</Button>
        <Button
          variant="primary"
          isDisabled={busy}
          onPress={() => void onSave(role, role === 'custom' ? (custom as CustomPermission[]) : [])}
        >
          {t('action.save')}
        </Button>
      </div>
    </div>
  );
}

function ConfirmPanel({
  state,
  busy,
  cryptoAvailable,
  onConfirm,
  onCancel,
}: {
  state: ConfirmState;
  busy: boolean;
  cryptoAvailable: boolean;
  onConfirm: () => void;
  onCancel: () => void;
}) {
  const t = useT();
  const name = state.member.name || state.member.email;
  const fp = state.fingerprint;
  // Pressing "matches" is a deliberate act: it opens once the last group has been typed as the
  // other person's app shows it.
  const [typedRight, setTypedRight] = useState(false);
  const ready = fp !== undefined && fp !== null && fp.consistent && typedRight;
  return (
    <section className="confirm-panel" aria-labelledby="h-confirm">
      <h2 id="h-confirm">{t(state.mode === 'pin' ? 'space.pin.title' : 'space.confirm.title', { name })}</h2>
      <p>{t(state.mode === 'pin' ? 'space.pin.body' : 'space.confirm.body', { name })}</p>
      {fp === undefined ? (
        <p role="status">{t('space.confirm.working')}</p>
      ) : fp === null ? (
        <Notice tone="error" live>
          <p>{t('space.confirm.unreadable', { name })}</p>
        </Notice>
      ) : (
        <>
          <FingerprintToCompare fingerprint={fp.text} label={t('space.confirm.fingerprintLabel', { name })} />
          {!fp.consistent ? (
            <Notice tone="error" live>
              <p>{t('space.confirm.inconsistent')}</p>
            </Notice>
          ) : (
            <TypeLastGroup key={fp.text} fingerprint={fp.text} onMatch={setTypedRight} />
          )}
        </>
      )}
      <p>{t('space.confirm.warning')}</p>
      {!cryptoAvailable ? (
        <Notice tone="warn">
          <p>{t('sharing.unavailable')}</p>
        </Notice>
      ) : null}
      <div className="actions">
        <Button onPress={onCancel}>{t('space.confirm.notNow')}</Button>
        <Button
          variant="primary"
          isDisabled={busy || !ready || !cryptoAvailable}
          onPress={onConfirm}
        >
          {t('space.confirm.matches')}
        </Button>
      </div>
    </section>
  );
}

/**
 * The space's home moved to another server: until an Owner's browser confirmed it, nothing about
 * its people can change, and this says who has to do what.
 */
function MovedNotice({
  detail,
  busy,
  onConfirm,
}: {
  detail: SpaceDetail;
  busy: boolean;
  onConfirm: (() => void) | undefined;
}) {
  const t = useT();
  const moved = detail.moved;
  if (!moved) {
    return (
      <Notice tone="info" live>
        <p>{t('space.moved.done')}</p>
      </Notice>
    );
  }
  const owners = detail.members.filter((m) => m.role === 'owner' && m.state === 'confirmed' && !m.erased);
  const names = owners.map((m) => m.name || m.email).join(', ');
  return (
    <Notice tone="warn" live>
      <b>{t('space.moved.title')}</b>
      {moved.kind === 'sign' ? (
        <>
          <p>{moved.address ? t('space.moved.signAt', { address: moved.address }) : t('space.moved.sign')}</p>
          <div className="actions">
            <Button variant="primary" isDisabled={busy || !onConfirm} onPress={() => onConfirm?.()}>
              {t('space.moved.confirm')}
            </Button>
          </div>
        </>
      ) : moved.kind === 'unproven' ? (
        <p>{t('space.moved.unproven')}</p>
      ) : moved.you ? (
        <p>
          {moved.address ? t('space.moved.youAt', { address: moved.address }) : t('space.moved.you')}
        </p>
      ) : (
        <>
          <p>{t('space.moved.owner')}</p>
          {names ? <p>{t('space.moved.owners', { names })}</p> : null}
          {moved.address ? <p>{t('space.moved.ownerAt', { address: moved.address })}</p> : null}
        </>
      )}
    </Notice>
  );
}

/** What a space that isn't checked says: why, and for a chain waiting for first contact, what to compare. */
function ChainNotice({
  detail,
  busy,
  onAccept,
}: {
  detail: SpaceDetail;
  busy: boolean;
  onAccept: (() => void) | undefined;
}) {
  const t = useT();
  const [picked, setPicked] = useState('');
  // Accepting an owner's keys is a deliberate act: it opens once the last group has been typed.
  const [typedRight, setTypedRight] = useState(false);
  const trust = detail.trust;
  if (!trust || trust.kind === 'unchained' || trust.kind === 'verified') return null;
  // A space's own maker has nobody to compare with: after a restore they still open it by hand.
  if (trust.kind === 'first-contact' && trust.restored && !trust.view.firstContact) {
    return (
      <section className="confirm-panel">
        <p>{t('space.restore.own.body')}</p>
        <div className="actions">
          <Button variant="primary" isDisabled={busy || !onAccept} onPress={() => onAccept?.()}>
            {t('space.restore.own.accept')}
          </Button>
        </div>
      </section>
    );
  }
  if (trust.kind === 'unverified') {
    return (
      <Notice tone="error" live>
        <b>{t('space.chain.unchecked.title')}</b>
        <p>
          {trust.reason === 'unreachable'
            ? t('space.chain.unreachable.body')
            : t('space.chain.unchecked.body', { reason: trust.reason })}
        </p>
      </Notice>
    );
  }
  const ask = trust.view.firstContact;
  const owners = ask?.owners ?? [];
  const chosen = ask?.kind === 'pick' ? owners.find((o) => o.id === picked) : undefined;
  const digits = ask?.kind === 'compare' ? ask.fingerprint : chosen?.fingerprint;
  // Someone invited reads no roster but their own row; the server names only who invited them. That
  // is its word, so it is shown only where the space's chain asks to compare that same account.
  const { me, inviterEmail } = detail.view;
  const known = (id: string) => {
    const member = detail.members.find((m) => m.user === id);
    return member?.name || member?.email || (id === me.invitedBy && inviterEmail) || '';
  };
  const ownerName = (id: string) =>
    known(id) || t('space.chain.contact.ownerNumber', { n: owners.findIndex((o) => o.id === id) + 1 });
  const name = ask?.kind === 'compare' ? known(ask.person ?? '') : chosen ? ownerName(chosen.id) : '';
  return (
    <section className="confirm-panel" aria-labelledby="h-first-contact">
      <h2 id="h-first-contact">{t('space.chain.contact.title')}</h2>
      {ask?.kind === 'compare' ? (
        <p>{name ? t('space.chain.contact.compare', { name }) : t('space.chain.contact.compareAdder')}</p>
      ) : owners.length > 0 ? (
        <>
          <p>{t('space.chain.contact.pick')}</p>
          {owners.some((o) => !known(o.id)) ? <p>{t('space.chain.contact.unnamed')}</p> : null}
          <SelectInput
            label={t('space.chain.contact.owner')}
            value={picked}
            onChange={setPicked}
            options={[
              { value: '', label: '' },
              ...owners.map((o) => ({ value: o.id, label: ownerName(o.id) })),
            ]}
          />
        </>
      ) : (
        <Notice tone="warn">
          <p>{t(isOnlyOwner(detail) ? 'space.chain.contact.alone' : 'space.chain.contact.none')}</p>
        </Notice>
      )}
      {digits ? (
        <>
          <FingerprintToCompare
            fingerprint={digits}
            label={name ? t('space.chain.contact.label', { name }) : t('space.chain.contact.labelAdder')}
          />
          <TypeLastGroup key={digits} fingerprint={digits} onMatch={setTypedRight} />
        </>
      ) : null}
      <p>{t('space.chain.contact.warning')}</p>
      <div className="actions">
        <Button
          variant="primary"
          isDisabled={busy || !digits || !typedRight || !onAccept}
          onPress={() => onAccept?.()}
        >
          {t('space.chain.contact.matches')}
        </Button>
      </div>
    </section>
  );
}

/** What a member is called in a list: the reader is "You" where their row has no name. */
function called(t: ReturnType<typeof useT>, detail: SpaceDetail, id: string): string {
  const member = detail.members.find((m) => m.user === id);
  const unnamed = id === detail.view.me.user && !member?.name && !member?.email;
  return unnamed ? t('space.members.you') : memberLabel(detail.members, id);
}

/** A space whose server's history ends before the one accepted here: review, then accept or not. */
function RestoreNotice({
  detail,
  review,
  busy,
  actions,
}: {
  detail: SpaceDetail;
  review: RestorePreview | null;
  busy: boolean;
  actions: SpaceActions;
}) {
  const t = useT();
  const names = (ids: string[]) => ids.map((id) => called(t, detail, id)).join(', ');
  if (!review) {
    return (
      <Notice tone="error" live>
        <b>{t('space.restore.title')}</b>
        <p>{t('space.restore.body')}</p>
        <div className="actions">
          <Button isDisabled={busy} onPress={() => actions.reviewRestore?.()}>
            {t('space.restore.review')}
          </Button>
        </div>
      </Notice>
    );
  }
  const unchanged =
    review.returning.length + review.widened.length + review.missing.length === 0 && !review.keysRolledBack;
  return (
    <section className="confirm-panel" aria-labelledby="h-restore">
      <h2 id="h-restore">{t('space.restore.panel.title')}</h2>
      {review.returning.length > 0 ? <p>{t('space.restore.returning', { names: names(review.returning) })}</p> : null}
      {review.widened.length > 0 ? <p>{t('space.restore.widened', { names: names(review.widened) })}</p> : null}
      {review.missing.length > 0 ? <p>{t('space.restore.missing', { names: names(review.missing) })}</p> : null}
      {review.keysRolledBack ? <p>{t('space.restore.keys')}</p> : null}
      {review.unchecked ? <p>{t('space.restore.unchecked.preview', { names: names(review.unchecked) })}</p> : null}
      {review.complete && unchanged ? <p>{t('space.restore.nothing')}</p> : null}
      {review.complete ? null : (
        <Notice tone="warn">
          <p>{t('space.restore.incomplete')}</p>
        </Notice>
      )}
      <p>{t('space.restore.lost')}</p>
      <p>{t('space.restore.then')}</p>
      <div className="actions">
        <Button variant="primary" isDisabled={busy} onPress={() => actions.acceptRestore?.()}>
          {t('space.restore.accept')}
        </Button>
        <Button isDisabled={busy} onPress={() => actions.dismissRestore?.()}>
          {t('space.restore.cancel')}
        </Button>
      </div>
    </section>
  );
}

/** The members a restored server brought back, or may have, while nothing is written for them. */
function ReturnedNotice({
  detail,
  trust,
  busy,
  actions,
}: {
  detail: SpaceDetail;
  trust: Extract<SpaceTrust, { kind: 'verified' }>;
  busy: boolean;
  actions: SpaceActions;
}) {
  const t = useT();
  const unchecked = trust.unchecked ?? [];
  const removed = (trust.returned ?? []).filter((id) => !unchecked.includes(id));
  const names = (ids: string[]) => ids.map((id) => called(t, detail, id)).join(', ');
  return (
    <Notice tone="warn">
      {removed.length > 0 ? <p>{t('space.restore.returned.body', { names: names(removed) })}</p> : null}
      {unchecked.length > 0 ? <p>{t('space.restore.unchecked.body', { names: names(unchecked) })}</p> : null}
      <div className="actions">
        <Button isDisabled={busy} onPress={() => actions.keepReturned?.(trust.returned ?? [])}>
          {t('space.restore.returned.keep')}
        </Button>
      </div>
    </Notice>
  );
}

/** Whether an owner or admin of a space with no chain, whose keys are open here, may seal them again. */
function canReseal(detail: SpaceDetail): boolean {
  const unchained = !detail.trust || detail.trust.kind === 'unchained';
  const role = detail.view.me.role;
  return unchained && detail.readable && (role === 'owner' || role === 'admin');
}

/**
 * What a space whose keys can't be opened because their sealer isn't traced here asks for: that a
 * person compare that member's fingerprint with what their own app shows, so this browser trusts the
 * confirmations they made, as it does for the first contact with a chain.
 */
function CompareNotice({
  detail,
  busy,
  onCompare,
}: {
  detail: SpaceDetail;
  busy: boolean;
  onCompare: ((member: MemberViewDto) => void) | undefined;
}) {
  const t = useT();
  const target = detail.members.find((m) => m.user === detail.compare);
  if (!target) return null;
  const name = memberLabel(detail.members, target.user);
  return (
    <Notice tone="warn">
      {detail.readable ? (
        <>
          <b>{t('space.keys.compare.readOnly.title', { name })}</b>
          <p>{t('space.keys.compare.readOnly.body', { name })}</p>
        </>
      ) : (
        <>
          <b>{t('space.keys.compare.title')}</b>
          <p>{t('space.keys.compare.body', { name })}</p>
        </>
      )}
      {onCompare ? (
        <div className="actions">
          <Button
            variant="primary"
            isDisabled={busy}
            aria-label={t('space.members.compareFor', { name })}
            onPress={() => onCompare(target)}
          >
            {t('space.members.compare')}
          </Button>
        </div>
      ) : null}
    </Notice>
  );
}

/** How far a key replacement or a sealing again is. */
function Progress({ progress }: { progress: ReplaceProgress | null }) {
  const t = useT();
  if (!progress) return null;
  return (
    <p role="status">
      {progress.phase === 'reading'
        ? t('space.keys.reading', { done: progress.done })
        : progress.phase === 'sealing'
          ? t('space.keys.sealing', { total: progress.total })
          : t('space.keys.sending', { done: progress.done, total: progress.total })}
      {progress.phase === 'sending' && progress.total > 0 ? (
        <progress value={progress.done} max={progress.total} aria-label={t('space.keys.progress')} />
      ) : null}
    </p>
  );
}

type Offboard = { kind: 'revoke' | 'remove'; member: MemberViewDto } | { kind: 'leave' | 'decline'; member?: undefined } | null;

const OFFBOARD = {
  remove: { title: 'space.remove.title', body: 'space.remove.body', button: 'space.members.remove' },
  revoke: { title: 'space.revoke.title', body: 'space.revoke.body', button: 'space.members.revoke' },
  leave: { title: 'space.leave.title', body: 'space.leave.body', button: 'space.leave' },
  decline: { title: 'space.decline.title', body: 'space.decline.body', button: 'space.decline' },
} as const;

export function SpaceDetailView({
  detail: loaded,
  review,
  loading,
  loadError,
  confirming,
  busy,
  error,
  offboarded,
  cryptoAvailable,
  replacing = null,
  replaced = null,
  toReseal = 0,
  resealed = null,
  moveConfirmed = false,
  actions,
  onBack,
  onReport,
}: SpaceDetailViewProps) {
  const t = useT();
  // An erased account leaves no name or address: the chain keeps its id alone.
  const detail = loaded && {
    ...loaded,
    members: loaded.members.map((m) =>
      m.erased ? { ...m, name: t('space.members.erased', { id: m.user.slice(0, 8) }) } : m,
    ),
  };
  const [inviting, setInviting] = useState(false);
  const [editing, setEditing] = useState<string | null>(null);
  const offboarding = useAsk<NonNullable<Offboard>>((target) =>
    target.kind === 'remove'
      ? actions.remove(target.member.user)
      : target.kind === 'revoke'
        ? actions.revoke(target.member.user)
        : actions.leave?.(),
  );
  const offboard = offboarding.target;

  if (loading || !detail) {
    return (
      <>
        <nav className="crumbs" aria-label={t('space.crumbs')}>
          <Button size="small" onPress={onBack}>
            {t('space.back')}
          </Button>
        </nav>
        {loadError ? (
          <Notice tone="error" live>
            <p>{t(loadError.id, loadError.values)}</p>
          </Notice>
        ) : (
          <p role="status" className="muted">
            {t('state.loading')}
          </p>
        )}
      </>
    );
  }

  const { view } = detail;
  // While first contact is pending the roster is the server's word, so it isn't shown, and an
  // invitation can't be accepted yet (docs/crypto.md, "First contact", "When").
  const waiting = detail.trust?.kind === 'first-contact';
  const members = waiting ? [] : detail.members;
  const chained = detail.trust?.kind === 'verified';
  const exposed = offboarded?.outcome.exposed.filter((e) => e.liveItems > 0) ?? [];
  const me = view.me;
  // Someone invited has their role from the start and may use it once confirmed: until then the server refuses.
  const manage = me.state === 'confirmed' && canManageUsers(me);
  const onlyOwner = isOnlyOwner(detail);
  const pendingKeys =
    view.space.keysPendingSince !== null || view.collections.some((c) => c.staleSince !== null);
  const title =
    detail.name ??
    (view.inviterEmail ? t('space.invitationFrom', { person: view.inviterEmail }) : t('space.detail.locked'));

  return (
    <>
      <nav className="crumbs" aria-label={t('space.crumbs')}>
        <Button size="small" onPress={onBack}>
          {t('space.back')}
        </Button>
        <span aria-hidden="true">/</span> {title}
      </nav>
      <div className="page-head">
        <div>
          <h1 className="page-title">{title}</h1>
          <p className="lede">
            {/* Not confirmed: the server shows neither the members nor the collections to count. */}
            {me.state === 'confirmed' && !waiting
              ? t('space.detail.meta', {
                  role: t(`space.role.${me.role}`),
                  members: members.length,
                  collections: view.collections.length,
                })
              : t('space.detail.metaInvited', { role: t(`space.role.${me.role}`) })}
          </p>
        </div>
        <div className="actions">
          {onReport && !waiting && detail.readable && canRunSpaceReport(view, view.groups) ? (
            <Button onPress={onReport}>{t('reports.space.openReport')}</Button>
          ) : null}
          {/* Whoever doesn't want to join has nothing to compare first */}
          {waiting && me.state !== 'confirmed' && actions.leave ? (
            <Button variant="danger" isDisabled={busy} onPress={() => offboarding.ask({ kind: 'decline' })}>
              {t('space.decline')}
            </Button>
          ) : null}
          {manage && !waiting ? (
            <Button variant="primary" onPress={() => setInviting((open) => !open)}>
              {t('space.invite.open')}
            </Button>
          ) : null}
        </div>
      </div>

      {error ? (
        <Notice tone="error" live>
          <p>{t(error.id, error.values)}</p>
        </Notice>
      ) : null}
      {detail.moved || moveConfirmed ? (
        <MovedNotice detail={detail} busy={busy} onConfirm={actions.confirmMove} />
      ) : null}
      {detail.trust?.kind === 'unverified' && detail.trust.restorable ? (
        <RestoreNotice
          detail={detail}
          review={review ?? null}
          busy={busy}
          actions={actions}
        />
      ) : (
        <ChainNotice detail={detail} busy={busy} onAccept={actions.acceptFirstContact} />
      )}
      {detail.trust?.kind === 'verified' && detail.trust.returned ? (
        <ReturnedNotice detail={detail} trust={detail.trust} busy={busy} actions={actions} />
      ) : null}
      {detail.compare ? (
        <CompareNotice detail={detail} busy={busy} onCompare={actions.startPin} />
      ) : null}
      {actions.reseal && canReseal(detail) ? (
        <div className="actions">
          <Button isDisabled={busy} onPress={() => void actions.reseal?.()}>
            {t('space.keys.reseal')}
          </Button>
        </div>
      ) : null}
      {detail.legacyKeys && detail.legacyKeys.length > 0 ? (
        <Notice tone="warn">
          <b>{t('space.keys.legacy.title')}</b>
          <p>{t('space.keys.legacy.body')}</p>
        </Notice>
      ) : null}
      {detail.formerSealer ? (
        <Notice tone="warn">
          <b>{t('space.keys.former.title')}</b>
          <p>{t('space.keys.former.body')}</p>
        </Notice>
      ) : null}
      {detail.unsignedPending ? (
        <Notice tone="warn">
          <b>{t('space.keys.unsigned.title')}</b>
          <p>{t('space.keys.unsigned.body')}</p>
          {actions.acceptUnsigned ? (
            <div className="actions">
              <Button isDisabled={busy} onPress={actions.acceptUnsigned}>
                {t('space.keys.unsigned.accept')}
              </Button>
            </div>
          ) : null}
        </Notice>
      ) : null}
      {!detail.readable &&
      !detail.unsignedPending &&
      !detail.compare &&
      (!detail.trust ||
        detail.trust.kind === 'unchained' ||
        (detail.trust.kind === 'verified' && me.state !== 'confirmed')) ? (
        <Notice tone="warn">
          <p>
            {t(
              me.state === 'confirmed'
                ? 'sharing.unavailable'
                : me.state === 'invited'
                  ? 'space.detail.acceptFirst'
                  : 'space.detail.notConfirmed',
            )}
          </p>
        </Notice>
      ) : null}
      {keysAwaitReplacement(detail) ? (
        <Notice tone="warn" live>
          <b>{t('space.keysPending.title')}</b>
          <p>{t('space.keysPending.chained')}</p>
          <Progress progress={replacing} />
          {actions.replaceKeys && canReplaceKeys(detail) ? (
            <div className="actions">
              <Button variant="primary" isDisabled={busy || replacing !== null} onPress={actions.replaceKeys}>
                {t('space.keys.replace')}
              </Button>
            </div>
          ) : (
            <p>{t('space.keysPending.elsewhere')}</p>
          )}
        </Notice>
      ) : pendingKeys ? (
        <Notice tone="warn" live>
          <b>{t('space.keysPending.title')}</b>
          <p>{t('space.keysPending.body')}</p>
        </Notice>
      ) : null}
      {toReseal > 0 && !keysAwaitReplacement(detail) ? (
        <Notice tone="warn" live>
          <b>{t('space.reseal.title', { count: toReseal })}</b>
          <p>{t('space.reseal.body')}</p>
          <Progress progress={replacing} />
          {actions.resealItems ? (
            <div className="actions">
              <Button variant="primary" isDisabled={busy || replacing !== null} onPress={actions.resealItems}>
                {t('space.reseal.run')}
              </Button>
            </div>
          ) : null}
        </Notice>
      ) : null}
      {resealed ? (
        <Notice tone="info" live>
          <b>{t('space.reseal.done', { rewritten: resealed.rewritten })}</b>
          {resealed.stuck > 0 ? <p>{t('space.reseal.stuck', { stuck: resealed.stuck })}</p> : null}
          {resealed.unpublished ? <p>{t('space.keys.unlisted')}</p> : null}
        </Notice>
      ) : null}
      {replaced ? (
        <Notice tone="info" live>
          <b>{t('space.keys.done', { rewritten: replaced.rewritten })}</b>
          {replaced.held > 0 ? <p>{t('space.keys.held', { held: replaced.held })}</p> : null}
          {replaced.setAside ? <p>{t('space.keys.setAside', { count: replaced.setAside })}</p> : null}
          {replaced.unpublished ? <p>{t('space.keys.unlisted')}</p> : null}
        </Notice>
      ) : null}
      {offboarded ? (
        <Notice tone="warn" live>
          <b>{t('space.offboarded.title', { name: offboarded.name })}</b>
          <p>
            {exposed.length === 0
              ? t('space.offboarded.none')
              : t('space.offboarded.exposed', {
                  collections: exposed.length,
                  items: exposed.reduce((sum, e) => sum + e.liveItems, 0),
                })}
          </p>
          {offboarded.outcome.keysPending && !replaced && (pendingKeys || keysAwaitReplacement(detail)) ? (
            <p>{t('space.offboarded.keys')}</p>
          ) : null}
        </Notice>
      ) : null}

      {confirming ? (
        <ConfirmPanel
          state={confirming}
          busy={busy}
          cryptoAvailable={cryptoAvailable}
          onConfirm={actions.confirm}
          onCancel={actions.cancelConfirm}
        />
      ) : null}

      {/* Before the check, and before joining, the page knows neither the people nor the collections:
          empty lists would say there are none. */}
      {waiting ? <p className="hint">{t('space.detail.afterCheck')}</p> : (
      <section className="card" aria-labelledby="h-members">
        <div className="card-head">
          <h2 id="h-members">{t('space.members.title')}</h2>
        </div>
        <div className="table-wrap">
          <table className="tbl folds">
            <thead>
              <tr>
                <th scope="col">{t('space.members.member')}</th>
                <th scope="col">{t('space.members.role')}</th>
                <th scope="col">{t('space.members.status')}</th>
                <th scope="col">
                  <span className="sr">{t('table.actions')}</span>
                </th>
              </tr>
            </thead>
            <tbody>
              {members.map((member) => {
                const isMe = member.user === me.user;
                const name = member.name || member.email || (isMe ? t('space.members.you') : '');
                const unverified = detail.unverified?.find((u) => u.user === member.user);
                const compareWith = unverified?.compare
                  ? members.find((m) => m.user === unverified.compare)
                  : undefined;
                const compareName = compareWith ? compareWith.name || compareWith.email : '';
                return (
                  <tr key={member.user}>
                    <td>
                      <div>{name}</div>
                      <div className="hint">{member.email}</div>
                    </td>
                    <td>
                      {t(`space.role.${member.role}`)}
                      {member.role === 'custom' && member.custom.length > 0 ? (
                        <div className="hint">
                          {member.custom.map((p) => t(`space.custom.${p}`)).join(', ')}
                        </div>
                      ) : null}
                    </td>
                    <td>
                      <span className={member.state === 'confirmed' && !member.erased ? 'tag ok' : 'tag warn'}>
                        {member.erased
                          ? t('space.members.erasedState')
                          : t(chained && member.state === 'revoked' ? 'space.state.declined' : `space.state.${member.state}`)}
                      </span>
                      {member.needsReconfirmation ? (
                        <span className="tag warn">{t('space.members.reconfirm')}</span>
                      ) : null}
                      {unverified && !member.erased ? (
                        <span className="tag warn">{t('space.members.untraced')}</span>
                      ) : null}
                    </td>
                    <td>
                      <div className="actions">
                        {isMe && member.state === 'invited' ? (
                          <Button size="small" variant="primary" isDisabled={busy} onPress={actions.accept}>
                            {t('space.members.accept')}
                          </Button>
                        ) : null}
                        {isMe && actions.leave && !onlyOwner ? (
                          <Button
                            size="small"
                            variant="danger"
                            isDisabled={busy}
                            onPress={() => offboarding.ask({ kind: member.state === 'confirmed' ? 'leave' : 'decline' })}
                          >
                            {t(member.state === 'confirmed' ? 'space.leave' : 'space.decline')}
                          </Button>
                        ) : null}
                        {!isMe && manage && unverified && !member.erased ? (
                          <>
                            {compareWith && actions.startPin ? (
                              <Button
                                size="small"
                                aria-label={t('space.members.compareFor', { name: compareName })}
                                onPress={() => actions.startPin?.(compareWith)}
                              >
                                {t('space.members.compare')}
                              </Button>
                            ) : null}
                          </>
                        ) : null}
                        {!isMe &&
                        manage &&
                        !member.erased &&
                        (member.state === 'accepted' || member.needsReconfirmation || unverified) ? (
                          <Button
                            size="small"
                            variant="primary"
                            aria-label={t('space.members.confirmFor', { name })}
                            onPress={() => actions.startConfirm(member)}
                          >
                            {t('space.members.confirm')}
                          </Button>
                        ) : null}
                        {!isMe && manage && !member.erased && member.state !== 'revoked' ? (
                          <>
                            <Button
                              size="small"
                              aria-label={t('space.members.roleFor', { name })}
                              onPress={() => setEditing(member.user)}
                            >
                              {t('space.members.changeRole')}
                            </Button>
                            {/* A space with a chain has one way out, a removal */}
                            {chained ? null : (
                              <Button
                                size="small"
                                aria-label={t('space.members.revokeFor', { name })}
                                onPress={() => offboarding.ask({ kind: 'revoke', member })}
                              >
                                {t('space.members.revoke')}
                              </Button>
                            )}
                          </>
                        ) : null}
                        {!isMe && manage && !chained && !member.erased && member.state === 'revoked' ? (
                          <Button
                            size="small"
                            aria-label={t('space.members.restoreFor', { name })}
                            isDisabled={busy}
                            onPress={() => actions.restore(member.user)}
                          >
                            {t('action.restore')}
                          </Button>
                        ) : null}
                        {!isMe && manage ? (
                          <Button
                            size="small"
                            variant="danger"
                            aria-label={t('space.members.removeFor', { name })}
                            onPress={() => offboarding.ask({ kind: 'remove', member })}
                          >
                            {t('space.members.remove')}
                          </Button>
                        ) : null}
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
        {editing
          ? (() => {
              const member = members.find((m) => m.user === editing);
              return member ? (
                <RoleEditor
                  key={member.user}
                  member={member}
                  busy={busy}
                  onCancel={() => setEditing(null)}
                  onSave={async (role, custom) => {
                    const saved = await succeeded(actions.changeRole(member.user, role, custom));
                    if (saved) setEditing(null);
                    return saved;
                  }}
                />
              ) : null;
            })()
          : null}
        {detail.trust?.kind === 'verified' && manage ? (
          <p className="hint">{t('space.chain.unsupported')}</p>
        ) : null}
        {onlyOwner && members.length > 1 ? <p className="hint">{t('space.leave.onlyOwner')}</p> : null}
        {inviting && manage && !waiting ? (
          <InviteForm
            detail={detail}
            busy={busy}
            onInvite={async (input) => {
              const sent = await succeeded(actions.invite(input));
              if (sent) setInviting(false);
              return sent;
            }}
          />
        ) : null}
      </section>
      )}

      {me.state === 'confirmed' && !waiting ? (
        <SpaceStructure detail={detail} busy={busy} error={error} actions={actions} />
      ) : null}

      <ConfirmDialog
        isOpen={offboard !== null}
        onOpenChange={(open) => {
          if (!open) offboarding.close();
        }}
        title={t(OFFBOARD[offboard?.kind ?? 'remove'].title, { name: offboard?.member ? memberLabel(members, offboard.member.user) : '' })}
        confirmLabel={t(OFFBOARD[offboard?.kind ?? 'remove'].button)}
        pending={busy}
        error={offboarding.tried && error ? t(error.id, error.values) : undefined}
        onConfirm={() => void offboarding.confirm()}
      >
        <p>{t(OFFBOARD[offboard?.kind ?? 'remove'].body)}</p>
      </ConfirmDialog>
    </>
  );
}
