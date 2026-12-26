import { keepPreviousData, useInfiniteQuery, useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useMemo, useState } from 'react';
import type { AdminInvite, AdminSpace, AdminUser, InviteIssued } from '@/api/admin';
import { readEvery } from '@/app/readEvery';
import { session } from '@/app/services';
import { useSessionState } from '@/app/session';
import { type MessageId, useT } from '@/i18n';
import { Button } from '@/ui/Button';
import { ConfirmDialog } from '@/ui/ConfirmDialog';
import { CopyButton } from '@/ui/CopyButton';
import { Notice } from '@/ui/Notice';
import { RowMenu, type RowMenuItem } from '@/ui/RowMenu';
import { admin } from './client';
import { relative } from './format';
import { useReauth } from './reauth';
import { ErrorNotice, LoadFailed, Loading, PageHead, SelectBox, TextBox } from './ui';

export type UserAction = 'allow' | 'give-back' | 'sign-out' | 'disable' | 'enable' | 'reset-two-step' | 'erase' | 'cancel-erasure';
export type InviteAction = 'resend' | 'revoke';

/** What is asked about first: it cuts someone off, or can't be undone. */
const ASKS = {
  allow: {
    title: 'admin.users.allow.title',
    body: ['admin.users.allow.body', 'admin.users.allow.removed', 'admin.users.allow.devices'],
    confirm: 'admin.users.allow',
  },
  'give-back': { title: 'admin.users.giveBack.title', body: ['admin.users.giveBack.body'], confirm: 'admin.users.giveBack' },
  'sign-out': { title: 'admin.users.signOut.title', body: ['admin.users.signOut.body'], confirm: 'admin.users.signOut' },
  disable: { title: 'admin.users.disable.title', body: ['admin.users.disable.body'], confirm: 'admin.users.disable' },
  'reset-two-step': {
    title: 'admin.users.resetTwoStep.title',
    body: ['admin.users.resetTwoStep.body'],
    confirm: 'admin.users.resetTwoStep',
  },
  erase: { title: 'admin.users.erase.title', body: ['admin.users.erase.body', 'admin.users.erase.copy'], confirm: 'admin.users.erase' },
} satisfies Partial<Record<UserAction, { title: MessageId; body: MessageId[]; confirm: MessageId }>>;

type Asked = { action: keyof typeof ASKS; user: AdminUser };

/** The server refuses to allow an account nobody could then sign in to: said instead of asked. */
function nobodyCouldSignIn({ action, user }: Asked): boolean {
  return action === 'allow' && user.canAllow === false;
}

/** Both end every session, which can shut a kept account for good: it may have no password here. */
const KEPT_BODY: Partial<Record<UserAction, MessageId>> = {
  'sign-out': 'admin.users.signOut.kept',
  disable: 'admin.users.disable.kept',
};

/** What to read before an action. */
function bodyOf(asked: Asked): MessageId[] {
  if (nobodyCouldSignIn(asked)) return ['admin.users.allow.nobody'];
  const kept = typeof asked.user.keptFrom === 'string' ? KEPT_BODY[asked.action] : undefined;
  return kept ? [kept] : ASKS[asked.action].body;
}

/** What the words about an account are filled in with. */
function valuesFor(user: AdminUser) {
  return { who: user.name ?? user.email, host: hostOf(user.keptFrom ?? ''), n: user.devices };
}

/** The host of a server's address, or the address itself where it isn't a URL. */
function hostOf(address: string): string {
  try {
    return new URL(address).host || address;
  } catch {
    return address;
  }
}

function UserRow({
  user,
  self,
  now,
  busy,
  onAction,
}: {
  user: AdminUser;
  /** The admin's own row: nothing there may cut them off or take their rights. */
  self: boolean;
  now?: number | undefined;
  busy?: boolean | undefined;
  onAction: (action: UserAction, user: AdminUser) => void;
}) {
  const t = useT();
  const who = user.name ?? user.email;
  const disabled = user.disabledAt !== null;
  const item = (action: UserAction, label: MessageId, danger?: boolean): RowMenuItem => ({
    id: action,
    label: t(label, valuesFor(user)),
    ...(danger ? { danger } : {}),
    onAction: () => onAction(action, user),
  });
  const kept = typeof user.keptFrom === 'string';
  const items = self
    ? [item('sign-out', 'admin.users.signOut')]
    : [
        ...(kept ? [item('allow', 'admin.users.allow')] : []),
        ...(kept && user.canReturn ? [item('give-back', 'admin.users.giveBack')] : []),
        ...(user.erasurePending
          ? // Signing in is refused while the deletion is pending, so only this cancels it.
            [item('cancel-erasure', 'admin.users.cancelErasure')]
          : disabled
            ? [item('enable', 'admin.users.enable')]
            : [
                item('sign-out', 'admin.users.signOut'),
                item('disable', 'admin.users.disable'),
                ...(user.twoStep ? [item('reset-two-step', 'admin.users.resetTwoStep')] : []),
              ]),
        item('erase', 'admin.users.erase', true),
      ];
  return (
    <tr>
      <td>
        <div>{who}</div>
        <div className="adm-cell-sub">
          {user.name ? user.email : ''}
          {self ? ` · ${t('admin.users.you')}` : ''}
          {user.role === 'admin' ? ` · ${t('admin.users.admin')}` : ''}
          {disabled ? ` · ${t('admin.users.disabled')}` : ''}
          {user.erasurePending ? ` · ${t('admin.users.erasurePending')}` : ''}
          {kept ? ` · ${user.keptFrom ? t('admin.users.keptFrom', { host: hostOf(user.keptFrom) }) : t('admin.users.keptFromGone')}` : ''}
        </div>
      </td>
      {/* On a phone each row is a card with no column titles: the cells say what they are. */}
      <td data-label={t('admin.users.col.twoStep')}>
        {user.twoStep ? (
          <span className="tag ok">{t('admin.users.twoStep.on')}</span>
        ) : (
          <span className="tag warn">{t('admin.users.twoStep.none')}</span>
        )}
      </td>
      <td className="adm-num" data-label={t('admin.users.col.devices')}>
        {user.devices}
      </td>
      <td data-label={t('admin.users.col.active')}>
        {user.lastSeenAt === null ? t('admin.users.never') : relative(user.lastSeenAt, now)}
      </td>
      <td>
        <div className="actions adm-row-actions">
          <RowMenu label={t('admin.users.actionFor', { action: t('table.actions'), who })} items={items} isDisabled={busy} />
        </div>
      </td>
    </tr>
  );
}

function OwnerPanel({
  space,
  candidates,
  onConfirm,
  onCancel,
}: {
  space: AdminSpace;
  candidates: AdminUser[];
  onConfirm: (userId: string) => void | Promise<void>;
  onCancel: () => void;
}) {
  const t = useT();
  const [pick, setPick] = useState(candidates[0]?.id ?? '');
  return (
    <div className="adm-pad" role="group" aria-label={t('admin.users.owner.title')}>
      <SelectBox
        label={t('admin.users.owner.new', { space: space.id.slice(0, 8) })}
        value={pick}
        onChange={setPick}
        hint={t('admin.users.owner.hint')}
        options={candidates.map((user) => ({ value: user.id, label: user.name ?? user.email }))}
      />
      <div className="actions">
        <Button size="small" onPress={onCancel}>
          {t('action.cancel')}
        </Button>
        <Button size="small" variant="primary" isDisabled={pick === ''} onPress={() => onConfirm(pick)}>
          {t('admin.users.owner.confirm')}
        </Button>
      </div>
    </div>
  );
}

/** What the server did with a new invitation, and the link it will not show again. */
function Issued({ issued }: { issued: InviteIssued }) {
  const t = useT();
  return (
    <Notice tone={issued.mailed ? 'info' : 'warn'} live>
      <p>
        <b>{t('admin.invites.issued', { email: issued.invite.email })}</b>{' '}
        {issued.mailed ? t('admin.invites.mailed') : t('admin.invites.notMailed')}
      </p>
      <div className="with-action">
        <span className="mono">{issued.link}</span>
        <CopyButton value={issued.link} label={t('admin.invites.copy')} secret />
      </div>
    </Notice>
  );
}

function inviteState(invite: AdminInvite): MessageId | null {
  if (invite.accepted) return 'admin.invites.accepted';
  return invite.pending ? null : 'admin.invites.expired';
}

export interface UsersViewProps {
  users: AdminUser[];
  total: number;
  invites: AdminInvite[];
  /** The invitation just made or sent again, with its link. */
  issued?: InviteIssued | undefined;
  spaces: AdminSpace[];
  /** The signed-in admin's own id. */
  me?: string | undefined;
  search: string;
  onSearch: (value: string) => void;
  /** These three may answer false when the request failed: the form then keeps what was typed. */
  onInvite: (email: string) => Promise<boolean> | void;
  onInviteAction: (action: InviteAction, invite: AdminInvite) => void;
  onAction: (action: UserAction, user: AdminUser) => Promise<boolean> | void;
  onChangeOwner: (space: AdminSpace, userId: string) => Promise<boolean> | void;
  /** The space whose last change of owner was only queued: its owners must sign it (a chained space). */
  ownerQueuedFor?: string | undefined;
  hasMore?: boolean;
  onMore?: () => void;
  busy?: boolean;
  error?: unknown;
  now?: number;
}

/**
 * The server's own rule for an address: one @, text before it, a dot in the domain, no spaces.
 * It takes what a stricter parser would not, such as ada@bücher.de.
 */
export function isEmail(value: string): boolean {
  const parts = value.split('@');
  if (parts.length !== 2 || /\s/.test(value)) return false;
  const [local = '', domain = ''] = parts;
  return local !== '' && domain.includes('.') && !domain.startsWith('.') && !domain.endsWith('.');
}

/** Users, invitations and spaces. Takes data and callbacks, no router and no network. */
export function UsersView(props: UsersViewProps) {
  const { users, spaces, now } = props;
  const t = useT();
  const [email, setEmail] = useState('');
  const [asked, setAsked] = useState<Asked | null>(null);
  const [ownerOf, setOwnerOf] = useState<AdminSpace | null>(null);
  const candidates = useMemo(() => users.filter((user) => user.disabledAt === null), [users]);

  // Checked as it is typed: an address that is not one shows its error and blocks Invite.
  const address = email.trim();
  const valid = isEmail(address);
  const emailError: MessageId | undefined = address !== '' && !valid ? 'error.email' : undefined;

  async function invite(): Promise<void> {
    if (!valid) return;
    const done = await props.onInvite(address);
    if (done === false) return;
    setEmail('');
  }

  return (
    <>
      <PageHead
        title={t('admin.users')}
        lede={t('admin.users.lede')}
        actions={
          <form
            className="adm-invite"
            noValidate
            onSubmit={(event) => {
              event.preventDefault();
              void invite();
            }}
          >
            <TextBox
              label={t('admin.users.invite.label')}
              type="email"
              value={email}
              onChange={setEmail}
              placeholder="name@example.co"
              inputMode="email"
              required
              error={emailError}
              autoComplete="off"
            />
            <Button type="submit" variant="primary" isDisabled={props.busy || !valid}>
              {t('admin.users.invite.submit')}
            </Button>
          </form>
        }
      />

      {props.error ? <ErrorNotice error={props.error} /> : null}
      {props.issued ? <Issued issued={props.issued} /> : null}

      <section className="card" aria-labelledby="h-users">
        <div className="adm-head">
          <h2 id="h-users">{t('admin.users.heading')}</h2>
          <span className="hint">{t('admin.users.count', { total: props.total, shown: users.length })}</span>
        </div>
        <div className="adm-pad">
          <TextBox
            label={t('admin.users.search')}
            type="search"
            value={props.search}
            onChange={props.onSearch}
            placeholder={t('ph.searchUsers')}
          />
        </div>
        {users.length === 0 ? (
          <p className="empty">{t('admin.users.none')}</p>
        ) : (
          // It scrolls sideways when narrow, so the keyboard can reach it (WCAG 2.1.1).
          <div className="table-wrap" role="region" aria-label={t('admin.table.label', { name: t('admin.users.heading') })} tabIndex={0}>
            <table className="tbl folds">
              <thead>
                <tr>
                  <th scope="col">{t('admin.users.col.user')}</th>
                  <th scope="col">{t('admin.users.col.twoStep')}</th>
                  <th scope="col" className="adm-num">
                    {t('admin.users.col.devices')}
                  </th>
                  <th scope="col">{t('admin.users.col.active')}</th>
                  <th scope="col">
                    <span className="sr">{t('table.actions')}</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {users.map((user) => (
                  <UserRow
                    key={user.id}
                    user={user}
                    self={user.id === props.me}
                    now={now}
                    busy={props.busy}
                    onAction={(action, target) => {
                      if (action === 'enable' || action === 'cancel-erasure') props.onAction(action, target);
                      else setAsked({ action, user: target });
                    }}
                  />
                ))}
              </tbody>
            </table>
          </div>
        )}
        {props.hasMore ? (
          <div className="adm-pad">
            <Button size="small" onPress={props.onMore}>
              {t('admin.users.more')}
            </Button>
          </div>
        ) : null}
        <p className="hint adm-pad">{t('admin.users.deviceNote')}</p>
      </section>

      <section className="card" aria-labelledby="h-invites">
        <div className="adm-head">
          <h2 id="h-invites">{t('admin.invites.title')}</h2>
        </div>
        {props.invites.length === 0 ? (
          <p className="empty">{t('admin.invites.none')}</p>
        ) : (
          props.invites.map((invite) => {
            const state = inviteState(invite);
            return (
              <div className="row" key={invite.id}>
                <div className="grow">
                  <div>{invite.email}</div>
                  <div className="hint">
                    {state
                      ? t(state)
                      : t('admin.invites.sentOf', {
                          count: invite.sent,
                          when: relative(invite.expiresAt, now),
                        })}
                  </div>
                </div>
                {invite.pending ? (
                  <>
                    <Button
                      size="small"
                      isDisabled={props.busy}
                      aria-label={t('admin.users.actionFor', { action: t('admin.users.resend'), who: invite.email })}
                      onPress={() => props.onInviteAction('resend', invite)}
                    >
                      {t('admin.users.resend')}
                    </Button>
                    <Button
                      size="small"
                      isDisabled={props.busy}
                      aria-label={t('admin.users.actionFor', { action: t('admin.users.revoke'), who: invite.email })}
                      onPress={() => props.onInviteAction('revoke', invite)}
                    >
                      {t('admin.users.revoke')}
                    </Button>
                  </>
                ) : null}
              </div>
            );
          })
        )}
      </section>

      <section className="card" aria-labelledby="h-spaces">
        <div className="adm-head">
          <h2 id="h-spaces">{t('admin.users.spaces')}</h2>
        </div>
        {spaces.length === 0 ? (
          <p className="empty">{t('admin.users.spaces.none')}</p>
        ) : (
          // It scrolls sideways when narrow, so the keyboard can reach it (WCAG 2.1.1).
          <div className="table-wrap" role="region" aria-label={t('admin.table.label', { name: t('admin.users.spaces') })} tabIndex={0}>
            <table className="tbl adm-pinned">
              <thead>
                <tr>
                  <th scope="col">{t('admin.users.col.space')}</th>
                  <th scope="col">{t('admin.users.col.owners')}</th>
                  <th scope="col">{t('admin.users.col.members')}</th>
                  <th scope="col" className="adm-num">
                    {t('admin.users.col.items')}
                  </th>
                  <th scope="col">{t('admin.users.col.keys')}</th>
                  <th scope="col">
                    <span className="sr">{t('table.actions')}</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {spaces.map((space) => {
                  const name = space.id.slice(0, 8);
                  return (
                    <tr key={space.id}>
                      <td className="mono">{name}</td>
                      <td>{space.owners.map((owner) => owner.email).join(', ')}</td>
                      <td>{t('admin.users.members.confirmed', { confirmed: space.confirmed, members: space.members })}</td>
                      <td className="adm-num">{space.liveItems}</td>
                      <td>
                        {space.keysPendingSince === null ? (
                          t('admin.users.keys.ok')
                        ) : (
                          <span className="tag warn">{t('admin.users.keys.waiting')}</span>
                        )}
                      </td>
                      <td>
                        <div className="adm-row-actions">
                          <Button
                            size="small"
                            aria-label={t('admin.users.owner.change', { space: name })}
                            onPress={() => setOwnerOf(space)}
                          >
                            {t('admin.users.owner.changeShort')}
                          </Button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
        {props.ownerQueuedFor ? (
          <div className="adm-pad">
            <Notice tone="info" live>
              <p>{t('admin.users.owner.queued', { space: props.ownerQueuedFor.slice(0, 8) })}</p>
            </Notice>
          </div>
        ) : null}
        <p className="hint adm-pad">{t('admin.users.spaces.nameNote')}</p>
        {ownerOf ? (
          <OwnerPanel
            space={ownerOf}
            candidates={candidates}
            onCancel={() => setOwnerOf(null)}
            onConfirm={async (userId) => {
              const done = await props.onChangeOwner(ownerOf, userId);
              if (done === false) return;
              setOwnerOf(null);
            }}
          />
        ) : null}
      </section>

      <ConfirmDialog
        isOpen={asked !== null}
        onOpenChange={(open) => {
          if (!open) setAsked(null);
        }}
        title={asked ? t(ASKS[asked.action].title, valuesFor(asked.user)) : ''}
        confirmLabel={asked ? t(ASKS[asked.action].confirm, valuesFor(asked.user)) : ''}
        pending={props.busy}
        blocked={asked !== null && nobodyCouldSignIn(asked)}
        onConfirm={async () => {
          if (asked && (await props.onAction(asked.action, asked.user)) === false) return;
          setAsked(null);
        }}
      >
        {asked
          ? bodyOf(asked).map((id) => <p key={id}>{t(id, valuesFor(asked.user))}</p>)
          : null}
        {props.error ? <ErrorNotice error={props.error} /> : null}
      </ConfirmDialog>
    </>
  );
}

const PAGE = 50;

// What a request answers the form with: the error itself is shown from the mutation.
const ok = () => true;
const failed = () => false;

export default function Users() {
  const queryClient = useQueryClient();
  const [search, setSearch] = useState('');
  const [issued, setIssued] = useState<InviteIssued | undefined>();
  const me = useSessionState(session).userId;
  const { guard, dialog } = useReauth(admin);
  const users = useInfiniteQuery({
    queryKey: ['admin', 'users', search],
    // Someone may be signing up with an invitation made here a moment ago.
    refetchInterval: readEvery(30_000),
    queryFn: ({ pageParam }) =>
      admin.users({ search: search === '' ? undefined : search, limit: PAGE, offset: pageParam }),
    initialPageParam: 0,
    // Keep the list on screen while a new search loads, so the search box stays mounted.
    placeholderData: keepPreviousData,
    getNextPageParam: (last, pages) => {
      const shown = pages.reduce((sum, page) => sum + page.users.length, 0);
      return shown < last.total && last.users.length > 0 ? shown : undefined;
    },
  });
  const spaces = useQuery({ queryKey: ['admin', 'spaces'], queryFn: () => admin.spaces({ limit: 200 }) });
  const invites = useQuery({
    queryKey: ['admin', 'invitations'],
    queryFn: () => admin.invitations(),
    refetchInterval: readEvery(30_000),
  });

  const refresh = () => queryClient.invalidateQueries({ queryKey: ['admin'] });
  const act = useMutation({
    mutationFn: ({ action, user }: { action: UserAction; user: AdminUser }) =>
      guard((token) => {
        switch (action) {
          case 'allow':
            return admin.allowUser(user.id, token);
          case 'give-back':
            return admin.giveBackUser(user.id, token);
          case 'sign-out':
            return admin.signOutEverywhere(user.id, token);
          case 'disable':
            return admin.setDisabled(user.id, true, token);
          case 'enable':
            return admin.setDisabled(user.id, false, token);
          case 'reset-two-step':
            return admin.resetTwoStep(user.id, token);
          case 'erase':
            return admin.eraseUser(user.id, token);
          case 'cancel-erasure':
            return admin.cancelErasure(user.id, token);
        }
      }),
    onSuccess: refresh,
  });
  const invite = useMutation({
    mutationFn: (email: string) => guard((token) => admin.invite(email, token)),
    onSuccess: (result) => {
      setIssued(result);
      return refresh();
    },
  });
  const inviteAct = useMutation({
    mutationFn: ({ action, target }: { action: InviteAction; target: AdminInvite }) =>
      guard(async (token) => {
        if (action === 'revoke') {
          await admin.revokeInvitation(target.id, token);
          return undefined;
        }
        return admin.resendInvitation(target.id, token);
      }),
    onSuccess: (result) => {
      setIssued(result);
      return refresh();
    },
  });
  const [ownerQueuedFor, setOwnerQueuedFor] = useState<string | undefined>(undefined);
  const owner = useMutation({
    mutationFn: ({ space, userId }: { space: AdminSpace; userId: string }) =>
      guard((token) => admin.changeOwner(space.id, { newOwner: userId }, token)),
    onSuccess: (result, { space }) => {
      // On a chained space the change is queued for its owners to sign: said, not shown as done.
      setOwnerQueuedFor(result.ownerChangeQueued === true ? space.id : undefined);
      return refresh();
    },
  });

  const pages = users.data?.pages ?? [];
  const list = pages.flatMap((page) => page.users);
  if (users.isPending) return <Loading />;
  if (!users.data) return <LoadFailed title="admin.users" error={users.error} retrying={users.isFetching} onRetry={() => void users.refetch()} />;
  return (
    <>
      <UsersView
        users={list}
        total={pages[0]?.total ?? list.length}
        invites={invites.data ?? []}
        issued={issued}
        spaces={spaces.data?.spaces ?? []}
        me={me ?? undefined}
        search={search}
        onSearch={setSearch}
        onInvite={(email) => invite.mutateAsync(email).then(ok, failed)}
        onInviteAction={(action, target) => inviteAct.mutate({ action, target })}
        onAction={(action, user) => act.mutateAsync({ action, user }).then(ok, failed)}
        onChangeOwner={(space, userId) => owner.mutateAsync({ space, userId }).then(ok, failed)}
        ownerQueuedFor={ownerQueuedFor}
        hasMore={users.hasNextPage}
        onMore={() => void users.fetchNextPage()}
        busy={act.isPending || invite.isPending || inviteAct.isPending || owner.isPending}
        error={users.error ?? spaces.error ?? invites.error ?? act.error ?? invite.error ?? inviteAct.error ?? owner.error}
      />
      {dialog}
    </>
  );
}
