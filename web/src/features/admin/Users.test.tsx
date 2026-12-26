import { cleanup, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { renderWithIntl } from '@/test/render';
import { ADMIN_OVERVIEW, NOW, SPACES, USERS, invite } from './fixtures';
import { AttentionCard, attentionFrom, federationAttention } from './Overview';
import { type UsersViewProps, UsersView, isEmail } from './Users';

function view(props: Partial<UsersViewProps> = {}) {
  const handlers = {
    onSearch: vi.fn(),
    onInvite: vi.fn(),
    onInviteAction: vi.fn(),
    onAction: vi.fn(),
    onChangeOwner: vi.fn(),
  };
  renderWithIntl(
    <UsersView
      users={USERS}
      total={42}
      invites={[invite()]}
      spaces={SPACES}
      search=""
      now={NOW}
      {...handlers}
      {...props}
    />,
  );
  return handlers;
}

/** Opens the actions menu of a person's row. */
const openMenu = (who: string) => userEvent.setup().click(screen.getByRole('button', { name: `Actions: ${who}` }));

describe('UsersView', () => {
  it('lists the users with their two-step, devices and last sign-in', async () => {
    view();
    expect(screen.getByText('42 in all, showing 4')).toBeInTheDocument();
    const riley = screen.getByRole('row', { name: /Riley Moss/ });
    expect(within(riley).getByText('None')).toBeInTheDocument();
    const sam = screen.getByRole('row', { name: /Sam Rivera/ });
    expect(within(sam).getByText('On')).toBeInTheDocument();
    expect(within(sam).getByText(/admin/)).toBeInTheDocument();
    expect(within(sam).getByText('4')).toBeInTheDocument();
    const ana = screen.getByRole('row', { name: /ana@example.co/ });
    expect(within(ana).getByText(/disabled/)).toBeInTheDocument();
    expect(within(ana).getByText('Never')).toBeInTheDocument();
    await openMenu('ana@example.co');
    expect(screen.getByRole('menuitem', { name: 'Enable' })).toBeInTheDocument();
    expect(screen.queryByRole('menuitem', { name: 'Sign out everywhere' })).not.toBeInTheDocument();
  });

  it('offers to cancel the deletion of an account awaiting it, and nothing else but erasing', async () => {
    const waiting = { ...(USERS[1] as (typeof USERS)[number]), erasurePending: true };
    const { onAction } = view({ users: [waiting] });
    const row = screen.getByRole('row', { name: /Jordan Lee/ });
    expect(within(row).getByText(/awaiting deletion/)).toBeInTheDocument();
    await openMenu('Jordan Lee');
    expect(screen.queryByRole('menuitem', { name: 'Sign out everywhere' })).not.toBeInTheDocument();
    expect(screen.queryByRole('menuitem', { name: 'Disable' })).not.toBeInTheDocument();
    await userEvent.setup().click(screen.getByRole('menuitem', { name: 'Cancel deletion' }));
    expect(onAction).toHaveBeenCalledWith('cancel-erasure', waiting);
  });

  it('does not offer to cancel a deletion that is not pending', async () => {
    view();
    await openMenu('Jordan Lee');
    expect(screen.queryByRole('menuitem', { name: /Cancel deletion/ })).not.toBeInTheDocument();
  });

  it.each([
    ['Sign out everywhere', 'sign-out', 'Sign Jordan Lee out everywhere?'],
    ['Disable', 'disable', 'Disable Jordan Lee?'],
    ['Reset two-step', 'reset-two-step', 'Reset two-step for Jordan Lee?'],
  ])('asks before "%s", naming the person, and only then acts', async (item, action, title) => {
    const { onAction } = view();
    const user = userEvent.setup();
    await openMenu('Jordan Lee');
    await user.click(screen.getByRole('menuitem', { name: item }));
    expect(onAction).not.toHaveBeenCalled();
    const dialog = await screen.findByRole('dialog');
    expect(within(dialog).getByRole('heading', { name: title })).toBeInTheDocument();
    await user.click(within(dialog).getByRole('button', { name: item }));
    expect(onAction).toHaveBeenCalledWith(action, USERS[1]);
  });

  it('says which account was kept from another server and asks before allowing it', async () => {
    const kept = { ...(USERS[1] as (typeof USERS)[number]), keptFrom: 'https://vault.example.org:8443' };
    const { onAction } = view({ users: [kept] });
    const row = screen.getByRole('row', { name: /Jordan Lee/ });
    expect(within(row).getByText(/Kept from vault\.example\.org:8443/)).toBeInTheDocument();
    const user = userEvent.setup();
    await openMenu('Jordan Lee');
    await user.click(screen.getByRole('menuitem', { name: 'Allow an account here' }));
    expect(onAction).not.toHaveBeenCalled();
    const dialog = await screen.findByRole('dialog');
    expect(within(dialog).getByText(/Its passkeys, single sign-on links, Recovery Kit and emergency contacts are removed\./)).toBeInTheDocument();
    expect(within(dialog).getByText(/already listed on it keeps? working\./)).toBeInTheDocument();
    await user.click(within(dialog).getByRole('button', { name: 'Allow an account here' }));
    expect(onAction).toHaveBeenCalledWith('allow', kept);
  });

  it.each([
    ['Sign out everywhere'],
    ['Disable'],
  ])('warns that %s can shut a kept account for good', async (entry) => {
    const kept = { ...(USERS[1] as (typeof USERS)[number]), keptFrom: '', canAllow: true };
    view({ users: [kept] });
    const user = userEvent.setup();
    await openMenu('Jordan Lee');
    await user.click(screen.getByRole('menuitem', { name: entry }));
    const dialog = await screen.findByRole('dialog');
    expect(within(dialog).getByText(/kept from another server.*nobody can sign in to it (again|even after)/)).toBeInTheDocument();
    expect(within(dialog).queryByText(/They can sign in again|until you enable/)).not.toBeInTheDocument();
  });

  it('says why a kept account nobody could sign in to is not allowed', async () => {
    const kept = { ...(USERS[1] as (typeof USERS)[number]), keptFrom: 'https://vault.example.org:8443', canAllow: false };
    const { onAction } = view({ users: [kept] });
    const user = userEvent.setup();
    await openMenu('Jordan Lee');
    await user.click(screen.getByRole('menuitem', { name: 'Allow an account here' }));
    const dialog = await screen.findByRole('dialog');
    expect(within(dialog).getByText(/Nobody could sign in to this account.*or delete the account\./)).toBeInTheDocument();
    expect(within(dialog).queryByText(/are removed/)).not.toBeInTheDocument();
    expect(within(dialog).getByRole('button', { name: 'Allow an account here' })).toBeDisabled();
    expect(onAction).not.toHaveBeenCalled();
  });

  it('gives a kept account back to its server only where that can be done', async () => {
    const kept = { ...(USERS[1] as (typeof USERS)[number]), keptFrom: 'https://vault.example.org:8443', canReturn: false };
    view({ users: [kept] });
    await openMenu('Jordan Lee');
    expect(screen.queryByRole('menuitem', { name: /look after it again/ })).not.toBeInTheDocument();
    cleanup();
    const back = { ...kept, canReturn: true };
    const { onAction } = view({ users: [back] });
    const user = userEvent.setup();
    await openMenu('Jordan Lee');
    await user.click(screen.getByRole('menuitem', { name: 'Let vault.example.org:8443 look after it again' }));
    expect(onAction).not.toHaveBeenCalled();
    const dialog = await screen.findByRole('dialog');
    expect(within(dialog).getByText(/again decides which devices can sign in.*including to what was saved here/)).toBeInTheDocument();
    await user.click(within(dialog).getByRole('button', { name: 'Let vault.example.org:8443 look after it again' }));
    expect(onAction).toHaveBeenCalledWith('give-back', back);
  });

  it('offers no two-step reset to someone with none', async () => {
    view();
    await openMenu('Riley Moss');
    expect(screen.queryByRole('menuitem', { name: 'Reset two-step' })).not.toBeInTheDocument();
  });

  it('offers nothing that would cut the admin off on their own row', async () => {
    view({ me: (USERS[1] as (typeof USERS)[number]).id });
    await openMenu('Jordan Lee');
    expect(screen.getAllByRole('menuitem').map((item) => item.textContent)).toEqual(['Sign out everywhere']);
  });

  it('asks before erasing and only then acts', async () => {
    const { onAction } = view();
    const user = userEvent.setup();
    await openMenu('Jordan Lee');
    await user.click(screen.getByRole('menuitem', { name: 'Erase' }));
    expect(onAction).not.toHaveBeenCalled();
    const dialog = await screen.findByRole('dialog');
    expect(within(dialog).getByRole('heading', { name: 'Erase Jordan Lee?' })).toBeInTheDocument();
    // It says what happens to a copy of another server's account.
    expect(within(dialog).getByText(/only the copy here is removed/)).toBeInTheDocument();
    await user.click(within(dialog).getByRole('button', { name: 'Erase' }));
    expect(onAction).toHaveBeenCalledWith('erase', USERS[1]);
  });

  it('takes an address with a non-ASCII domain, as the server does', async () => {
    const { onInvite } = view();
    const user = userEvent.setup();
    await user.type(screen.getByLabelText('Email to invite'), 'ada@bücher.de');
    expect(screen.queryByText(/Type an email address/)).not.toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Invite' }));
    expect(onInvite).toHaveBeenCalledWith('ada@bücher.de');
  });

  it('shows the email error as it is typed and keeps Invite off', async () => {
    const { onInvite } = view();
    const user = userEvent.setup();
    const invite = screen.getByRole('button', { name: 'Invite' });
    expect(invite).toBeDisabled();
    await user.type(screen.getByLabelText('Email to invite'), 'not-an-email');
    expect(screen.getByText(/Type an email address/)).toBeInTheDocument();
    expect(invite).toBeDisabled();
    expect(onInvite).not.toHaveBeenCalled();
  });

  it('checks the email before inviting', async () => {
    const { onInvite } = view();
    const user = userEvent.setup();
    const box = screen.getByLabelText('Email to invite');
    await user.type(box, 'not-an-email');
    expect(await screen.findByText(/Type an email address/)).toBeInTheDocument();
    expect(onInvite).not.toHaveBeenCalled();
    await user.clear(box);
    await user.type(box, 'new@example.co');
    await user.click(screen.getByRole('button', { name: 'Invite' }));
    expect(onInvite).toHaveBeenCalledWith('new@example.co');
    expect(box).toHaveValue('');
  });

  it('lists the waiting invitations and resends or revokes one', async () => {
    const pending = invite();
    const { onInviteAction } = view({ invites: [pending, invite({ id: 'i2', email: 'old@example.co', pending: false })] });
    expect(screen.getByText('Sent 1 time, expires in 5 days')).toBeInTheDocument();
    expect(screen.getByText('Expired')).toBeInTheDocument();
    const user = userEvent.setup();
    await user.click(screen.getByRole('button', { name: 'Resend: new@example.co' }));
    expect(onInviteAction).toHaveBeenLastCalledWith('resend', pending);
    await user.click(screen.getByRole('button', { name: 'Revoke: new@example.co' }));
    expect(onInviteAction).toHaveBeenLastCalledWith('revoke', pending);
    expect(screen.queryByRole('button', { name: 'Resend: old@example.co' })).not.toBeInTheDocument();
  });

  it('shows the link of a new invitation, and says when the mail did not go out', () => {
    view({
      issued: { invite: invite(), link: 'https://vault.example.org/invite/abc', mailed: false },
    });
    expect(screen.getByText('https://vault.example.org/invite/abc')).toBeInTheDocument();
    // The copy button has its own live region, so there is more than one status on the page: the
    // notice is the one that holds the words.
    const notice = screen.getByText(/couldn't send the email/).closest('[role="status"]');
    expect(notice).toHaveClass('warn');
  });

  it('lists the spaces by id, with their owners, members and keys', () => {
    view();
    const first = screen.getByRole('row', { name: /s1aaaaaa/ });
    expect(within(first).getByText('sam@example.co')).toBeInTheDocument();
    expect(within(first).getByText('5 of 6 confirmed')).toBeInTheDocument();
    const second = screen.getByRole('row', { name: /s2bbbbbb/ });
    expect(within(second).getByText('Waiting to be replaced')).toBeInTheDocument();
  });

  it('changes a space owner to one of the active users', async () => {
    const { onChangeOwner } = view();
    const user = userEvent.setup();
    await user.click(screen.getByRole('button', { name: 'Change owner of s1aaaaaa' }));
    await user.selectOptions(screen.getByLabelText('New owner of s1aaaaaa'), 'u1');
    await user.click(screen.getByRole('button', { name: 'Make owner' }));
    expect(onChangeOwner).toHaveBeenCalledWith(SPACES[0], 'u1');
  });

  it('offers more users when there are more', async () => {
    const onMore = vi.fn();
    view({ hasMore: true, onMore });
    await userEvent.setup().click(screen.getByRole('button', { name: 'Show more' }));
    expect(onMore).toHaveBeenCalled();
  });
});

describe('the overview', () => {
  it('counts what waits for the admin on the Federation page', () => {
    const vault = { heldPromotions: [], withdrawing: [], stoppedBy: [] };
    const overview = {
      self: { serverId: 'me' },
      vaults: [
        { ...vault, request: { by: 'a', at: 1 } },
        { ...vault, request: null, heldPromotions: [{ newHomeId: 'a', epoch: 2, at: 1 }] },
        { ...vault, request: null, heldPromotions: [{ newHomeId: 'a', epoch: 2, at: 1, split: true }] },
        { ...vault, request: null },
      ],
    } as unknown as Parameters<typeof federationAttention>[0];
    expect(federationAttention(overview)).toEqual([
      { kind: 'homes', count: 1 },
      { kind: 'promotions', count: 1 },
      { kind: 'offers', count: 1 },
    ]);
  });

  it('counts two homes only for a vault this server is the home of', () => {
    const vault = { heldPromotions: [], withdrawing: [], request: null };
    const stopped = (homeId: string, kept: string) => ({ ...vault, homeId, stoppedBy: [{ peerId: 'a', kept }] });
    const overview = {
      self: { serverId: 'me' },
      vaults: [stopped('me', 'home'), stopped('me', 'sends'), stopped('a', 'home'), stopped('a', 'own-account'), stopped('a', 'unsynced')],
    } as unknown as Parameters<typeof federationAttention>[0];
    expect(federationAttention(overview)).toEqual([{ kind: 'homes', count: 1 }]);
  });

  it('turns the counts into what needs a look', () => {
    expect(attentionFrom(ADMIN_OVERVIEW)).toEqual([
      { kind: 'overdue', count: 1 },
      { kind: 'requests', count: 2 },
      { kind: 'invited', count: 2 },
      { kind: 'disabled', count: 1 },
      { kind: 'mail', count: 1 },
    ]);
    expect(
      attentionFrom({ ...ADMIN_OVERVIEW, openRequests: 0, overdueRequests: 0, pendingInvites: 0, disabledUsers: 0, mailConfigured: true }),
    ).toEqual([]);
  });

  it('counts what needs a look, and says when the API is not there', () => {
    const { unmount } = renderWithIntl(
      <AttentionCard items={[{ kind: 'invited', count: 2 }, { kind: 'overdue', count: 1 }]} />,
    );
    expect(screen.getByText('2 invitations are still waiting')).toBeInTheDocument();
    expect(screen.getByText(/1 request is past its due date/)).toBeInTheDocument();
    unmount();
    renderWithIntl(<AttentionCard items={[]} unavailable />);
    expect(screen.getByText(/admin API didn't answer/)).toBeInTheDocument();
  });
});

describe('isEmail', () => {
  it('needs one @, text before it, a dot in the domain and no spaces', () => {
    expect(isEmail('new@example.co')).toBe(true);
    expect(isEmail('ada@bücher.de')).toBe(true);
    expect(isEmail('a@b@example.co')).toBe(false);
    expect(isEmail('@example.co')).toBe(false);
    expect(isEmail('ada@localhost')).toBe(false);
    expect(isEmail('a da@example.co')).toBe(false);
  });
});

describe('a request that fails', () => {
  it('keeps the invite address, the owner panel and the erase dialog open', async () => {
    const failing = vi.fn().mockResolvedValue(false);
    view({ onInvite: failing, onChangeOwner: failing, onAction: failing });
    const user = userEvent.setup();

    await user.type(screen.getByLabelText('Email to invite'), 'new@example.co');
    await user.click(screen.getByRole('button', { name: 'Invite' }));
    expect(failing).toHaveBeenCalledWith('new@example.co');
    expect(screen.getByLabelText('Email to invite')).toHaveValue('new@example.co');

    await user.click(screen.getByRole('button', { name: 'Change owner of s1aaaaaa' }));
    await user.click(screen.getByRole('button', { name: 'Make owner' }));
    expect(screen.getByRole('group', { name: /owner/i })).toBeInTheDocument();

    await openMenu('Jordan Lee');
    await user.click(screen.getByRole('menuitem', { name: 'Erase' }));
    await user.click(within(screen.getByRole('dialog')).getByRole('button', { name: /Erase/ }));
    expect(screen.getByRole('dialog')).toBeInTheDocument();
  });
});

describe('UsersView, a change of owner on a chained space', () => {
  it('says it is queued for the space’s owners to sign, and says nothing when it was not', () => {
    view({ ownerQueuedFor: 's1aaaaaaaa' });
    expect(screen.getByText(/change of owner of s1aaaaaa is queued/)).toBeInTheDocument();
    expect(screen.getByText(/owners must sign it before it takes effect/)).toBeInTheDocument();
  });

  it('shows no such notice by default', () => {
    view();
    expect(screen.queryByText(/is queued/)).not.toBeInTheDocument();
  });
});
