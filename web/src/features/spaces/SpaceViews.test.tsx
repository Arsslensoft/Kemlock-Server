import { act, cleanup, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { renderWithIntl } from '@/test/render';
import { NO_CHAIN } from '@/test/fake-space-crypto';
import { INFRA, LEE, ME, OPS, THEO, detail, member, memberView, spaceView } from './fixtures';
import type { ChainView } from '@/crypto/types';
import { type SpaceActions, type SpaceDetailViewProps, SpaceDetailView } from './SpaceDetailView';
import { SpaceListView } from './SpaceListView';

function actions(): SpaceActions {
  return {
    invite: vi.fn(),
    accept: vi.fn(),
    startConfirm: vi.fn(),
    cancelConfirm: vi.fn(),
    confirm: vi.fn(),
    changeRole: vi.fn(),
    revoke: vi.fn(),
    restore: vi.fn(),
    remove: vi.fn(),
    leave: vi.fn(),
    createCollection: vi.fn(),
    renameCollection: vi.fn(),
    deleteCollection: vi.fn(),
    createGroup: vi.fn(),
    setGroupMembers: vi.fn(),
    deleteGroup: vi.fn(),
    grant: vi.fn(),
    revokeGrant: vi.fn(),
  };
}

function view(over: Partial<SpaceDetailViewProps> = {}) {
  const props: SpaceDetailViewProps = {
    detail: detail(),
    loading: false,
    confirming: null,
    busy: false,
    offboarded: null,
    cryptoAvailable: true,
    actions: actions(),
    onBack: vi.fn(),
    ...over,
  };
  renderWithIntl(<SpaceDetailView {...props} />);
  return props;
}

describe('SpaceListView', () => {
  it('lists spaces, naming a closed one plainly, and opens one', async () => {
    const onOpen = vi.fn();
    renderWithIntl(
      <SpaceListView
        rows={[
          { id: 's1', name: 'Example Co', role: 'owner', state: 'confirmed', keysPending: false },
          { id: 's2', name: null, role: 'member', state: 'accepted', keysPending: true },
          { id: 's3', name: null, inviter: 'sam@example.co', role: 'member', state: 'invited', keysPending: false },
        ]}
        loading={false}
        creating={false}
        cryptoAvailable
        onOpen={onOpen}
        onCreate={vi.fn()}
      />,
    );
    expect(screen.getByText('Example Co')).toBeInTheDocument();
    expect(screen.getByText('Name not readable yet')).toBeInTheDocument();
    // Waiting to be confirmed, there is nothing to open it for.
    expect(screen.queryByText(/^Open it /)).not.toBeInTheDocument();
    expect(screen.getByText('Keys waiting')).toBeInTheDocument();
    // One I am invited to has no name I can open yet, so it says who it is from.
    expect(screen.getByRole('button', { name: 'Open Invitation from sam@example.co' })).toBeInTheDocument();
    await userEvent.setup().click(screen.getByRole('button', { name: 'Open Example Co' }));
    expect(onOpen).toHaveBeenCalledWith('s1');
  });

  it('says to check the fingerprint where that is what keeps a name closed', () => {
    renderWithIntl(
      <SpaceListView
        rows={[{ id: 's1', name: null, role: 'member', state: 'confirmed', keysPending: false, trust: 'first-contact' }]}
        loading={false}
        creating={false}
        cryptoAvailable
        onOpen={vi.fn()}
        onCreate={vi.fn()}
      />,
    );
    expect(screen.getByText('Name not readable yet')).toBeInTheDocument();
    expect(screen.getByText('Open it and check the fingerprint first.')).toBeInTheDocument();
  });

  it('sends a confirmed member to the space to see why its name is closed', () => {
    renderWithIntl(
      <SpaceListView
        rows={[{ id: 's1', name: null, role: 'member', state: 'confirmed', keysPending: false }]}
        loading={false}
        creating={false}
        cryptoAvailable
        onOpen={vi.fn()}
        onCreate={vi.fn()}
      />,
    );
    expect(screen.getByText('Open it to see why.')).toBeInTheDocument();
  });

  it('holds Make the space until it has a name and a first collection', async () => {
    renderWithIntl(
      <SpaceListView rows={[]} loading={false} creating={false} cryptoAvailable onOpen={vi.fn()} onCreate={vi.fn()} />,
    );
    const user = userEvent.setup();
    const make = screen.getByRole('button', { name: 'Make the space' });
    expect(make).toBeDisabled();
    await user.type(screen.getByLabelText('Space name'), 'Family');
    expect(make).toBeDisabled();
    await user.type(screen.getByLabelText('First collection'), 'Home');
    expect(make).toBeEnabled();
  });

  it('hands over a trimmed name and first collection', async () => {
    const onCreate = vi.fn();
    renderWithIntl(
      <SpaceListView rows={[]} loading={false} creating={false} cryptoAvailable onOpen={vi.fn()} onCreate={onCreate} />,
    );
    const user = userEvent.setup();
    await user.type(screen.getByLabelText('Space name'), ' Family ');
    await user.type(screen.getByLabelText('First collection'), 'Home');
    await user.click(screen.getByRole('button', { name: 'Make the space' }));
    expect(onCreate).toHaveBeenCalledWith({ name: 'Family', firstCollection: 'Home' });
  });

  it('says so when the browser can not make space keys yet', () => {
    renderWithIntl(
      <SpaceListView rows={[]} loading={false} creating={false} cryptoAvailable={false} onOpen={vi.fn()} onCreate={vi.fn()} />,
    );
    expect(screen.getByText(/can't make or sign keys yet/)).toBeInTheDocument();
  });

  it('shows a failure to create', () => {
    renderWithIntl(
      <SpaceListView
        rows={[]}
        loading={false}
        creating={false}
        cryptoAvailable
        createError={{ id: 'error.generic' }}
        onOpen={vi.fn()}
        onCreate={vi.fn()}
      />,
    );
    expect(screen.getByRole('alert')).toHaveTextContent('Something went wrong');
  });
});

describe('SpaceDetailView', () => {
  it('counts nobody for someone who is only invited', () => {
    const invited = member(ME, { state: 'invited' });
    view({ detail: detail({ view: spaceView({ me: invited }), readable: false, name: null }) });
    expect(screen.getByText(/^Your role: /)).not.toHaveTextContent('collection');
  });

  it('shows the members with their states and the open names', () => {
    view();
    expect(screen.getByRole('heading', { name: 'Example Co', level: 1 })).toBeInTheDocument();
    const row = screen.getByRole('row', { name: /Theo Grant/ });
    expect(within(row).getByText('Needs confirming')).toBeInTheDocument();
    // "Infrastructure" is also an option of the new-collection form inside the Collections card,
    // so ask for the row's own text, not the option.
    const collections = within(screen.getByRole('region', { name: 'Collections' }));
    expect(collections.getByText('Infrastructure', { selector: 'div' })).toBeInTheDocument();
    expect(within(screen.getByRole('region', { name: 'Groups' })).getByText('Ops')).toBeInTheDocument();
  });

  it('shows an erased account as deleted, with removing it the only thing to do', () => {
    const roster = detail().members.map((m) =>
      m.user === THEO ? { ...m, name: null, email: THEO, erased: true } : m,
    );
    view({ detail: detail({ members: roster }) });
    const name = 'Deleted account 20000000';
    const row = screen.getByRole('row', { name: new RegExp(name) });
    expect(within(row).getByText('Account erased')).toBeInTheDocument();
    expect(within(row).getAllByRole('button')).toHaveLength(1);
    expect(within(row).getByRole('button', { name: `Remove ${name}` })).toBeInTheDocument();
  });

  it('opens the space report for an owner', async () => {
    const onReport = vi.fn();
    view({ onReport });
    await userEvent.setup().click(screen.getByRole('button', { name: 'Space report' }));
    expect(onReport).toHaveBeenCalledTimes(1);
  });

  it('offers the space report to a member with manage on a collection', () => {
    const base = detail();
    const managing = detail({
      view: spaceView({
        me: member(ME, { role: 'member' }),
        grants: [{ collection: base.view.collections[0]?.id ?? '', grantee: `user:${ME}`, permission: 'manage' }],
      }),
    });
    view({ detail: managing, onReport: vi.fn() });
    expect(screen.getByRole('button', { name: 'Space report' })).toBeInTheDocument();
  });

  it('offers no space report to a member who only edits or views, or without the handler', () => {
    const base = detail();
    const editing = detail({
      view: spaceView({
        me: member(ME, { role: 'member' }),
        grants: [{ collection: base.view.collections[0]?.id ?? '', grantee: `user:${ME}`, permission: 'edit' }],
      }),
    });
    view({ detail: editing, onReport: vi.fn() });
    expect(screen.queryByRole('button', { name: 'Space report' })).not.toBeInTheDocument();
  });

  it('offers no space report where nothing opens it', () => {
    view();
    expect(screen.queryByRole('button', { name: 'Space report' })).not.toBeInTheDocument();
  });

  it('starts a confirmation from the member row', async () => {
    const props = view();
    await userEvent.setup().click(screen.getByRole('button', { name: 'Confirm Theo Grant' }));
    expect(props.actions.startConfirm).toHaveBeenCalledWith(expect.objectContaining({ user: THEO }));
  });

  it('shows the fingerprint to compare and only confirms on "It matches"', async () => {
    const theo = detail().members.find((m) => m.user === THEO);
    if (!theo) throw new Error('fixture');
    const props = view({
      confirming: {
        member: theo,
        fingerprint: { text: '12345 67890 11111 22222 33333 44444 55555 66666 77777 88888 99999 00000', bytes: new Uint8Array(64), consistent: true },
      },
    });
    expect(screen.getByLabelText("Fingerprint of Theo Grant's keys")).toHaveTextContent('12345 67890');
    // Not pressed blindly: the last group has to be typed first, a wrong one does not open it.
    const user = userEvent.setup();
    expect(screen.getByRole('button', { name: 'It matches' })).toBeDisabled();
    await user.type(screen.getByLabelText(/Type the last group of digits/), '12345');
    expect(screen.getByRole('button', { name: 'It matches' })).toBeDisabled();
    await user.clear(screen.getByLabelText(/Type the last group of digits/));
    await user.type(screen.getByLabelText(/Type the last group of digits/), '00000');
    await user.click(screen.getByRole('button', { name: 'It matches' }));
    expect(props.actions.confirm).toHaveBeenCalledOnce();
  });

  it('refuses to confirm while the fingerprint is not ready or disagrees', () => {
    const theo = detail().members.find((m) => m.user === THEO);
    if (!theo) throw new Error('fixture');
    view({ confirming: { member: theo, fingerprint: undefined } });
    expect(screen.getByRole('button', { name: 'It matches' })).toBeDisabled();
  });

  it('flags a fingerprint the browser could not check', () => {
    const theo = detail().members.find((m) => m.user === THEO);
    if (!theo) throw new Error('fixture');
    view({
      confirming: { member: theo, fingerprint: { text: '00000', bytes: new Uint8Array(64), consistent: false } },
    });
    expect(screen.getByText(/two ways of working out the fingerprint disagree/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'It matches' })).toBeDisabled();
  });

  it('can not confirm when the worker can not seal keys yet', () => {
    const theo = detail().members.find((m) => m.user === THEO);
    if (!theo) throw new Error('fixture');
    view({
      cryptoAvailable: false,
      confirming: { member: theo, fingerprint: { text: '00000', bytes: new Uint8Array(64), consistent: true } },
    });
    expect(screen.getByRole('button', { name: 'It matches' })).toBeDisabled();
    expect(screen.getAllByText(/can't make or sign keys yet/).length).toBeGreaterThan(0);
  });

  it('asks before revoking and then revokes', async () => {
    const props = view();
    const user = userEvent.setup();
    await user.click(screen.getByRole('button', { name: 'Revoke Lee Wong' }));
    const dialog = await screen.findByRole('dialog');
    expect(within(dialog).getByText('Revoke Lee Wong?')).toBeInTheDocument();
    await user.click(within(dialog).getByRole('button', { name: 'Revoke' }));
    expect(props.actions.revoke).toHaveBeenCalledWith(expect.stringContaining('20000000'));
  });

  it('offers one way out of a space with a chain, a removal', () => {
    view({ detail: detail({ trust: { kind: 'verified', view: { ...NO_CHAIN, chained: true, trusted: true } } }) });
    expect(screen.queryByRole('button', { name: 'Revoke Lee Wong' })).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Remove Lee Wong' })).toBeInTheDocument();
  });

  it('lets a member leave, after asking, and someone invited decline', async () => {
    const base = detail();
    const mine = (role: 'member' | 'owner', state: 'confirmed' | 'invited') => ({
      ...base,
      view: { ...base.view, me: { ...base.view.me, role, state } },
      members: base.members.map((m) => (m.user === ME ? { ...m, role, state } : { ...m, role: 'owner' as const, state: 'confirmed' as const })),
    });
    const user = userEvent.setup();
    const left = view({ detail: mine('member', 'confirmed') });
    await user.click(screen.getByRole('button', { name: 'Leave' }));
    const dialog = screen.getByRole('dialog', { name: 'Leave this space?' });
    expect(left.actions.leave).not.toHaveBeenCalled();
    await user.click(within(dialog).getByRole('button', { name: 'Leave' }));
    expect(left.actions.leave).toHaveBeenCalledOnce();
    expect(left.actions.remove).not.toHaveBeenCalled();
    cleanup();

    const declined = view({ detail: mine('member', 'invited') });
    await user.click(screen.getByRole('button', { name: 'Decline' }));
    await user.click(within(screen.getByRole('dialog', { name: 'Decline this invitation?' })).getByRole('button', { name: 'Decline' }));
    expect(declined.actions.leave).toHaveBeenCalledOnce();
    cleanup();

    // Without comparing anything first, for whoever doesn't want to join.
    const early = view({
      detail: { ...mine('member', 'invited'), trust: { kind: 'first-contact', view: { ...NO_CHAIN, chained: true, trusted: false } } },
    });
    await user.click(screen.getByRole('button', { name: 'Decline' }));
    await user.click(within(screen.getByRole('dialog', { name: 'Decline this invitation?' })).getByRole('button', { name: 'Decline' }));
    expect(early.actions.leave).toHaveBeenCalledOnce();
    cleanup();

    // With another owner, an owner may leave too.
    view({ detail: mine('owner', 'confirmed') });
    expect(screen.getByRole('button', { name: 'Leave' })).toBeInTheDocument();
    expect(screen.queryByText(/You are the only owner/)).not.toBeInTheDocument();
  });

  it('shows who declined, whom a space with a chain can only remove or invite again', () => {
    const base = detail({ trust: { kind: 'verified', view: { ...NO_CHAIN, chained: true, trusted: true } } });
    view({ detail: { ...base, members: base.members.map((m) => (m.user === LEE ? { ...m, state: 'revoked' as const } : m)) } });
    expect(screen.getByText('Declined')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Remove Lee Wong' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /^Restore/ })).not.toBeInTheDocument();
  });

  it('says why the only owner can not leave', () => {
    const base = detail();
    view({
      detail: {
        ...base,
        view: { ...base.view, me: { ...base.view.me, role: 'owner', state: 'confirmed' } },
        members: base.members.map((m) => ({ ...m, role: m.user === ME ? ('owner' as const) : ('admin' as const) })),
      },
    });
    expect(screen.queryByRole('button', { name: 'Leave' })).not.toBeInTheDocument();
    expect(screen.getByText(/You are the only owner\. To leave this space/)).toBeInTheDocument();
  });

  it('says what a revoked or removed member could open and that keys wait', () => {
    const base = detail();
    view({
      detail: detail({ view: { ...base.view, space: { ...base.view.space, keysPendingSince: 1_700_000_500 } } }),
      offboarded: {
        name: 'Lee Wong',
        outcome: { exposed: [{ collection: 'c1', liveItems: 12 }], keysPending: true },
      },
    });
    expect(screen.getByText('Lee Wong no longer has access')).toBeInTheDocument();
    expect(screen.getByText(/12 items in 1 collection/)).toBeInTheDocument();
    expect(screen.getByText(/now waits for its keys to be replaced/)).toBeInTheDocument();
  });

  it('says no longer that keys wait once they are replaced', () => {
    view({
      offboarded: {
        name: 'Lee Wong',
        outcome: { exposed: [{ collection: 'c1', liveItems: 12 }], keysPending: true },
      },
    });
    expect(screen.getByText(/12 items in 1 collection/)).toBeInTheDocument();
    expect(screen.queryByText(/waits for its keys to be replaced/)).not.toBeInTheDocument();
  });

  it('shows the paused-writes banner while keys wait', () => {
    const base = detail();
    view({
      detail: detail({
        view: { ...base.view, space: { ...base.view.space, keysPendingSince: 1_700_000_500 } },
      }),
    });
    expect(screen.getByText('This space waits for its keys to be replaced')).toBeInTheDocument();
  });

  it('shows no member actions to an ordinary member', () => {
    const base = detail();
    view({ detail: detail({ view: { ...base.view, me: { ...base.view.me, role: 'member' } } }) });
    expect(screen.queryByRole('button', { name: /Confirm Theo/ })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Invite people' })).not.toBeInTheDocument();
  });

  it('invites with a role and the collections they should get', async () => {
    const props = view();
    const user = userEvent.setup();
    await user.click(screen.getByRole('button', { name: 'Invite people' }));
    await user.type(screen.getByLabelText('Email'), 'ana@example.co');
    await user.click(screen.getByLabelText('Infrastructure'));
    await user.click(screen.getByRole('button', { name: 'Send the invitation' }));
    expect(props.actions.invite).toHaveBeenCalledWith({
      email: 'ana@example.co',
      role: 'member',
      custom: [],
      grants: [{ collection: expect.any(String), permission: 'view' }],
    });
  });

  it('grants a collection to a person', async () => {
    const props = view();
    const user = userEvent.setup();
    const form = screen.getByRole('form', { name: 'Grant access' });
    await user.selectOptions(within(form).getByLabelText('Permission'), 'manage');
    await user.click(within(form).getByRole('button', { name: 'Grant' }));
    expect(props.actions.grant).toHaveBeenCalledWith(expect.any(String), expect.stringMatching(/^user:/), 'manage');
  });

  it('does not grant what is granted already', async () => {
    view();
    const user = userEvent.setup();
    const form = screen.getByRole('form', { name: 'Grant access' });
    await user.selectOptions(within(form).getByLabelText('Collection'), INFRA);
    await user.selectOptions(within(form).getByLabelText('Person or group'), `group:${OPS}`);
    await user.selectOptions(within(form).getByLabelText('Permission'), 'edit');
    expect(within(form).getByRole('button', { name: 'Grant' })).toBeDisabled();
    expect(within(form).getByText(/already has this access\.$/)).toBeInTheDocument();
    await user.selectOptions(within(form).getByLabelText('Permission'), 'view');
    expect(within(form).getByRole('button', { name: 'Grant' })).toBeEnabled();
  });

  it('adds a collection and a group', async () => {
    const props = view();
    const user = userEvent.setup();
    await user.type(screen.getByLabelText('New collection', { selector: 'input' }), 'Support');
    await user.click(screen.getByRole('button', { name: 'Add the collection' }));
    expect(props.actions.createCollection).toHaveBeenCalledWith('Support', undefined);
    await user.type(screen.getByLabelText('New group', { selector: 'input' }), 'Eng');
    await user.click(screen.getByRole('button', { name: 'Add the group' }));
    expect(props.actions.createGroup).toHaveBeenCalledWith('Eng', []);
  });

  it('holds Add the collection and Add the group until they have a name', async () => {
    view();
    expect(screen.getByRole('button', { name: 'Add the collection' })).toBeDisabled();
    expect(screen.getByRole('button', { name: 'Add the group' })).toBeDisabled();
    const user = userEvent.setup();
    await user.type(screen.getByLabelText('New collection', { selector: 'input' }), '  ');
    expect(screen.getByRole('button', { name: 'Add the collection' })).toBeDisabled();
    await user.type(screen.getByLabelText('New collection', { selector: 'input' }), 'Support');
    expect(screen.getByRole('button', { name: 'Add the collection' })).toBeEnabled();
  });

  it('keeps the invitation form and the email when sending fails, and closes it when it works', async () => {
    const invite = vi.fn().mockResolvedValueOnce(false).mockResolvedValueOnce(true);
    view({ actions: { ...actions(), invite } });
    const user = userEvent.setup();
    await user.click(screen.getByRole('button', { name: 'Invite people' }));
    await user.type(screen.getByLabelText('Email'), 'ana@example.co');
    await user.click(screen.getByRole('button', { name: 'Send the invitation' }));
    await act(async () => {});
    expect(invite).toHaveBeenCalledOnce();
    expect(screen.getByLabelText('Email')).toHaveValue('ana@example.co');
    await user.click(screen.getByRole('button', { name: 'Send the invitation' }));
    await waitFor(() => expect(screen.queryByRole('form', { name: 'Invite someone' })).not.toBeInTheDocument());
  });

  it('keeps the new collection name when adding it fails, and clears it when it works', async () => {
    const createCollection = vi.fn().mockResolvedValueOnce(false).mockResolvedValueOnce(true);
    view({ actions: { ...actions(), createCollection } });
    const user = userEvent.setup();
    const name = screen.getByLabelText('New collection', { selector: 'input' });
    await user.type(name, 'Support');
    await user.click(screen.getByRole('button', { name: 'Add the collection' }));
    await act(async () => {});
    expect(name).toHaveValue('Support');
    await user.click(screen.getByRole('button', { name: 'Add the collection' }));
    await waitFor(() => expect(name).toHaveValue(''));
  });

  it('lines the buttons of a collection being renamed up with its input', async () => {
    view();
    const user = userEvent.setup();
    await user.click(screen.getAllByRole('button', { name: /^Rename / })[0] as HTMLElement);
    const row = screen.getByLabelText(/^New name for /).closest('.row');
    expect(row).toHaveClass('editing');
  });

  it('renames a collection with Enter too', async () => {
    const props = view();
    const user = userEvent.setup();
    await user.click(screen.getByRole('button', { name: 'Rename Infrastructure' }));
    const box = screen.getByLabelText('New name for Infrastructure');
    expect(box).toHaveFocus();
    await user.clear(box);
    await user.type(box, 'Servers{Enter}');
    expect(props.actions.renameCollection).toHaveBeenCalledExactlyOnceWith(INFRA, 'Servers');
  });

  it('asks before deleting a collection and only then deletes it', async () => {
    const props = view();
    const user = userEvent.setup();
    await user.click(screen.getByRole('button', { name: 'Delete Infrastructure' }));
    const dialog = await screen.findByRole('dialog');
    expect(props.actions.deleteCollection).not.toHaveBeenCalled();
    await user.click(within(dialog).getByRole('button', { name: 'Delete' }));
    expect(props.actions.deleteCollection).toHaveBeenCalledOnce();
  });

  it('asks before deleting a group, and keeps the dialog open with the error when it fails', async () => {
    const deleteGroup = vi.fn().mockResolvedValue(false);
    view({ actions: { ...actions(), deleteGroup }, error: { id: 'error.generic' } });
    const user = userEvent.setup();
    await user.click(screen.getByRole('button', { name: 'Delete Ops' }));
    const dialog = await screen.findByRole('dialog');
    expect(deleteGroup).not.toHaveBeenCalled();
    expect(within(dialog).queryByRole('alert')).not.toBeInTheDocument();
    await user.click(within(dialog).getByRole('button', { name: 'Delete' }));
    await act(async () => {});
    expect(deleteGroup).toHaveBeenCalledOnce();
    expect(screen.getByRole('dialog')).toBeInTheDocument();
    expect(within(screen.getByRole('dialog')).getByRole('alert')).toHaveTextContent('Something went wrong');
  });

  it('offers to confirm again, or compare the confirmer, for a member whose keys can not be traced', async () => {
    const startPin = vi.fn();
    const props = view({
      detail: detail({ unverified: [{ user: LEE, compare: ME }] }),
      actions: { ...actions(), startPin },
    });
    const user = userEvent.setup();
    await user.click(screen.getByRole('button', { name: 'Confirm Lee Wong' }));
    expect(props.actions.startConfirm).toHaveBeenCalledWith(expect.objectContaining({ user: LEE }));
    await user.click(screen.getByRole('button', { name: 'Compare the fingerprint of Sam Rivera' }));
    expect(startPin).toHaveBeenCalledWith(expect.objectContaining({ user: ME }));
    expect(screen.getByText('Keys not traced')).toBeInTheDocument();
  });

  it('says a space already open is read only until its sealer is compared, not that it can not open', async () => {
    const startPin = vi.fn();
    view({
      detail: detail({ compare: LEE }),
      actions: { ...actions(), startPin },
    });
    const name = screen.getByText(/^Read only until you compare /);
    expect(name).toBeInTheDocument();
    expect(screen.queryByText('Compare a member to open this space')).not.toBeInTheDocument();
    await userEvent.setup().click(screen.getByRole('button', { name: 'Compare the fingerprint of Lee Wong' }));
    expect(startPin).toHaveBeenCalledWith(expect.objectContaining({ user: LEE }));
  });

  it('says a key shared by a former member waits for an admin to share it again', () => {
    view({ detail: detail({ formerSealer: true }) });
    expect(screen.getByText('Keys shared by a former member')).toBeInTheDocument();
  });

  it('shows no roster and no way to accept or invite while first contact is pending', () => {
    view({
      detail: detail({
        readable: false,
        name: null,
        trust: {
          kind: 'first-contact',
          view: {
            ...NO_CHAIN,
            chained: true,
            trusted: false,
            firstContact: { kind: 'compare', person: ME, fingerprint: '12345 67890', owners: [] },
          },
        },
      }),
    });
    expect(screen.queryByRole('row', { name: /Theo Grant/ })).not.toBeInTheDocument();
    // Nor empty lists, which would say there is nobody and nothing in it.
    expect(screen.queryByText('No collections yet.')).not.toBeInTheDocument();
    expect(screen.getByText(/after this check/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Accept the invitation' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Invite people' })).not.toBeInTheDocument();
  });

  it('shows a plain notice when the space can not be opened here', () => {
    view({ detail: detail({ readable: false, name: null }) });
    expect(screen.getByText(/can't make or sign keys yet/)).toBeInTheDocument();
  });

  it('says a space can not be checked, and why, instead of the keys notice', () => {
    view({
      detail: detail({
        readable: false,
        name: null,
        trust: { kind: 'unverified', reason: 'forked', seq: 3 },
      }),
    });
    expect(screen.getByText("This space can't be checked")).toBeInTheDocument();
    expect(screen.getByText(/didn't verify here \(forked\)/)).toBeInTheDocument();
    expect(screen.queryByText(/can't make or sign keys yet/)).not.toBeInTheDocument();
  });

  it('offers to review a space whose history goes back, and accepts only after the review', async () => {
    const trust = { kind: 'unverified' as const, reason: 'rolled back', seq: 2, restorable: true };
    const reviewRestore = vi.fn();
    view({ detail: detail({ readable: false, name: null, trust }), actions: { ...actions(), reviewRestore } });
    expect(screen.queryByRole('button', { name: "Use the server's copy" })).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'Review what changes' }));
    expect(reviewRestore).toHaveBeenCalled();
  });

  it('names who would be back before the server’s copy is used', async () => {
    const trust = { kind: 'unverified' as const, reason: 'rolled back', seq: 2, restorable: true };
    const acceptRestore = vi.fn();
    view({
      detail: detail({ readable: false, name: null, trust }),
      actions: { ...actions(), acceptRestore },
      review: {
        acceptedSeq: 4,
        servedSeq: 2,
        head: 'l2',
        complete: false,
        returning: [LEE],
        widened: [],
        missing: [],
        keysRolledBack: true,
      },
    });
    expect(screen.getByText(/Removed members who would be back:/)).toBeInTheDocument();
    expect(screen.getByText(/there may be more than is listed here/)).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: "Use the server's copy" }));
    expect(acceptRestore).toHaveBeenCalled();
  });

  it('asks to compare the confirmer’s fingerprint on first contact, and goes on only when it matches', async () => {
    const accept = vi.fn();
    const props = view({
      detail: detail({
        readable: false,
        name: null,
        trust: {
          kind: 'first-contact',
          view: {
            ...NO_CHAIN,
            chained: true,
            trusted: false,
            firstContact: { kind: 'compare', person: ME, fingerprint: '12345 67890', owners: [] },
          },
        },
      }),
      actions: { ...actions(), acceptFirstContact: accept },
    });
    // The last group is left out: only Sam can say it.
    expect(screen.getByLabelText("Fingerprint of Sam Rivera's keys")).toHaveTextContent('12345 ?????');
    const user = userEvent.setup();
    expect(screen.getByRole('button', { name: 'It matches' })).toBeDisabled();
    await user.type(screen.getByLabelText(/Type the last group of digits/), '67890');
    await user.click(screen.getByRole('button', { name: 'It matches' }));
    expect(accept).toHaveBeenCalledOnce();
    expect(props.actions.confirm).not.toHaveBeenCalled();
  });

  it('names nobody by an account id to someone invited, who reads no roster', async () => {
    const own = memberView(THEO, '', { state: 'invited' });
    const invited = (firstContact: NonNullable<ChainView['firstContact']>) =>
      detail({
        view: spaceView({ me: member(THEO, { state: 'invited' }) }),
        members: [own],
        readable: false,
        name: null,
        trust: { kind: 'first-contact', view: { ...NO_CHAIN, chained: true, trusted: false, firstContact } },
      });
    view({ detail: invited({ kind: 'compare', person: ME, fingerprint: '12345 67890', owners: [] }) });
    expect(screen.getByText(/^Ask the person who added you to read out/)).toBeInTheDocument();
    expect(screen.getByLabelText('Fingerprint of the keys of the person who added you')).toBeInTheDocument();
    expect(document.body).not.toHaveTextContent(ME);
    cleanup();

    view({ detail: invited({ kind: 'pick', owners: [{ id: ME, fingerprint: '55555 44444' }] }) });
    await userEvent.setup().selectOptions(screen.getByLabelText('Owner to compare with'), ME);
    expect(screen.getByRole('option', { name: 'Owner 1' })).toBeInTheDocument();
    expect(screen.getByText(/Ask whoever sent the invitation who owns this space/)).toBeInTheDocument();
    expect(screen.getByLabelText("Fingerprint of Owner 1's keys")).toHaveTextContent('55555 ?????');
  });

  it('tells someone invited who invited them, only where the chain names the same account', () => {
    const invited = (person: string) =>
      detail({
        view: spaceView({
          me: member(THEO, { state: 'invited', invitedBy: ME }),
          inviterEmail: 'sam@example.co',
        }),
        members: [memberView(THEO, '', { state: 'invited' })],
        readable: false,
        name: null,
        trust: {
          kind: 'first-contact',
          view: {
            ...NO_CHAIN,
            chained: true,
            trusted: false,
            firstContact: { kind: 'compare', person, fingerprint: '12345 67890', owners: [] },
          },
        },
      });
    view({ detail: invited(ME) });
    expect(screen.getByRole('heading', { name: 'Invitation from sam@example.co' })).toBeInTheDocument();
    expect(screen.getByText(/^Ask sam@example.co to read out/)).toBeInTheDocument();
    expect(screen.getByLabelText("Fingerprint of sam@example.co's keys")).toBeInTheDocument();
    cleanup();

    // The chain says someone else added them: the server's name isn't put beside that fingerprint.
    view({ detail: invited(LEE) });
    expect(screen.getByText(/^Ask the person who added you to read out/)).toBeInTheDocument();
  });

  it('has the person pick an owner when the one who added them can not be used', async () => {
    const accept = vi.fn();
    view({
      detail: detail({
        readable: false,
        name: null,
        trust: {
          kind: 'first-contact',
          view: {
            ...NO_CHAIN,
            chained: true,
            trusted: false,
            firstContact: { kind: 'pick', owners: [{ id: ME, fingerprint: '55555 44444' }] },
          },
        },
      }),
      actions: { ...actions(), acceptFirstContact: accept },
    });
    // Nothing to compare, so nothing to confirm, until an owner is picked.
    expect(screen.getByRole('button', { name: 'It matches' })).toBeDisabled();
    await userEvent.setup().selectOptions(screen.getByLabelText('Owner to compare with'), ME);
    expect(screen.getByText('55555 ?????')).toBeInTheDocument();
    await userEvent.setup().type(screen.getByLabelText(/Type the last group of digits/), '44444');
    await userEvent.setup().click(screen.getByRole('button', { name: 'It matches' }));
    expect(accept).toHaveBeenCalledOnce();
  });
});

describe('SpaceDetailView, a space with a chain', () => {
  const marked = {
    ...NO_CHAIN,
    chained: true,
    head: { seq: 3, link: 'bGluaw' },
    space: { keyVersion: 1, marked: true, nameHash: 'h', nameVersion: 1 },
  };
  const waiting = () => detail({ trust: { kind: 'verified' as const, view: marked } });

  it('offers to replace the keys that wait, runs it, and shows how far it is', async () => {
    const replaceKeys = vi.fn();
    view({ detail: waiting(), actions: { ...actions(), replaceKeys } });
    expect(screen.getByText(/Replacing them here encrypts every item/)).toBeInTheDocument();
    expect(screen.queryByText(/Only a member who can edit/)).not.toBeInTheDocument();
    await userEvent.setup().click(screen.getByRole('button', { name: 'Replace the keys' }));
    expect(replaceKeys).toHaveBeenCalledOnce();
  });

  it('offers no button to a member who can’t edit what waits, and says who can', () => {
    const plain = detail({
      view: spaceView({ me: member(ME, { role: 'member' }) }),
      trust: { kind: 'verified' as const, view: marked },
    });
    view({ detail: plain, actions: { ...actions(), replaceKeys: vi.fn() } });
    expect(screen.queryByRole('button', { name: 'Replace the keys' })).not.toBeInTheDocument();
    expect(screen.getByText(/Only a member who can edit the affected collections/)).toBeInTheDocument();
  });

  it('shows the progress and holds the button while it runs, and what it did when done', () => {
    view({
      detail: waiting(),
      actions: { ...actions(), replaceKeys: vi.fn() },
      replacing: { phase: 'sending', done: 2, total: 5 },
    });
    expect(screen.getByText(/Sending 2 of 5/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Replace the keys' })).toBeDisabled();
  });

  it('says what a finished replacement did, and how many items stay held', () => {
    view({ replaced: { rewritten: 4, held: 2 } });
    expect(screen.getByText(/4 items encrypted again/)).toBeInTheDocument();
    expect(screen.getByText(/2 items stay held/)).toBeInTheDocument();
  });

  it('tells a member no collection is open to them, not that the space has none', () => {
    const mine = detail();
    view({ detail: { ...mine, collections: [], view: { ...mine.view, me: { ...mine.view.me, role: 'member' } } } });
    expect(screen.getByText(/No collection is open to you yet/)).toBeInTheDocument();
    cleanup();
    view({ detail: { ...mine, collections: [] } });
    expect(screen.getByText('No collections yet.')).toBeInTheDocument();
  });

  it('tells someone who joined a checked space that an admin still confirms them', () => {
    const mine = detail();
    const at = (state: 'invited' | 'accepted') =>
      detail({
        readable: false,
        trust: { kind: 'verified' as const, view: { ...NO_CHAIN, chained: true } },
        view: { ...mine.view, me: { ...mine.view.me, role: 'member', state } },
      });
    view({ detail: at('invited') });
    expect(screen.getByText(/Accept the invitation below/)).toBeInTheDocument();
    cleanup();
    view({ detail: at('accepted') });
    expect(screen.getByText(/haven't been confirmed in this space yet/)).toBeInTheDocument();
    // What only someone who manages the space could miss.
    expect(screen.queryByText(/Moving a collection/)).not.toBeInTheDocument();
  });

  it('says what the web vault does not do for a space with a chain', () => {
    view({ detail: detail({ trust: { kind: 'verified' as const, view: { ...NO_CHAIN, chained: true } } }) });
    expect(screen.getByText(/Moving a collection and restoring a removed member/)).toBeInTheDocument();
    // Nothing waits for replacement, so there is nothing to replace.
    expect(screen.queryByRole('button', { name: 'Replace the keys' })).not.toBeInTheDocument();
  });
});

describe('SpaceDetailView, items left under an old key', () => {
  const replaced = () =>
    detail({
      trust: {
        kind: 'verified' as const,
        view: {
          ...NO_CHAIN,
          chained: true,
          head: { seq: 5, link: 'bGluaw' },
          space: { keyVersion: 2, marked: false, nameHash: 'h', nameVersion: 2 },
        },
      },
    });

  it('says how many items wait to be encrypted again and runs it', async () => {
    const resealItems = vi.fn();
    view({ detail: replaced(), toReseal: 3, actions: { ...actions(), resealItems } });
    expect(screen.getByText(/3 items are still under an old key/)).toBeInTheDocument();
    // It doesn't promise the web can fix them after a reload.
    expect(screen.getByText(/After a reload this page can't/)).toBeInTheDocument();
    await userEvent.setup().click(screen.getByRole('button', { name: 'Try to encrypt them again' }));
    expect(resealItems).toHaveBeenCalledOnce();
  });

  it('shows the progress and holds the button while it runs', () => {
    view({
      detail: replaced(),
      toReseal: 3,
      actions: { ...actions(), resealItems: vi.fn() },
      replacing: { phase: 'sending', done: 1, total: 3 },
    });
    expect(screen.getByText(/Sending 1 of 3/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Try to encrypt them again' })).toBeDisabled();
  });

  it('says nothing when none waits, and what encrypting again did, with the items it could not', () => {
    view({ detail: replaced(), toReseal: 0, resealed: { rewritten: 2, stuck: 1 } });
    expect(screen.queryByRole('button', { name: 'Try to encrypt them again' })).not.toBeInTheDocument();
    expect(screen.getByText(/2 items encrypted again/)).toBeInTheDocument();
    expect(screen.getByText(/1 item can't be encrypted again here/)).toBeInTheDocument();
  });
});

describe('SpaceDetailView, unsigned keys awaiting confirmation', () => {
  it('warns the person and lets them explicitly confirm opening as unverified read-only', async () => {
    const acceptUnsigned = vi.fn();
    view({
      detail: detail({ readable: false, name: null, unsignedPending: true }),
      actions: { ...actions(), acceptUnsigned },
    });
    expect(screen.getByText("This space's keys are not signed")).toBeInTheDocument();
    await userEvent.setup().click(screen.getByRole('button', { name: 'Open as unverified (read-only)' }));
    expect(acceptUnsigned).toHaveBeenCalledOnce();
  });
});
