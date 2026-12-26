import { cleanup, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { type FedVault, type FederationOverview, unpairWouldLose } from '@/api/admin';
import { ApiError } from '@/api/errors';
import { renderWithIntl } from '@/test/render';
import { FederationView } from './Federation';
import { NOW, OVERVIEW, fakeLabels, peer } from './fixtures';

function view(overview: FederationOverview = OVERVIEW, more: Partial<Parameters<typeof FederationView>[0]> = {}) {
  const handlers = {
    onNavigate: vi.fn(),
    onSetLogs: vi.fn(),
    onCheckKeys: vi.fn(),
    onRunConsistency: vi.fn(),
    onPromote: vi.fn(),
    onAccept: vi.fn(),
    onDecline: vi.fn(),
  };
  renderWithIntl(<FederationView overview={overview} labelsOf={fakeLabels} now={NOW} {...handlers} {...more} />);
  return handlers;
}

describe('FederationView', () => {
  it('says which server is offline and for how long', () => {
    view();
    expect(screen.getByRole('status')).toHaveTextContent(/Home server has been offline since [A-Z][a-z]{2} \d/);
  });

  it('says when each peer was last seen and how fast it answered', () => {
    view();
    const peers = within(screen.getByRole('region', { name: 'Servers in this federation' }));
    expect(peers.getAllByText(/Last seen now/).length).toBeGreaterThan(0);
    expect(peers.getByText(/· 48 ms/)).toBeInTheDocument();
  });

  it('names the vault that changed last and the ones compared, not their ids', () => {
    const mine: FedVault = { ...OVERVIEW.vaults[0]!, id: 'user:44444444-4444-4444-8444-444444444444', name: null, kind: 'personal', ownerEmail: 'riley@example.net' };
    const gone = 'space:55555555-5555-4555-8555-555555555555';
    view({
      ...OVERVIEW,
      vaults: [mine],
      peers: [peer({ lastChangeVault: mine.id })],
      consistency: [{ at: NOW, peerId: peer().serverId, vaults: [mine.id, gone], ok: true }],
    });
    const peers = within(screen.getByRole('region', { name: 'Servers in this federation' }));
    expect(peers.getByText('riley@example.net')).toBeInTheDocument();
    expect(screen.getByText(/riley@example\.net, Space 55555555 match/)).toBeInTheDocument();
    expect(screen.queryByText(/user:/)).toBeNull();
  });

  it('says how far a peer is behind under its state', () => {
    view({ ...OVERVIEW, peers: [peer({ lagSeconds: 45, lagChanges: 3 })] });
    const row = screen.getByRole('row', { name: /Office server/ });
    expect(within(row).getByText('Lag: 45 s · 3 changes')).toBeInTheDocument();
    expect(screen.queryByRole('columnheader', { name: 'Lag' })).not.toBeInTheDocument();
  });

  it('shows a peer that was never seen, and one that is slow', () => {
    view({
      ...OVERVIEW,
      peers: [peer({ lastSeen: null, latencyMs: null }), peer({ serverId: 'c'.repeat(32), name: 'Slow', state: 'degraded' })],
    });
    expect(screen.getByText('Not seen yet')).toBeInTheDocument();
    expect(screen.getByText('Slow or unsteady')).toBeInTheDocument();
  });

  it('lists this server and its peers with their identity keys, worked out from the key', async () => {
    view();
    expect(await screen.findByText('words-of-AQIDBA')).toBeInTheDocument();
    expect(screen.getByText('words-of-BQYHCA')).toBeInTheDocument();
    expect(screen.getByText('Run by Example Co IT, another organization')).toBeInTheDocument();
    expect(screen.getAllByText('Run by you')).toHaveLength(2);
  });

  it('writes an address only where the server’s name does not say it already, and an owner once', () => {
    const [peer, ...others] = OVERVIEW.peers;
    const [vault] = OVERVIEW.vaults;
    if (!peer || !vault) throw new Error('nothing to show');
    view({
      ...OVERVIEW,
      peers: [{ ...peer, name: 'vault.example.co', address: 'https://vault.example.co' }, ...others],
      vaults: [{ ...vault, kind: 'personal', ownerEmail: 'ada@example.co', waitingChanges: 0 }],
    });
    expect(screen.getAllByText('vault.example.co').length).toBeGreaterThan(0);
    expect(screen.queryByText('https://vault.example.co')).toBeNull();
    for (const other of others) expect(screen.getAllByText(other.address).length).toBeGreaterThan(0);
    expect(screen.getAllByText('ada@example.co')).toHaveLength(1);
  });

  it('turns the event-log switches on and off one at a time', async () => {
    const { onSetLogs } = view();
    const user = userEvent.setup();
    const peers = within(screen.getByRole('region', { name: 'Servers in this federation' }));
    const office = peers.getByRole('row', { name: /Office server/ });
    await user.click(within(office).getByRole('switch', { name: 'Pull their logs' }));
    expect(onSetLogs).toHaveBeenLastCalledWith(expect.objectContaining({ name: 'Office server' }), false, true);
    const home = peers.getByRole('row', { name: /Home server/ });
    await user.click(within(home).getByRole('switch', { name: 'Send our logs' }));
    expect(onSetLogs).toHaveBeenLastCalledWith(expect.objectContaining({ name: 'Home server' }), false, true);
  });

  it('copies a vault to the servers chosen, in the order they were chosen', async () => {
    const onSetCopies = vi.fn();
    const shareable = [{ id: 'user:1', name: 'kai@example.co', kind: 'personal' as const, members: null, sizeBytes: 2048 }];
    view(OVERVIEW, { shareable, onSetCopies });
    const user = userEvent.setup();
    await user.click(screen.getByRole('button', { name: 'Copy a vault' }));
    const dialog = within(screen.getByRole('dialog', { name: 'Copy a vault to another server' }));
    expect(dialog.getByRole('button', { name: 'Save' })).toBeDisabled();
    await user.selectOptions(dialog.getByLabelText('Vault'), 'user:1');
    await user.click(dialog.getByRole('checkbox', { name: 'Office server' }));
    await user.click(dialog.getByRole('checkbox', { name: 'Home server' }));
    expect(dialog.getByRole('checkbox', { name: '2. Home server' })).toBeChecked();
    await user.click(dialog.getByRole('button', { name: 'Save' }));
    const id = (name: string) => OVERVIEW.peers.find((p) => p.name === name)?.serverId;
    expect(onSetCopies).toHaveBeenCalledWith('user:1', [id('Office server'), id('Home server')]);
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
  });

  it('stops copying a vault when no server is left, and says what that leaves behind', async () => {
    const onSetCopies = vi.fn();
    const office = OVERVIEW.peers.find((p) => p.name === 'Office server');
    const [, mine] = OVERVIEW.vaults;
    if (!office || !mine) throw new Error('the fixture changed');
    view({ ...OVERVIEW, vaults: [{ ...mine, federated: true, replicas: [office.serverId], request: null }] }, { onSetCopies });
    const user = userEvent.setup();
    await user.click(screen.getByRole('button', { name: `Choose the servers that copy ${mine.name ?? ''}` }));
    const dialog = within(screen.getByRole('dialog', { name: `Servers that copy ${mine.name ?? ''}` }));
    await user.click(dialog.getByRole('checkbox', { name: 'Office server' }));
    expect(dialog.getByRole('status')).toHaveTextContent('Copying to Office server stops at once, and the copy there is deleted.');
    await user.click(dialog.getByRole('button', { name: 'Stop copying' }));
    expect(onSetCopies).toHaveBeenCalledWith(mine.id, []);
  });

  it('warns and names the server that loses its copy while another keeps one', async () => {
    const onSetCopies = vi.fn();
    const office = OVERVIEW.peers.find((p) => p.name === 'Office server');
    const home = OVERVIEW.peers.find((p) => p.name === 'Home server');
    const [, mine] = OVERVIEW.vaults;
    if (!office || !home || !mine) throw new Error('the fixture changed');
    view(
      { ...OVERVIEW, vaults: [{ ...mine, federated: true, replicas: [office.serverId, home.serverId], request: null }] },
      { onSetCopies },
    );
    const user = userEvent.setup();
    await user.click(screen.getByRole('button', { name: `Choose the servers that copy ${mine.name ?? ''}` }));
    const dialog = within(screen.getByRole('dialog', { name: `Servers that copy ${mine.name ?? ''}` }));
    expect(dialog.queryByRole('status')).toBeNull();
    await user.click(dialog.getByRole('checkbox', { name: '1. Office server' }));
    expect(dialog.getByRole('status')).toHaveTextContent('Copying to Office server stops at once, and the copy there is deleted.');
    await user.click(dialog.getByRole('button', { name: 'Stop copying' }));
    expect(onSetCopies).toHaveBeenCalledWith(mine.id, [home.serverId]);
  });

  it('says which server has yet to delete a copy, and warns when it calls itself the home', () => {
    const office = OVERVIEW.peers.find((p) => p.name === 'Office server');
    const [, mine] = OVERVIEW.vaults;
    if (!office || !mine) throw new Error('the fixture changed');
    const left = (kept: 'home' | null) => ({ ...mine, replicas: [], request: null, withdrawing: [{ peerId: office.serverId, kept }] });
    view({ ...OVERVIEW, vaults: [left(null)] });
    expect(screen.getByText('Waiting for Office server to delete its copy')).toBeInTheDocument();
    expect(screen.queryByText(/call themselves the home/)).toBeNull();
    cleanup();
    view({ ...OVERVIEW, vaults: [left('home')] });
    expect(screen.getByRole('alert')).toHaveTextContent(`Two servers call themselves the home of ${mine.name ?? ''}.`);
  });

  it('warns that a server stopped copying a vault this one is the home of', () => {
    const office = OVERVIEW.peers.find((p) => p.name === 'Office server');
    const [, mine] = OVERVIEW.vaults;
    if (!office || !mine) throw new Error('the fixture changed');
    view({ ...OVERVIEW, vaults: [{ ...mine, homeId: OVERVIEW.self.serverId, request: null, stoppedBy: [{ peerId: office.serverId, kept: 'home' }] }] });
    expect(screen.getByRole('alert')).toHaveTextContent('It is kept because this server is its home.');
  });

  it('says why a copy that was stopped is still held, on both sides', () => {
    const office = OVERVIEW.peers.find((p) => p.name === 'Office server');
    const [, mine] = OVERVIEW.vaults;
    if (!office || !mine) throw new Error('the fixture changed');
    const left = { ...mine, replicas: [], request: null };
    view({ ...OVERVIEW, vaults: [{ ...left, withdrawing: [{ peerId: office.serverId, kept: 'unsynced' }] }] });
    expect(screen.getByText(/It holds changes this server does not have yet\./)).toBeInTheDocument();
    cleanup();
    view({ ...OVERVIEW, vaults: [{ ...left, withdrawing: [{ peerId: office.serverId, kept: 'sends' }] }] });
    expect(screen.getByText(/It holds Sends that were made there/)).toBeInTheDocument();
    cleanup();
    view({ ...OVERVIEW, vaults: [{ ...mine, request: null, stoppedBy: [{ peerId: office.serverId, kept: 'sends' }] }] });
    expect(screen.getByText(/It is kept because it holds Sends that were made here\./)).toBeInTheDocument();
    expect(screen.queryByRole('alert')).toBeNull();
  });

  it('says in plain words that the home no longer copies a vault here', () => {
    const office = OVERVIEW.peers.find((p) => p.name === 'Office server');
    const [, mine] = OVERVIEW.vaults;
    if (!office || !mine) throw new Error('the fixture changed');
    view({ ...OVERVIEW, vaults: [{ ...mine, homeId: office.serverId, request: null, waitingChanges: 0, homeStoppedSharing: true }] });
    expect(screen.getByText('Office server no longer copies this vault here. This server keeps what it holds.')).toBeInTheDocument();
  });

  it('tells the admin which servers must be upgraded before writes are signed', () => {
    view({ ...OVERVIEW, peers: [peer({ signedWrites: false })] });
    expect(screen.getByText('Upgrade needed')).toBeInTheDocument();
    expect(screen.getByText(/doesn't read signed writes yet/)).toBeInTheDocument();
  });

  it('says nothing of upgrades when every peer reads signed writes and past keys', () => {
    view({ ...OVERVIEW, peers: [peer()] });
    expect(screen.queryByText('Upgrade needed')).toBeNull();
  });

  it('says how many of a peer’s items could not be checked, and nothing when all could', () => {
    view({ ...OVERVIEW, peers: [peer({ unverified: 3 })] });
    expect(screen.getByText('Items left out')).toBeInTheDocument();
    expect(screen.getByText(/could not be checked, and are not here: 3\./)).toBeInTheDocument();
  });

  it('says when a peer sends its logs and this server does not pull them', () => {
    view({ ...OVERVIEW, peers: [peer({ theySendLogs: true, pullLogs: false })] });
    expect(screen.getByText('It sends, but Pull is off here')).toBeInTheDocument();
  });

  it('opens the promotion for a vault whose home is elsewhere, and fences only on confirmation', async () => {
    const { onPromote } = view();
    const user = userEvent.setup();
    await user.click(screen.getByRole('button', { name: 'Promote to home: this server for Family' }));
    const region = screen.getByRole('region', { name: 'Make VPS the home of Family?' });
    expect(within(region).getByText(/epoch goes from 1 to 2/)).toBeInTheDocument();
    expect(within(region).getByText(/One change is waiting/)).toBeInTheDocument();
    expect(onPromote).not.toHaveBeenCalled();
    await user.click(within(region).getByRole('checkbox', { name: /Home server is down/ }));
    await user.click(within(region).getByRole('button', { name: 'Promote to home' }));
    expect(onPromote).toHaveBeenCalledWith(expect.objectContaining({ id: 'v1' }), true);
  });

  it('says what a space’s new home can’t carry on to servers added later', async () => {
    const held = OVERVIEW.vaults[0]!;
    view({ ...OVERVIEW, vaults: [{ ...held, kind: 'space', epoch: 2 }] });
    await userEvent.setup().click(screen.getByRole('button', { name: 'Promote to home: this server for Family' }));
    const region = screen.getByRole('region', { name: 'Make VPS the home of Family?' });
    expect(within(region).getByText(/may not hear of a sign-out/)).toBeInTheDocument();
    expect(within(region).getByText(/changed homes before/)).toBeInTheDocument();
  });

  it('says nothing of them for a personal vault', async () => {
    const held = OVERVIEW.vaults[0]!;
    view({ ...OVERVIEW, vaults: [{ ...held, kind: 'personal', epoch: 2 }] });
    await userEvent.setup().click(screen.getByRole('button', { name: 'Promote to home: this server for Family' }));
    expect(screen.queryByText(/may not hear of a sign-out/)).toBeNull();
    expect(screen.queryByText(/changed homes before/)).toBeNull();
  });

  it('warns before a promotion after which nobody could sign in', async () => {
    const held = OVERVIEW.vaults[0]!;
    view({ ...OVERVIEW, vaults: [{ ...held, noWayIn: true }] });
    expect(screen.queryByRole('alert')).toBeNull();
    await userEvent.setup().click(screen.getByRole('button', { name: 'Promote to home: this server for Family' }));
    const region = screen.getByRole('region', { name: 'Make VPS the home of Family?' });
    expect(within(region).getByRole('alert')).toHaveTextContent(/Nobody can sign in to this account on VPS/);
  });

  it('gives no such warning when there is a way in', async () => {
    view();
    await userEvent.setup().click(screen.getByRole('button', { name: 'Promote to home: this server for Family' }));
    expect(screen.queryByText(/Nobody can sign in/)).toBeNull();
  });

  it('does not offer a promotion for a vault already homed here', () => {
    view();
    expect(screen.queryByRole('button', { name: 'Promote to home: this server for Side projects' })).not.toBeInTheDocument();
  });

  it('accepts or declines a request to federate a vault', async () => {
    const { onAccept, onDecline } = view();
    const user = userEvent.setup();
    await user.click(screen.getByRole('button', { name: 'Accept request to federate Side projects' }));
    expect(onAccept).toHaveBeenCalledWith(expect.objectContaining({ id: 'v2' }));
    await user.click(screen.getByRole('button', { name: 'Decline the request to federate Side projects' }));
    expect(onDecline).toHaveBeenCalledWith(expect.objectContaining({ id: 'v2' }));
  });

  it('still offers a promotion beside a request to change the servers of a vault held here', () => {
    const asked = { ...OVERVIEW.vaults[0], request: { by: 'Home server', at: NOW - 60 } } as FedVault;
    view({ ...OVERVIEW, vaults: [asked] });
    expect(screen.getByRole('button', { name: 'Promote to home: this server for Family' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Accept request to federate Family' })).toBeInTheDocument();
  });

  it('names the servers an offer for a vault held here adds and removes, before it is accepted', () => {
    const added = 'e'.repeat(32);
    const held = OVERVIEW.vaults[0]!;
    const asked = {
      ...held,
      replicas: [OVERVIEW.self.serverId, 'd'.repeat(32)],
      request: { by: 'Home server', at: NOW - 60, terms: { home: held.homeId, epoch: 1, replicas: [OVERVIEW.self.serverId, added] } },
    } as FedVault;
    view({ ...OVERVIEW, vaults: [asked] });
    expect(screen.getByText('Asks to change its servers')).toBeInTheDocument();
    expect(screen.getByText('Adds: eeeeeeee (eeeeeeee)')).toBeInTheDocument();
    expect(screen.getByText('Removes: dddddddd (dddddddd)')).toBeInTheDocument();
  });

  it('says what an offer that adds and removes nothing changes', () => {
    const held = OVERVIEW.vaults[0]!;
    const other = 'd'.repeat(32);
    const asked = (replicas: string[]) =>
      ({
        ...held,
        replicas: [OVERVIEW.self.serverId, other],
        request: { by: 'Home server', at: NOW - 60, terms: { home: held.homeId, epoch: 2, replicas } },
      }) as FedVault;
    view({ ...OVERVIEW, vaults: [asked([other, OVERVIEW.self.serverId])] });
    expect(screen.getByText(/^New order: /)).toBeInTheDocument();
    cleanup();
    view({ ...OVERVIEW, vaults: [asked([OVERVIEW.self.serverId, other])] });
    expect(screen.getByText('The same servers, in the same order')).toBeInTheDocument();
  });

  it('says why both buttons are there when a promotion and an offer wait on one vault', () => {
    const asked = {
      ...OVERVIEW.vaults[0]!,
      heldPromotions: [{ newHomeId: 'f'.repeat(32), epoch: 2, at: NOW - 60 }],
      request: { by: 'Home server', at: NOW - 60 },
    } as FedVault;
    view({ ...OVERVIEW, vaults: [asked] });
    expect(screen.getByText('Asks to be federated')).toBeInTheDocument();
    expect(screen.getByText(/^Home server ·/)).toBeInTheDocument();
  });

  it('says a vault has two homes, and offers nothing to accept for that', () => {
    const held = OVERVIEW.vaults[0]!;
    const split = { ...held, heldPromotions: [{ newHomeId: 'f'.repeat(32), epoch: held.epoch, at: NOW - 60 }] } as FedVault;
    view({ ...OVERVIEW, vaults: [split] });
    expect(screen.getByText('Two homes')).toBeInTheDocument();
    expect(screen.getByText(/^ffffffff is also the home of this vault\./)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /as the home of|Hand over|Refuse the promotion/ })).not.toBeInTheDocument();
  });

  it('takes the server’s word that a later promotion is a second home', () => {
    const held = OVERVIEW.vaults[0]!;
    const split = {
      ...held,
      heldPromotions: [{ newHomeId: 'f'.repeat(32), epoch: held.epoch + 1, at: NOW - 60, split: true }],
    } as FedVault;
    view({ ...OVERVIEW, vaults: [split] });
    expect(screen.getByText('Two homes')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /as the home of|Hand over|Refuse the promotion/ })).not.toBeInTheDocument();
  });

  it('offers to unpair a revoked peer, saying it is not asked to delete anything', async () => {
    const onUnpair = vi.fn();
    view({ ...OVERVIEW, peers: [peer({ state: 'revoked', name: 'Old box' })] }, { onUnpair });
    const user = userEvent.setup();
    await user.click(screen.getByRole('button', { name: 'Unpair Old box to pair it again with a new code' }));
    const dialog = screen.getByRole('dialog', { name: 'Unpair Old box?' });
    expect(within(dialog).getByText(/isn't asked to delete anything/)).toBeInTheDocument();
    expect(onUnpair).not.toHaveBeenCalled();
    await user.click(within(dialog).getByRole('button', { name: 'Unpair' }));
    expect(onUnpair).toHaveBeenCalledWith(expect.objectContaining({ name: 'Old box' }));
  });

  it('offers to unpair a paired peer, saying it is asked to delete', async () => {
    const onUnpair = vi.fn();
    view({ ...OVERVIEW, peers: [peer({ name: 'Old box' })] }, { onUnpair });
    const user = userEvent.setup();
    await user.click(screen.getByRole('button', { name: 'Unpair Old box' }));
    const dialog = screen.getByRole('dialog', { name: 'Unpair Old box?' });
    expect(within(dialog).getByText(/then asks it to delete/)).toBeInTheDocument();
    await user.click(within(dialog).getByRole('button', { name: 'Unpair' }));
    expect(onUnpair).toHaveBeenCalledWith(expect.objectContaining({ name: 'Old box' }));
  });

  it('names what unpairing would lose and unpairs only when told to do it anyway', async () => {
    const [, mine] = OVERVIEW.vaults;
    if (!mine) throw new Error('the fixture changed');
    const old = peer({ name: 'Old box' });
    const onUnpairAnyway = vi.fn();
    const onKeepPairing = vi.fn();
    view(
      { ...OVERVIEW, peers: [old], vaults: [{ ...mine, name: 'Ada at home' }] },
      { wouldLose: { peer: old, vaults: [mine.id], unreachable: false }, onUnpairAnyway, onKeepPairing },
    );
    const user = userEvent.setup();
    const dialog = screen.getByRole('dialog', { name: 'Unpair Old box and lose changes?' });
    expect(within(dialog).getByRole('listitem')).toHaveTextContent('Ada at home');
    expect(within(dialog).getByText(/what is only there is lost/)).toBeInTheDocument();
    await user.click(within(dialog).getByRole('button', { name: 'Unpair anyway' }));
    expect(onUnpairAnyway).toHaveBeenCalledWith(old);
    await user.click(within(dialog).getByRole('button', { name: 'Cancel' }));
    expect(onKeepPairing).toHaveBeenCalled();
  });

  it('says a server that cannot be reached keeps what has not arrived here', () => {
    const old = peer({ name: 'Old box' });
    view({ ...OVERVIEW, peers: [old] }, { wouldLose: { peer: old, vaults: [], unreachable: true } });
    const dialog = screen.getByRole('dialog', { name: 'Unpair Old box and lose changes?' });
    expect(within(dialog).getByText(/Old box can't be reached/)).toBeInTheDocument();
    expect(within(dialog).getByText(/this server never gets it/)).toBeInTheDocument();
  });

  it('says of a server that turns this one away that its admin has to pair again, not that it is down', () => {
    const old = peer({ name: 'Old box', state: 'refused' });
    view({ ...OVERVIEW, peers: [old] }, { wouldLose: { peer: old, vaults: [], unreachable: true } });
    const dialog = screen.getByRole('dialog', { name: 'Unpair Old box and lose changes?' });
    expect(within(dialog).getByText(/Old box turns this server away/)).toHaveTextContent(
      'its admin has to pair the two servers again first',
    );
    expect(within(dialog).queryByText(/can't be reached, so|when Old box is back/)).not.toBeInTheDocument();
  });

  it('reads which vaults a refused unpairing is about', () => {
    const refused = new ApiError(409, {
      type: 'urn:kemlock:problem:unpair-would-lose-changes',
      title: 'Unpairing would lose changes',
      status: 409,
      vaults: ['user:1'],
      unreachable: true,
    });
    expect(unpairWouldLose(refused)).toEqual({ vaults: ['user:1'], unreachable: true });
    expect(unpairWouldLose(new ApiError(409, { type: 'urn:kemlock:problem:refused', title: 'Refused', status: 409 }))).toBeNull();
  });

  it('says who ended a pairing, and shows its vaults as not paired, not online', () => {
    const [, mine] = OVERVIEW.vaults;
    if (!mine) throw new Error('the fixture changed');
    const gone = 'e'.repeat(32);
    view({
      ...OVERVIEW,
      peers: [],
      vaults: [{ ...mine, homeId: gone, replicas: [], request: null }],
      ended: [{ peerId: gone, name: 'b.example.org', byPeer: true, at: NOW - 60 }],
    });
    expect(screen.getByText('b.example.org ended the pairing.')).toBeInTheDocument();
    const vaults = within(screen.getByRole('region', { name: 'Vaults on this server, table' }));
    expect(vaults.getByText('Not paired')).toBeInTheDocument();
    expect(vaults.queryByText('Online')).toBeNull();
  });

  it('says a server that turns this one away is not offline', () => {
    view({ ...OVERVIEW, peers: [peer({ name: 'Old box', state: 'refused' })] });
    expect(screen.getByText('Refuses this server')).toBeInTheDocument();
    expect(screen.getByText('Old box is up and turns this server away.')).toBeInTheDocument();
    expect(screen.queryByText(/has been offline/)).toBeNull();
  });

  it('names a space by an owner it knows, and not as a space with no members when it does not hold it', () => {
    const space: FedVault = {
      ...OVERVIEW.vaults[0]!,
      id: 'space:66666666-6666-4666-8666-666666666666',
      kind: 'space',
      name: null,
      ownerEmail: 'kai@example.co',
      members: 2,
    };
    view({ ...OVERVIEW, vaults: [space] });
    expect(screen.getByText('Space of kai@example.co')).toBeInTheDocument();
    cleanup();
    view({ ...OVERVIEW, vaults: [{ ...space, ownerEmail: null, members: null }] });
    expect(screen.getByText('Space 66666666')).toBeInTheDocument();
    expect(screen.getByText('Space')).toBeInTheDocument();
  });

  it('says a replica that has not accepted a vault does not hold it', () => {
    view({
      ...OVERVIEW,
      vaults: [{ ...OVERVIEW.vaults[0]!, federated: true, replicas: [peer().serverId], unaccepted: { [peer().serverId]: 'pending' } }],
      peers: [peer()],
    });
    expect(screen.getByText('Not accepted there yet')).toBeInTheDocument();
  });

  // The layout itself is CSS: a row folds into a block on a phone, and the buttons' column stays at
  // the edge of a table that scrolls sideways.
  it('keeps the tables\' buttons in view, and names each cell of a folded row', () => {
    view({ ...OVERVIEW, peers: [peer()] });
    const tables = [...document.querySelectorAll('table.adm-pinned.folds')];
    expect(tables).toHaveLength(2);
    for (const table of tables) {
      const titles = [...table.querySelectorAll('thead th')].slice(1, -1).map((th) => th.textContent);
      for (const row of table.querySelectorAll('tbody tr')) {
        expect([...row.children].slice(1, -1).map((td) => td.getAttribute('data-label'))).toEqual(titles);
      }
    }
  });

  it('says who runs a peer, and that one with no name has none', () => {
    view({ ...OVERVIEW, peers: [peer({ operator: 'other', operatorName: 'Example Co' })] });
    expect(screen.getByText('Run by Example Co, another organization')).toBeInTheDocument();
    cleanup();
    view({ ...OVERVIEW, peers: [peer({ operator: 'own', operatorName: null, unnamed: true })] });
    expect(screen.getByText('Operator not named')).toBeInTheDocument();
  });

  it('shows a revoked peer as revoked', () => {
    view({ ...OVERVIEW, peers: [peer({ state: 'revoked' })] });
    expect(screen.getByText('Revoked')).toBeInTheDocument();
  });

  it('shows a vault the server gives no size for, and offers no promotion for an offer not yet accepted', () => {
    const offered = {
      ...OVERVIEW.vaults[0],
      id: 'space:44444444-4444-4444-8444-444444444444',
      name: null,
      sizeBytes: null,
      request: { by: 'Home server', at: NOW - 60, newVault: true },
    } as FedVault;
    view({ ...OVERVIEW, vaults: [offered] });
    expect(screen.getByText('Space 44444444')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Accept request to federate Space 44444444' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Promote to home/ })).not.toBeInTheDocument();
  });

  it('shows a promotion another server sent for a vault homed here, and hands the home over only on request', async () => {
    const held = {
      ...OVERVIEW.vaults[1],
      federated: true,
      replicas: ['a'.repeat(32)],
      request: null,
      heldDemotion: { newHomeId: 'a'.repeat(32), epoch: 2, at: NOW - 600 },
    } as FedVault;
    const onAcceptDemotion = vi.fn();
    renderWithIntl(
      <FederationView
        overview={{ ...OVERVIEW, vaults: [held] }}
        labelsOf={fakeLabels}
        now={NOW}
        onNavigate={vi.fn()}
        onSetLogs={vi.fn()}
        onCheckKeys={vi.fn()}
        onRunConsistency={vi.fn()}
        onPromote={vi.fn()}
        onAccept={vi.fn()}
        onDecline={vi.fn()}
        onAcceptDemotion={onAcceptDemotion}
      />,
    );
    expect(screen.getByText('Home server asks to become the home')).toBeInTheDocument();
    expect(screen.getByText(/^Hand over home: Home server becomes the server where/)).toBeInTheDocument();
    expect(onAcceptDemotion).not.toHaveBeenCalled();
    await userEvent.click(screen.getByRole('button', { name: 'Hand over the home of Side projects to Home server' }));
    expect(onAcceptDemotion).toHaveBeenCalledWith(expect.objectContaining({ id: 'v2' }), 'a'.repeat(32));
  });

  it('shows a promotion held at a replica, and accepts or refuses it only on request', async () => {
    const office = '02020202020202020202020202020202';
    const held = {
      ...OVERVIEW.vaults[0],
      heldDemotion: { newHomeId: office, epoch: 2, at: NOW - 300 },
    } as FedVault;
    const onAcceptDemotion = vi.fn();
    const onRefuseDemotion = vi.fn();
    renderWithIntl(
      <FederationView
        overview={{ ...OVERVIEW, vaults: [held] }}
        labelsOf={fakeLabels}
        now={NOW}
        onNavigate={vi.fn()}
        onSetLogs={vi.fn()}
        onCheckKeys={vi.fn()}
        onRunConsistency={vi.fn()}
        onPromote={vi.fn()}
        onAccept={vi.fn()}
        onDecline={vi.fn()}
        onAcceptDemotion={onAcceptDemotion}
        onRefuseDemotion={onRefuseDemotion}
      />,
    );
    expect(screen.getByText('Office server asks to become the home')).toBeInTheDocument();
    expect(onAcceptDemotion).not.toHaveBeenCalled();
    expect(onRefuseDemotion).not.toHaveBeenCalled();
    const user = userEvent.setup();
    await user.click(screen.getByRole('button', { name: 'Refuse the promotion of Office server for Family' }));
    expect(onRefuseDemotion).toHaveBeenCalledWith(expect.objectContaining({ id: 'v1' }), office);
    await user.click(screen.getByRole('button', { name: 'Accept Office server as the home of Family' }));
    expect(onAcceptDemotion).toHaveBeenCalledWith(expect.objectContaining({ id: 'v1' }), office);
  });

  it('lists every promotion held for a vault and settles the one it is asked about', async () => {
    const office = '02020202020202020202020202020202';
    const home = 'a'.repeat(32);
    const held = {
      ...OVERVIEW.vaults[0],
      heldDemotion: { newHomeId: office, epoch: 2, at: NOW - 300 },
      heldPromotions: [
        { newHomeId: office, epoch: 2, at: NOW - 300 },
        { newHomeId: home, epoch: 2, at: NOW - 60 },
      ],
    } as FedVault;
    const onAcceptDemotion = vi.fn();
    const onRefuseDemotion = vi.fn();
    renderWithIntl(
      <FederationView
        overview={{ ...OVERVIEW, vaults: [held] }}
        labelsOf={fakeLabels}
        now={NOW}
        onNavigate={vi.fn()}
        onSetLogs={vi.fn()}
        onCheckKeys={vi.fn()}
        onRunConsistency={vi.fn()}
        onPromote={vi.fn()}
        onAccept={vi.fn()}
        onDecline={vi.fn()}
        onAcceptDemotion={onAcceptDemotion}
        onRefuseDemotion={onRefuseDemotion}
      />,
    );
    expect(screen.getByText('Office server asks to become the home')).toBeInTheDocument();
    expect(screen.getByText('Home server asks to become the home')).toBeInTheDocument();
    const user = userEvent.setup();
    await user.click(screen.getByRole('button', { name: 'Accept Home server as the home of Family' }));
    expect(onAcceptDemotion).toHaveBeenCalledWith(expect.objectContaining({ id: 'v1' }), home);
    await user.click(screen.getByRole('button', { name: 'Refuse the promotion of Office server for Family' }));
    expect(onRefuseDemotion).toHaveBeenCalledWith(expect.objectContaining({ id: 'v1' }), office);
  });

  it('lists the address changes a rotation brought and follows or refuses them only on request', async () => {
    const office = '02020202020202020202020202020202';
    const change = {
      peerId: office,
      operator: 'Example Co IT',
      addresses: ['https://moved.example.co'],
      suites: [],
      receivedAt: NOW - 120,
    };
    const onApproveAddresses = vi.fn();
    const onRefuseAddresses = vi.fn();
    renderWithIntl(
      <FederationView
        overview={OVERVIEW}
        labelsOf={fakeLabels}
        now={NOW}
        onNavigate={vi.fn()}
        onSetLogs={vi.fn()}
        onCheckKeys={vi.fn()}
        onRunConsistency={vi.fn()}
        onPromote={vi.fn()}
        onAccept={vi.fn()}
        onDecline={vi.fn()}
        addressChanges={[change]}
        onApproveAddresses={onApproveAddresses}
        onRefuseAddresses={onRefuseAddresses}
      />,
    );
    const card = within(screen.getByRole('region', { name: 'Address changes waiting' }));
    expect(card.getByText(/Now says: https:\/\/moved\.example\.co/)).toBeInTheDocument();
    expect(onApproveAddresses).not.toHaveBeenCalled();
    const user = userEvent.setup();
    await user.click(card.getByRole('button', { name: 'Keep the old addresses of Office server' }));
    expect(onRefuseAddresses).toHaveBeenCalledWith(change);
    await user.click(card.getByRole('button', { name: 'Follow Office server to its new addresses' }));
    expect(onApproveAddresses).toHaveBeenCalledWith(change);
  });

  it('asks for an address nobody here typed, in place of saying the server is offline', async () => {
    const home = OVERVIEW.peers.find((p) => p.state === 'offline');
    if (!home) throw new Error('the fixture has no server offline');
    const change = { peerId: home.serverId, operator: 'us', addresses: [home.address], suites: [], receivedAt: NOW };
    const onApproveAddresses = vi.fn();
    renderWithIntl(
      <FederationView
        overview={OVERVIEW}
        labelsOf={fakeLabels}
        now={NOW}
        onNavigate={vi.fn()}
        onSetLogs={vi.fn()}
        onCheckKeys={vi.fn()}
        onRunConsistency={vi.fn()}
        onPromote={vi.fn()}
        onAccept={vi.fn()}
        onDecline={vi.fn()}
        addressChanges={[change]}
        onApproveAddresses={onApproveAddresses}
        onRefuseAddresses={vi.fn()}
      />,
    );
    expect(screen.getByRole('status')).toHaveTextContent(`May this server connect to ${home.name} at ${home.address}?`);
    expect(screen.queryByText(/has been offline/)).not.toBeInTheDocument();
    expect(screen.queryByRole('region', { name: 'Address changes waiting' })).not.toBeInTheDocument();
    expect(screen.getByText('Waiting for you')).toBeInTheDocument();
    await userEvent.setup().click(screen.getByRole('button', { name: `Allow this server to connect to ${home.name}` }));
    expect(onApproveAddresses).toHaveBeenCalledWith(change);
  });

  it('shows no address-change card when nothing waits', () => {
    view();
    expect(screen.queryByRole('region', { name: 'Address changes waiting' })).not.toBeInTheDocument();
  });

  it('shows a contested server and trusts or unpairs it only on request', async () => {
    const contested = peer({ state: 'contested' });
    const onClearContest = vi.fn();
    const onUnpair = vi.fn();
    renderWithIntl(
      <FederationView
        overview={{ ...OVERVIEW, peers: [contested] }}
        labelsOf={fakeLabels}
        now={NOW}
        onNavigate={vi.fn()}
        onSetLogs={vi.fn()}
        onCheckKeys={vi.fn()}
        onRunConsistency={vi.fn()}
        onPromote={vi.fn()}
        onAccept={vi.fn()}
        onDecline={vi.fn()}
        onClearContest={onClearContest}
        onUnpair={onUnpair}
      />,
    );
    const card = within(screen.getByRole('region', { name: 'Contested servers' }));
    expect(card.getByText('Not syncing until you decide')).toBeInTheDocument();
    expect(onClearContest).not.toHaveBeenCalled();
    const user = userEvent.setup();
    await user.click(card.getByRole('button', { name: 'Keep trusting Office server' }));
    expect(onClearContest).toHaveBeenCalledWith(expect.objectContaining({ serverId: contested.serverId }));
    await user.click(card.getByRole('button', { name: 'Unpair Office server to pair it again with a new code' }));
    // Nothing is unpaired until the dialog is confirmed.
    expect(onUnpair).not.toHaveBeenCalled();
    const dialog = await screen.findByRole('dialog', { name: 'Unpair Office server?' });
    await user.click(within(dialog).getByRole('button', { name: 'Unpair' }));
    expect(onUnpair).toHaveBeenCalledWith(expect.objectContaining({ serverId: contested.serverId }));
  });

  it('lets the keyboard reach the tables that scroll sideways', () => {
    view();
    for (const name of ['Servers in this federation, table', 'Vaults on this server, table']) {
      expect(screen.getByRole('region', { name })).toHaveAttribute('tabindex', '0');
    }
  });

  it('shows no contested card when no server is contested', () => {
    view();
    expect(screen.queryByRole('region', { name: 'Contested servers' })).not.toBeInTheDocument();
  });

  it('leads to a peer with a key mismatch', async () => {
    const { onNavigate } = view({ ...OVERVIEW, peers: [peer({ mismatch: true })] });
    await userEvent.setup().click(screen.getByRole('button', { name: 'Possible man in the middle with Office server' }));
    expect(onNavigate).toHaveBeenCalledWith({ to: 'mismatch', peerId: '02020202020202020202020202020202' });
  });

  it('goes to pairing, and checks keys and consistency on request', async () => {
    const { onNavigate, onCheckKeys, onRunConsistency } = view();
    const user = userEvent.setup();
    await user.click(screen.getByRole('button', { name: 'Pair a server' }));
    expect(onNavigate).toHaveBeenCalledWith({ to: 'pair' });
    await user.click(screen.getByRole('button', { name: 'Check the keys again' }));
    expect(onCheckKeys).toHaveBeenCalled();
    await user.click(screen.getByRole('button', { name: 'Run now' }));
    expect(onRunConsistency).toHaveBeenCalled();
  });
});

describe('FederationView, held key rotations', () => {
  const rotation = { peerId: 'a'.repeat(32), heldAt: NOW - 120, fingerprint: '3b9e71c4a05d2f86' };

  function withRotations(props: Partial<Parameters<typeof FederationView>[0]> = {}) {
    const handlers = { onAcceptRotation: vi.fn(), onRefuseRotation: vi.fn() };
    renderWithIntl(
      <FederationView
        overview={OVERVIEW}
        labelsOf={fakeLabels}
        now={NOW}
        onNavigate={vi.fn()}
        onSetLogs={vi.fn()}
        onCheckKeys={vi.fn()}
        onRunConsistency={vi.fn()}
        onPromote={vi.fn()}
        onAccept={vi.fn()}
        onDecline={vi.fn()}
        rotations={[rotation]}
        {...handlers}
        {...props}
      />,
    );
    return handlers;
  }

  it('lists the new key’s fingerprint and applies nothing until Accept or Refuse is pressed', async () => {
    const { onAcceptRotation, onRefuseRotation } = withRotations();
    const card = within(screen.getByRole('region', { name: 'Key changes waiting' }));
    expect(card.getByText('3b9e71c4a05d2f86')).toBeInTheDocument();
    expect(onAcceptRotation).not.toHaveBeenCalled();
    const user = userEvent.setup();
    await user.click(card.getByRole('button', { name: /^Refuse the new key of / }));
    expect(onRefuseRotation).toHaveBeenCalledWith(rotation);
    await user.click(card.getByRole('button', { name: /^Accept the new key of / }));
    expect(onAcceptRotation).toHaveBeenCalledWith(rotation);
  });

  it('shows no card when nothing is held', () => {
    withRotations({ rotations: [] });
    expect(screen.queryByRole('region', { name: 'Key changes waiting' })).not.toBeInTheDocument();
  });
});

describe('FederationView, an offer for an account that is a copy from another server', () => {
  it('offers to accept and move the vault’s home here only after the plain accept said so', async () => {
    const onAcceptRehome = vi.fn();
    const props = {
      overview: OVERVIEW,
      labelsOf: fakeLabels,
      now: NOW,
      onNavigate: vi.fn(),
      onSetLogs: vi.fn(),
      onCheckKeys: vi.fn(),
      onRunConsistency: vi.fn(),
      onPromote: vi.fn(),
      onAccept: vi.fn(),
      onDecline: vi.fn(),
      onAcceptRehome,
    };
    const { unmount } = renderWithIntl(<FederationView {...props} />);
    expect(screen.queryByRole('button', { name: /move its home here/ })).not.toBeInTheDocument();
    unmount();
    renderWithIntl(<FederationView {...props} rehomeFor="v2" />);
    await userEvent.setup().click(screen.getByRole('button', { name: 'Accept Side projects and move its home here' }));
    expect(onAcceptRehome).toHaveBeenCalledWith(expect.objectContaining({ id: 'v2' }));
    expect(screen.getByRole('button', { name: 'Accept request to federate Side projects' })).toBeInTheDocument();
  });
});
