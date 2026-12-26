import { cleanup, render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import type { PairingState } from '@/api/admin';
import { ApiError } from '@/api/errors';
import { I18nProvider } from '@/i18n';
import { renderWithIntl } from '@/test/render';
import { NOW, SESSION, peer } from './fixtures';
import { ALL_ACKS, type CompareFn, PairView, canConfirm, compareKeys, isPairingCode, isPeerUrl } from './Pair';

const compare: CompareFn = async () => ({
  words: 'tulip-anchor-rover-mint-ladle-orbit',
  selfShort: '3B9E 71C4 A05D 2F86',
  peerShort: '9F14 D6A2 3C78 E05B',
});

function view(state: PairingState, props: Partial<Parameters<typeof PairView>[0]> = {}) {
  const handlers = {
    onNewCode: vi.fn(),
    onConnect: vi.fn(),
    onConfirm: vi.fn(),
    onCancel: vi.fn(),
    onNavigate: vi.fn(),
  };
  renderWithIntl(<PairView state={state} compare={compare} now={NOW} {...handlers} {...props} />);
  return handlers;
}

describe('canConfirm', () => {
  it('needs the six words to match, and every acknowledgement for another organisation', () => {
    expect(canConfirm(SESSION, false, ALL_ACKS)).toBe(false);
    expect(canConfirm(SESSION, true, [])).toBe(false);
    expect(canConfirm(SESSION, true, ['metadata', 'no-delete'])).toBe(false);
    expect(canConfirm(SESSION, true, ALL_ACKS)).toBe(true);
  });

  it('needs no acknowledgement for a server you run yourself', () => {
    const own = { ...SESSION, peer: { ...SESSION.peer, operator: 'own' as const, operatorName: null } };
    expect(canConfirm(own, true, [])).toBe(true);
    expect(canConfirm(own, false, [])).toBe(false);
  });

  it('takes two servers nobody named for two organisations', () => {
    const unnamed = { ...SESSION, peer: { ...SESSION.peer, operator: 'own' as const, operatorName: null, unnamed: true } };
    expect(canConfirm(unnamed, true, [])).toBe(false);
    expect(canConfirm(unnamed, true, ALL_ACKS)).toBe(true);
  });
});

describe('PairView, step 1', () => {
  it('shows this server\'s one-time code with its expiry, and makes a new one on request', async () => {
    const { onNewCode } = view({ code: { code: 'HXQ7-42MD-R9KT', expiresAt: NOW + 540 }, session: null });
    expect(screen.getByText('HXQ7-42MD-R9KT')).toBeInTheDocument();
    expect(screen.getByText(/Good for one try, right or wrong\. Expires at .*, in 9 minutes\./)).toBeInTheDocument();
    await userEvent.setup().click(screen.getByRole('button', { name: 'Make a new code' }));
    expect(onNewCode).toHaveBeenCalled();
  });

  it('leaves this server\'s name out of the lede until a pairing session brings it', () => {
    view({ code: null, session: null });
    expect(screen.getByText(/copy the vaults you choose to each other, still encrypted\.$/)).toBeInTheDocument();
    expect(screen.queryByText(/This server is/)).not.toBeInTheDocument();
  });

  it('connects to another server with its address and code', async () => {
    const { onConnect } = view({ code: null, session: null });
    const user = userEvent.setup();
    const connect = screen.getByRole('button', { name: 'Connect' });
    expect(connect).toBeDisabled();
    await user.type(screen.getByLabelText('Its address'), 'https://vps.example.org');
    await user.type(screen.getByLabelText('Its one-time code'), '7KP2-WQ4N-D8RJ');
    await user.click(connect);
    expect(onConnect).toHaveBeenCalledWith('https://vps.example.org', '7KP2-WQ4N-D8RJ');
    expect(screen.queryByText('The six words for both keys')).not.toBeInTheDocument();
  });
});

describe('PairView, the connect form', () => {
  it('blocks Connect and marks the fields while the address or code is the wrong shape', async () => {
    const { onConnect } = view({ code: null, session: null });
    const user = userEvent.setup();
    await user.type(screen.getByLabelText('Its address'), 'vps.example.org');
    await user.type(screen.getByLabelText('Its one-time code'), 'abc');
    await user.click(screen.getByRole('button', { name: 'Connect' }));
    expect(onConnect).not.toHaveBeenCalled();
    expect(screen.getByLabelText('Its address')).toHaveAttribute('aria-invalid', 'true');
    expect(screen.getByLabelText('Its one-time code')).toHaveAttribute('aria-invalid', 'true');
    expect(screen.getByLabelText('Its address')).toHaveAccessibleDescription(/Type the web address/);
  });

  it('says whether the code or the address is at fault', () => {
    const problem = (status: number, slug: string) =>
      new ApiError(status, { type: `urn:kemlock:problem:${slug}`, title: slug, status });
    view({ code: null, session: null }, { error: problem(400, 'pairing-failed') });
    expect(screen.getByRole('alert')).toHaveTextContent('good for one try');
    cleanup();
    view({ code: null, session: null }, { error: problem(502, 'peer-unavailable') });
    expect(screen.getByRole('alert')).toHaveTextContent('could not be reached');
  });
});

describe('isPeerUrl', () => {
  it('takes an http or https URL with a host, an IPv6 one in brackets, and nothing else', () => {
    expect(isPeerUrl('https://peer.example.org')).toBe(true);
    expect(isPeerUrl('http://10.0.0.5:8443/')).toBe(true);
    expect(isPeerUrl('https://[2001:db8::1]:8443')).toBe(true);
    expect(isPeerUrl('peer.example.org')).toBe(false);
    expect(isPeerUrl('ftp://peer.example.org')).toBe(false);
  });
});

describe('isPairingCode', () => {
  it('reads a code as the server does', () => {
    expect(isPairingCode('7KP2-WQ4N-D8RJ')).toBe(true);
    expect(isPairingCode(' 7kp2 wq4n d8rj ')).toBe(true);
    expect(isPairingCode('7KP2WQ4ND8RJ')).toBe(true);
    expect(isPairingCode('OIL2-WQ4N-D8RJ')).toBe(true);
    expect(isPairingCode('7KP2-WQ4N-D8RU')).toBe(false);
    expect(isPairingCode('7KP2-WQ4N')).toBe(false);
  });
});

describe('PairView, with a connected server', () => {
  async function ready() {
    const handlers = view({ code: null, session: SESSION });
    await screen.findByText('tulip-anchor-rover-mint-ladle-orbit');
    return handlers;
  }

  it('shows the six words worked out here, and each key\'s short form', async () => {
    await ready();
    expect(screen.getByText('3B9E 71C4 A05D 2F86')).toBeInTheDocument();
    expect(screen.getByText('9F14 D6A2 3C78 E05B')).toBeInTheDocument();
  });

  it('stays closed until the words match and every acknowledgement is given', async () => {
    const { onConfirm } = await ready();
    const user = userEvent.setup();
    const pair = screen.getByRole('button', { name: 'Pair with Office server' });
    expect(pair).toBeDisabled();
    await user.click(screen.getByRole('checkbox', { name: /six words match/ }));
    expect(pair).toBeDisabled();
    await user.click(screen.getByRole('checkbox', { name: /sees the metadata/ }));
    await user.click(screen.getByRole('checkbox', { name: /make Office server delete/ }));
    expect(pair).toBeDisabled();
    await user.click(screen.getByRole('checkbox', { name: /cross-border transfer/ }));
    expect(pair).toBeEnabled();
    await user.click(pair);
    expect(onConfirm).toHaveBeenCalledWith({
      wordsMatch: true,
      acknowledged: ['metadata', 'no-delete', 'cross-border'],
      offer: [],
      sendLogs: false,
      pullLogs: false,
    });
  });

  it('offers the chosen vaults, with the log switches', async () => {
    const { onConfirm } = await ready();
    const user = userEvent.setup();
    await user.click(screen.getByRole('checkbox', { name: /six words match/ }));
    for (const name of [/sees the metadata/, /make Office server delete/, /cross-border transfer/]) {
      await user.click(screen.getByRole('checkbox', { name }));
    }
    await user.click(screen.getByRole('checkbox', { name: /Lab notes/ }));
    await user.click(screen.getByRole('switch', { name: /Send our logs/ }));
    await user.click(screen.getByRole('button', { name: 'Pair and offer to Office server' }));
    expect(onConfirm).toHaveBeenCalledWith(
      expect.objectContaining({ offer: ['v9'], sendLogs: true, pullLogs: false }),
    );
  });

  it('says what a chosen space may not send to a server added after it changed homes', async () => {
    await ready();
    expect(screen.queryByText(/changed homes may not send/)).toBeNull();
    await userEvent.setup().click(screen.getByRole('checkbox', { name: /Lab notes/ }));
    expect(screen.getByText(/changed homes may not send/)).toBeInTheDocument();
  });

  it('asks for no acknowledgements from a server of the same organisation', async () => {
    const own = { ...SESSION, peer: { ...SESSION.peer, operator: 'own' as const, operatorName: null } };
    view({ code: null, session: own });
    await screen.findByText('tulip-anchor-rover-mint-ladle-orbit');
    expect(screen.queryByRole('checkbox', { name: /sees the metadata/ })).not.toBeInTheDocument();
    await userEvent.setup().click(screen.getByRole('checkbox', { name: /six words match/ }));
    expect(screen.getByRole('button', { name: 'Pair with Office server' })).toBeEnabled();
  });

  it('asks for them when neither server names who runs it', async () => {
    const unnamed = { ...SESSION, peer: { ...SESSION.peer, operator: 'own' as const, operatorName: null, unnamed: true } };
    view({ code: null, session: unnamed });
    expect(await screen.findByRole('heading', { name: 'Office server may be run by someone else' })).toBeInTheDocument();
    expect(screen.getByRole('checkbox', { name: /sees the metadata/ })).toBeInTheDocument();
  });

  it("shows the server's own words when the other server's key is not known here", async () => {
    const unkeyed = {
      ...SESSION,
      peer: { ...SESSION.peer, identityKey: '' },
      words: 'tulip-anchor-rover-mint-ladle-orbit',
    };
    view({ code: null, session: unkeyed }, { compare: compareKeys });
    expect(await screen.findByText('tulip-anchor-rover-mint-ladle-orbit')).toBeInTheDocument();
    expect(screen.queryByText('3B9E 71C4 A05D 2F86')).not.toBeInTheDocument();
  });

  it('never works words out from a missing key', async () => {
    await expect(compareKeys(SESSION.self, { ...SESSION.peer, identityKey: '' })).rejects.toThrow('a key is missing');
  });

  it('cancels', async () => {
    const { onCancel } = await ready();
    await userEvent.setup().click(screen.getByRole('button', { name: 'Cancel' }));
    expect(onCancel).toHaveBeenCalled();
  });
});

describe('PairView, once paired', () => {
  it('says so and leads back to Federation', async () => {
    const { onNavigate } = view({ code: null, session: null }, { paired: peer() });
    expect(screen.getByText('Paired with Office server. Its identity key is pinned.')).toBeInTheDocument();
    await userEvent.setup().click(screen.getByRole('button', { name: 'Back to Federation' }));
    expect(onNavigate).toHaveBeenCalledWith({ to: 'federation' });
  });
});

describe('PairView, another peer', () => {
  it('starts from an unticked box when the server waiting, or its key, changes', async () => {
    const handlers = { onNewCode: vi.fn(), onConnect: vi.fn(), onConfirm: vi.fn(), onCancel: vi.fn(), onNavigate: vi.fn() };
    const page = (session: typeof SESSION) => (
      <I18nProvider>
        <PairView state={{ code: null, session }} compare={compare} now={NOW} {...handlers} />
      </I18nProvider>
    );
    const rendered = render(page(SESSION));
    const user = userEvent.setup();
    await user.click(await screen.findByRole('checkbox', { name: /six words match/ }));
    expect(screen.getByRole('checkbox', { name: /six words match/ })).toBeChecked();
    rendered.rerender(page({ ...SESSION, peer: { ...SESSION.peer, identityKey: 'another-key' } }));
    expect(await screen.findByRole('checkbox', { name: /six words match/ })).not.toBeChecked();
  });
});
