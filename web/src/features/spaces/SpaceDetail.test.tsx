import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { ApiError } from '@/api/errors';
import { NO_CHAIN } from '@/test/fake-space-crypto';
import { renderWithIntl } from '@/test/render';
import { INFRA, ME, detail, spaceView } from './fixtures';
import { ChainRefused, FenceRefused, SpaceMoved, type SpaceMove } from './model';
import SpaceDetail from './SpaceDetail';

const state = vi.hoisted(() => ({
  trusted: false,
  marked: false,
  gone: false,
  refusal: undefined as unknown,
  moved: undefined as SpaceMove | undefined,
  role: 'owner' as 'owner' | 'member',
  loads: 0,
}));
const confirmMove = vi.hoisted(() => vi.fn(async (..._args: unknown[]) => {}));
const setPolicies = vi.hoisted(() => vi.fn(async (..._args: unknown[]) => ({ appended: true })));

vi.mock('@tanstack/react-router', () => ({ useNavigate: () => vi.fn(), useParams: () => ({ spaceId: '10000000-0000-4000-8000-000000000001' }) }));
vi.mock('@/manifest/instance', () => ({
  manifestKeeper: { acceptedManifest: async () => null, recheck: async () => undefined },
}));
vi.mock('@/features/vault/hooks', () => ({ acceptRestored: vi.fn(), putHeldBy: vi.fn() }));
vi.mock('./SpaceFiles', () => ({ SpaceFiles: () => null }));
vi.mock('./deps', () => ({
  spaceDeps: { api: {}, crypto: { available: true } },
  offersSso: async () => false,
}));
vi.mock('./boxes', async (original) => ({
  ...(await original<typeof import('./boxes')>()),
  signedInAccount: () => 'me',
}));
vi.mock('./chain', async (original) => ({
  ...(await original<typeof import('./chain')>()),
  acceptFirstContact: async () => {
    state.trusted = true;
    return { kind: 'verified', view: {} };
  },
}));
vi.mock('./model', async (original) => ({
  ...(await original<typeof import('./model')>()),
  grantAccess: async () => {
    throw state.refusal ?? new ChainRefused('invalid', null);
  },
  itemsToReseal: async () => [],
  sealPending: async () => false,
  setPolicies,
  confirmMove,
  loadSpaceDetail: async () => {
    state.loads += 1;
    if (state.gone) throw new ApiError(404, undefined);
    const view = spaceView();
    return state.trusted
      ? detail({
          view: { ...view, me: { ...view.me, role: state.role } },
          ...(state.moved ? { moved: state.moved } : {}),
          trust: {
            kind: 'verified',
            view: { ...NO_CHAIN, chained: true, trusted: true, space: { ...NO_CHAIN.space, marked: state.marked } },
          },
        })
      : detail({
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
        });
  },
}));

describe('after "It matches"', () => {
  it('reads the vault again at once, so its items open without a reload', async () => {
    const client = new QueryClient();
    // As on this page: the vault was read before, and nothing on screen is watching it.
    const sync = vi.fn(async () => [{ id: 'shared', opened: state.trusted }]);
    await client.prefetchQuery({ queryKey: ['vault'], queryFn: sync });
    renderWithIntl(
      <QueryClientProvider client={client}>
        <SpaceDetail />
      </QueryClientProvider>,
    );
    const user = userEvent.setup();
    await user.type(await screen.findByLabelText(/Type the last group of digits/), '67890');
    await user.click(screen.getByRole('button', { name: 'It matches' }));
    await waitFor(() => expect(client.getQueryData(['vault'])).toEqual([{ id: 'shared', opened: true }]));
    expect(sync).toHaveBeenCalledTimes(2);
  });
});

describe('a change the chain refuses', () => {
  const grant = async () => {
    renderWithIntl(
      <QueryClientProvider client={new QueryClient()}>
        <SpaceDetail />
      </QueryClientProvider>,
    );
    await userEvent.setup().click(await screen.findByRole('button', { name: 'Grant' }));
  };

  it('is said to wait for the keys while one waits to be replaced', async () => {
    Object.assign(state, { trusted: true, marked: true });
    await grant();
    expect(await screen.findByRole('alert')).toHaveTextContent("The space waits for its keys to be replaced, so it can't be changed yet.");
  });

  it('gives the reason otherwise', async () => {
    Object.assign(state, { trusted: true, marked: false });
    await grant();
    expect(await screen.findByRole('alert')).toHaveTextContent("The space's rules didn't allow that change. Reload the page and try again.");
  });
});

describe('a change that would leave a collection with nobody to edit it', () => {
  it('names the collection and what to do first', async () => {
    const refusal = new ApiError(422, {
      type: 'urn:kemlock:problem:collection-needs-editor',
      title: 'Nobody else can edit a collection that holds items',
      status: 422,
      collections: [INFRA],
    });
    Object.assign(state, { trusted: true, marked: false, refusal });
    renderWithIntl(
      <QueryClientProvider client={new QueryClient()}>
        <SpaceDetail />
      </QueryClientProvider>,
    );
    await userEvent.setup().click(await screen.findByRole('button', { name: 'Grant' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('Nobody else can edit the collection “Infrastructure”');
    state.refusal = undefined;
  });
});

describe('someone taken out of the space while its page is open', () => {
  it('sees nothing more of it, and why', async () => {
    Object.assign(state, { trusted: true, marked: false, gone: false });
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    renderWithIntl(
      <QueryClientProvider client={client}>
        <SpaceDetail />
      </QueryClientProvider>,
    );
    expect(await screen.findByRole('heading', { name: 'Who opens what' })).toBeInTheDocument();
    state.gone = true;
    await client.invalidateQueries();
    expect(await screen.findByRole('alert')).toHaveTextContent("This space isn't there any more, or you no longer have access to it.");
    expect(screen.queryByRole('heading', { name: 'Who opens what' })).not.toBeInTheDocument();
  });
});

describe('the rules of a space', () => {
  it('are on its page, and saved as a change of the space', async () => {
    Object.assign(state, { trusted: true, marked: false, gone: false });
    renderWithIntl(
      <QueryClientProvider client={new QueryClient()}>
        <SpaceDetail />
      </QueryClientProvider>,
    );
    const user = userEvent.setup();
    await user.click(await screen.findByRole('switch', { name: 'No Sends' }));
    await user.click(screen.getByRole('button', { name: 'Save rules' }));
    await waitFor(() => expect(setPolicies).toHaveBeenCalledOnce());
    expect(setPolicies.mock.calls[0]?.[2]).toEqual({ disableSend: true });
  });
});

describe('a space whose home moved', () => {
  const HOME = 'https://nas.example.org';
  const sign: SpaceMove = { kind: 'sign', address: HOME, moves: [] };
  const open = (moved: SpaceMove | undefined, role: 'owner' | 'member' = 'owner', marked = false) => {
    confirmMove.mockClear();
    Object.assign(state, { trusted: true, marked, gone: false, refusal: undefined, moved, role });
    renderWithIntl(
      <QueryClientProvider client={new QueryClient()}>
        <SpaceDetail />
      </QueryClientProvider>,
    );
  };
  const press = () => userEvent.setup().click(screen.getByRole('button', { name: 'Confirm the move' }));

  it('is confirmed only by the Owner’s press, which is told where it moved', async () => {
    confirmMove.mockReset();
    open(sign);
    expect(await screen.findByText(`It now lives at ${HOME}. Confirm the move only if you expected it. Until then nothing about its people can change.`)).toBeVisible();
    expect(confirmMove).not.toHaveBeenCalled();
    await press();
    await waitFor(() => expect(confirmMove).toHaveBeenCalledTimes(1));
    state.role = 'owner';
  });

  it('reads the space again after a confirmation that failed, and can try again', async () => {
    open(sign);
    await screen.findByText('This space moved to another server');
    confirmMove.mockRejectedValueOnce(new FenceRefused('bad promotion'));
    const loads = state.loads;
    await press();
    expect(await screen.findByText("The record of the move didn't check out, so nothing was signed.")).toBeVisible();
    await waitFor(() => expect(state.loads).toBeGreaterThan(loads));
    await press();
    await waitFor(() => expect(confirmMove).toHaveBeenCalledTimes(2));
  });

  it('says the confirmation was refused, keys waiting or not', async () => {
    open(sign, 'owner', true);
    await screen.findByText('This space moved to another server');
    confirmMove.mockRejectedValueOnce(new FenceRefused('invalid'));
    await press();
    expect(await screen.findByText("The move wasn't confirmed. Reload the page and try again.")).toBeVisible();
  });

  it('tells a member that an Owner has to open it, and where', async () => {
    open({ kind: 'owner', address: HOME }, 'member');
    expect(await screen.findByText(`They need to open it at ${HOME}.`)).toBeVisible();
    expect(screen.getByText('An owner has to open this space before anything about its people can change. Your items still work.')).toBeVisible();
    expect(screen.queryByRole('button', { name: 'Confirm the move' })).toBeNull();
  });

  it('tells an Owner on another server to open it there themselves', async () => {
    open({ kind: 'owner', address: HOME, you: true });
    expect(await screen.findByText(`Open this space at ${HOME} to confirm the move. Until then nothing about its people can change.`)).toBeVisible();
    expect(screen.queryByText(/An owner has to/)).toBeNull();
  });

  it.each<[string, unknown, string]>([
    ['an Owner who can confirm it', new SpaceMoved(sign), 'This space moved to another server. Confirm the move first, with the button above.'],
    [
      'an Owner on another server',
      new SpaceMoved({ kind: 'owner', address: HOME, you: true }),
      `This space moved to another server. Open it at ${HOME} and confirm the move first.`,
    ],
    [
      'a member',
      new SpaceMoved({ kind: 'owner' }),
      'This space moved to another server. An owner has to open it before anything about its people can change.',
    ],
    [
      'a move nothing proves',
      new SpaceMoved({ kind: 'unproven' }),
      "This space moved to another server, and the move can't be checked here. Nothing about its people can change until it can.",
    ],
    [
      'a move the page had not read',
      new ApiError(422, {
        type: 'urn:kemlock:problem:space-chain-refused',
        title: 'The record was refused',
        status: 422,
        reason: 'bad epoch',
      }),
      'This space moved to another server since this page read it. Reload the page to see what to do.',
    ],
  ])('gives a change refused for the move its own reason: %s', async (_who, refusal, words) => {
    open(undefined);
    state.refusal = refusal;
    await userEvent.setup().click(await screen.findByRole('button', { name: 'Grant' }));
    expect(await screen.findByRole('alert')).toHaveTextContent(words);
  });
});
