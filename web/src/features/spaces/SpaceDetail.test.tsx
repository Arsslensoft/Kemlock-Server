import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { NO_CHAIN } from '@/test/fake-space-crypto';
import { renderWithIntl } from '@/test/render';
import { ME, detail } from './fixtures';
import SpaceDetail from './SpaceDetail';

const state = vi.hoisted(() => ({ trusted: false }));

vi.mock('@tanstack/react-router', () => ({ useNavigate: () => vi.fn(), useParams: () => ({ spaceId: '10000000-0000-4000-8000-000000000001' }) }));
vi.mock('@/manifest/instance', () => ({
  manifestKeeper: { acceptedManifest: async () => null, verify: async () => undefined },
}));
vi.mock('@/features/vault/hooks', () => ({ acceptRestored: vi.fn(), putHeldBy: vi.fn() }));
vi.mock('./SpaceFiles', () => ({ SpaceFiles: () => null }));
vi.mock('./deps', () => ({ spaceDeps: { api: {}, crypto: { available: true } } }));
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
  itemsToReseal: async () => [],
  sealPending: async () => false,
  loadSpaceDetail: async () =>
    state.trusted
      ? detail({ trust: { kind: 'verified', view: { ...NO_CHAIN, chained: true, trusted: true } } })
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
        }),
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
