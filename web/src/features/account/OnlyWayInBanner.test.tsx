// An account whose key is on its signed-in devices only is told, until it has another way in.
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { screen, waitFor } from '@testing-library/react';
import type { ReactNode } from 'react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { renderWithIntl } from '@/test/render';
import { OnlyWayInBanner } from './OnlyWayInBanner';

const mocks = vi.hoisted(() => ({ profile: vi.fn(), passkeys: vi.fn(), kit: vi.fn(), path: '/vault' }));

vi.mock('@/app/services', () => ({ api: {}, session: {} }));
vi.mock('@/api/profile', () => ({ createProfileApi: () => ({ get: mocks.profile }) }));
vi.mock('@/api/passkeys', () => ({ createPasskeysApi: () => ({ list: mocks.passkeys }) }));
vi.mock('@/api/recoveryKit', () => ({ createRecoveryKitApi: () => ({ show: mocks.kit }) }));
vi.mock('@tanstack/react-router', () => ({
  useRouterState: () => mocks.path === '/security',
  Link: ({ to, children }: { to: string; children: ReactNode }) => <a href={to}>{children}</a>,
}));

const show = () =>
  renderWithIntl(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <OnlyWayInBanner />
    </QueryClientProvider>,
  );

describe('OnlyWayInBanner', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mocks.path = '/vault';
    mocks.profile.mockResolvedValue({ hasPassword: false });
    mocks.passkeys.mockResolvedValue([]);
    mocks.kit.mockResolvedValue(null);
  });

  it('warns while nothing but the signed-in devices opens the vault', async () => {
    show();
    expect(await screen.findByText(/Only the devices you are signed in on/)).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Add a way in' })).toHaveAttribute('href', '/security');
  });

  it('has no button on the page the button leads to', async () => {
    mocks.path = '/security';
    show();
    expect(await screen.findByRole('status')).toBeInTheDocument();
    expect(screen.queryByRole('link')).not.toBeInTheDocument();
  });

  it('still warns when the only passkey cannot open the vault', async () => {
    mocks.passkeys.mockResolvedValue([{ id: 'p', prf: false }]);
    show();
    expect(await screen.findByRole('status')).toBeInTheDocument();
  });

  it.each([
    ['a passkey opens the vault', () => mocks.passkeys.mockResolvedValue([{ id: 'p', prf: true }])],
    ['there is a Recovery Kit', () => mocks.kit.mockResolvedValue({ createdAt: '2026-01-01T00:00:00Z' })],
    ['the kit could not be read', () => mocks.kit.mockRejectedValue(new Error('offline'))],
  ])('says nothing when %s', async (_, arrange) => {
    arrange();
    show();
    await waitFor(() => expect(mocks.kit).toHaveBeenCalled());
    await waitFor(() => expect(mocks.passkeys).toHaveBeenCalled());
    await new Promise((done) => setTimeout(done, 20));
    expect(screen.queryByRole('status')).not.toBeInTheDocument();
  });

  it('asks nothing more of an account with a master password', async () => {
    mocks.profile.mockResolvedValue({ hasPassword: true });
    show();
    await waitFor(() => expect(mocks.profile).toHaveBeenCalled());
    await new Promise((done) => setTimeout(done, 20));
    expect(mocks.passkeys).not.toHaveBeenCalled();
    expect(screen.queryByRole('status')).not.toBeInTheDocument();
  });
});
