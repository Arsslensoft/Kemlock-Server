import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { renderWithIntl } from '@/test/render';
import SpaceList from './SpaceList';

const state = vi.hoisted(() => ({ navigate: vi.fn(), made: undefined as unknown as () => void }));

vi.mock('@tanstack/react-router', () => ({ useNavigate: () => state.navigate }));
vi.mock('./deps', () => ({ spacesKey: ['spaces'], spaceDeps: { crypto: { available: true } } }));
vi.mock('./model', async (original) => ({
  ...(await original<typeof import('./model')>()),
  loadSpaceList: async () => [],
  createSpace: () => new Promise((resolve) => (state.made = () => resolve({ space: { id: 's9' } }))),
}));

async function make() {
  const page = renderWithIntl(
    <QueryClientProvider client={new QueryClient()}>
      <SpaceList />
    </QueryClientProvider>,
  );
  const user = userEvent.setup();
  await user.type(await screen.findByLabelText('Space name'), 'Harbour');
  await user.type(screen.getByLabelText('First collection'), 'Logins');
  await user.click(screen.getByRole('button', { name: 'Make the space' }));
  return page;
}

beforeEach(() => state.navigate.mockReset());

describe('a new space', () => {
  it('is opened once it is made', async () => {
    await make();
    state.made();
    await waitFor(() => expect(state.navigate).toHaveBeenCalledWith({ to: '/spaces/$spaceId', params: { spaceId: 's9' } }));
  });

  it('does not pull back someone who has opened another page meanwhile', async () => {
    const page = await make();
    page.unmount();
    state.made();
    await new Promise((resolve) => setTimeout(resolve, 20));
    expect(state.navigate).not.toHaveBeenCalled();
  });
});
