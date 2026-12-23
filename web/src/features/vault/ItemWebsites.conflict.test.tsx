import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { I18nProvider } from '@/i18n';
import { renderWithIntl } from '@/test/render';
import type { VaultItem } from './vault';

const state = vi.hoisted(() => ({ item: undefined as VaultItem | undefined, mutate: vi.fn() }));

vi.mock('./hooks', () => ({
  useVaultItem: () => ({ item: state.item, isLoading: false }),
  useVaultActions: () => ({ save: { mutate: state.mutate, reset: vi.fn(), isPending: false, error: null } }),
}));
vi.mock('@tanstack/react-router', () => ({
  useNavigate: () => vi.fn(),
  useParams: () => ({ itemId: 'i1' }),
  useRouter: () => ({ history: { back: vi.fn() } }),
  useCanGoBack: () => false,
  Link: () => null,
}));

import ItemWebsites from './ItemWebsites';

const login = (revision: number, urls: string[]): VaultItem => ({
  id: 'i1',
  owner: 'user:u',
  kind: 'login',
  revision,
  keyVersion: 1,
  data: { name: 'Bank', uris: urls.map((uri) => ({ uri, match: 'domain' })) },
  sizes: { ciphertext: 1, itemKey: 1 },
});

describe('the websites page', () => {
  it('saves against the item it was begun from and says when it changed elsewhere', async () => {
    state.item = login(1, ['bank.example']);
    const view = renderWithIntl(<ItemWebsites />);
    const user = userEvent.setup();
    await user.type(screen.getByLabelText('Website 1'), '.com');
    expect(screen.queryByText(/changed this item while you were editing/)).not.toBeInTheDocument();
    state.item = login(2, ['bank.example', 'phone.example']);
    view.rerender(
      <I18nProvider>
        <ItemWebsites />
      </I18nProvider>,
    );
    expect(screen.getByText(/changed this item while you were editing/)).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Save' }));
    // The older revision, so the server refuses it instead of dropping the other device's website.
    expect(state.mutate.mock.calls[0]?.[0].existing.revision).toBe(1);
    await user.click(screen.getByRole('button', { name: 'Reload latest' }));
    expect(screen.getByLabelText('Website 2')).toHaveValue('phone.example');
  });

  it('does not save an address the login form would refuse', async () => {
    state.item = login(1, ['bank.example']);
    renderWithIntl(<ItemWebsites />);
    await userEvent.setup().type(screen.getByLabelText('Website 1'), ' and more');
    expect(screen.getByRole('button', { name: 'Save' })).toBeDisabled();
  });
});
