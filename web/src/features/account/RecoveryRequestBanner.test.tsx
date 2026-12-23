// A running emergency request is shown wherever the owner is, with a way to refuse it.
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { renderWithIntl } from '@/test/render';
import { RecoveryRequestBanner } from './RecoveryRequestBanner';

const mocks = vi.hoisted(() => ({ overview: vi.fn(), reject: vi.fn() }));

vi.mock('@/app/services', () => ({ api: {} }));
vi.mock('@/api/emergency', () => ({
  createEmergencyApi: () => ({ overview: mocks.overview, reject: mocks.reject }),
}));

const view = (id: string, state: string) => ({
  grant: { id, granteeEmail: `${id}@example.org`, state, dueAt: null },
  grantorEmail: null,
  contactKeys: null,
});

describe('RecoveryRequestBanner', () => {
  it('shows each running request and refuses it', async () => {
    mocks.overview.mockResolvedValue({
      trustedContacts: [view('jordan', 'recovery-initiated'), view('theo', 'confirmed')],
      grantors: [],
    });
    mocks.reject.mockImplementation(async () => {
      mocks.overview.mockResolvedValue({ trustedContacts: [view('jordan', 'rejected')], grantors: [] });
    });
    renderWithIntl(
      <QueryClientProvider client={new QueryClient()}>
        <RecoveryRequestBanner />
      </QueryClientProvider>,
    );
    expect(await screen.findByText(/jordan@example\.org asked for access/)).toBeInTheDocument();
    expect(screen.queryByText(/theo@example\.org/)).not.toBeInTheDocument();
    await userEvent.setup().click(screen.getByRole('button', { name: /jordan@example\.org/ }));
    expect(mocks.reject).toHaveBeenCalledWith('jordan');
    await waitFor(() => expect(screen.queryByRole('alert')).not.toBeInTheDocument());
  });
});
