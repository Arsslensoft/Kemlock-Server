import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { renderInRouter } from '@/test/tools-fixtures';

vi.mock('./client', () => ({
  admin: { keyMismatch: () => Promise.reject(new Error('no such peer')), stepUpTotp: vi.fn() },
}));

// An id from the address bar that no peer has.
vi.mock('@tanstack/react-router', async (original) => ({
  ...(await original<typeof import('@tanstack/react-router')>()),
  useParams: () => ({ peerId: 'nobody' }),
}));

import KeyMismatchPage from './KeyMismatch';

describe('the mismatch page with nothing to show', () => {
  it('raises no alarm in its heading', async () => {
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    await renderInRouter(
      <QueryClientProvider client={client}>
        <KeyMismatchPage />
      </QueryClientProvider>,
    );
    expect(await screen.findByRole('heading', { name: 'Key mismatch' })).toBeInTheDocument();
    expect(screen.queryByText(/man in the middle/i)).not.toBeInTheDocument();
  });
});
