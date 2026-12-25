import { QueryClientProvider } from '@tanstack/react-query';
import { RouterProvider, createMemoryHistory } from '@tanstack/react-router';
import { act, render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it } from 'vitest';
import { createAppRouter } from '@/app/router';
import { queryClient, session } from '@/app/services';
import { I18nProvider } from '@/i18n';

const DELETED = 'Your account and everything in it are deleted.';

async function open(entry: string, state?: { deleted?: boolean }) {
  queryClient.setQueryData(['config'], { setup: 'complete' });
  const router = createAppRouter({ queryClient, session }, createMemoryHistory({ initialEntries: ['/about'] }));
  render(
    <QueryClientProvider client={queryClient}>
      <I18nProvider>
        <RouterProvider router={router} />
      </I18nProvider>
    </QueryClientProvider>,
  );
  await act(async () => router.navigate({ to: entry, ...(state ? { state } : {}) }));
  await screen.findByRole('button', { name: 'Continue' });
}

afterEach(() => queryClient.clear());

describe('the sign-in page', () => {
  it('says that the account was deleted, after deleting it here', async () => {
    await open('/sign-in', { deleted: true });
    expect(screen.getByText(DELETED)).toBeInTheDocument();
  });

  it('does not say so for a link that claims it', async () => {
    await open('/sign-in?deleted=true');
    expect(screen.queryByText(DELETED)).not.toBeInTheDocument();
  });
});
