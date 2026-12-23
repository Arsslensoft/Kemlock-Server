// The summary at the end of setup says whether the server can send mail, wherever that was set.
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { screen } from '@testing-library/react';
import type { ReactNode } from 'react';
import { describe, expect, it, vi } from 'vitest';
import { renderWithIntl } from '@/test/render';
import SetupDone from './SetupDone';

vi.mock('@/features/admin/client', () => ({ admin: { overview: async () => ({ mailConfigured: true }) } }));
vi.mock('./memory', () => ({
  setupMemory: { get: () => ({ basics: { address: 'https://k.example', join: 'invite', mailHost: '' } }) },
}));
vi.mock('@/ui/AuthPage', () => ({ AuthPage: ({ children }: { children: ReactNode }) => <main>{children}</main> }));
vi.mock('@tanstack/react-router', () => ({
  Link: ({ children }: { children: ReactNode }) => <a href="/">{children}</a>,
}));

describe('the setup summary', () => {
  it('says mail is on when the environment set it up and nothing was typed', async () => {
    renderWithIntl(
      <QueryClientProvider client={new QueryClient()}>
        <SetupDone />
      </QueryClientProvider>,
    );
    const email = screen.getByText('Email').parentElement;
    await vi.waitFor(() => expect(email).toHaveTextContent('On'));
  });
});
