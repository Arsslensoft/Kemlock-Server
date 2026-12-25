import { screen } from '@testing-library/react';
import type { ReactNode } from 'react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { renderWithIntl } from '@/test/render';
import { ApprovalRefused } from './approvalFlow';
import { DeviceApprovalView } from './DeviceApproval';

// AuthPage reads the server's config through React Query and `Link` needs a router, so the view is
// rendered with both stubbed out: only what the screen says is under test here.
vi.mock('@/ui/AuthPage', () => ({
  AuthPage: ({ children }: { children: ReactNode }) => <main>{children}</main>,
}));
vi.mock('@tanstack/react-router', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@tanstack/react-router')>()),
  Link: ({ children, search }: { children: ReactNode; search?: unknown }) => (
    <a href="/sign-in" data-search={JSON.stringify(search ?? null)}>
      {children}
    </a>
  ),
  getRouteApi: () => ({ useSearch: () => ({ email: 'sam@example.co' }) }),
}));

const noop = () => undefined;

describe('DeviceApprovalView', () => {
  it('shows the five words and what to do with them, and can be cancelled', async () => {
    const onCancel = vi.fn();
    renderWithIntl(
      <DeviceApprovalView
        email="sam@example.co"
        progress={{ step: 'waiting', phrase: 'abacus lemon river stone paper', expiresAt: '2026-11-25T10:05:00Z' }}
        onCancel={onCancel}
        onRetry={noop}
      />,
    );
    expect(screen.getByRole('heading', { name: 'Sign in with another device', level: 1 })).toBeInTheDocument();
    expect(screen.getByText('abacus lemon river stone paper')).toBeInTheDocument();
    expect(screen.getByText(/Approve only if the other device shows exactly these five words/)).toBeInTheDocument();
    await userEvent.setup().click(screen.getByRole('button', { name: 'Cancel' }));
    expect(onCancel).toHaveBeenCalledOnce();
  });

  it('offers the Recovery Kit to someone who is signed in, and to nobody else', async () => {
    const onKit = vi.fn();
    const view = (kit?: () => void) => (
      <DeviceApprovalView
        email="sam@example.co"
        progress={{ step: 'waiting', phrase: 'abacus lemon river stone paper', expiresAt: '2026-11-25T10:05:00Z' }}
        ended={{ status: 'expired' }}
        onCancel={noop}
        onRetry={noop}
        onKit={kit}
      />
    );
    const { unmount } = renderWithIntl(view(onKit));
    await userEvent.setup().click(screen.getByRole('button', { name: /Recovery Kit/ }));
    expect(onKit).toHaveBeenCalledOnce();
    unmount();
    renderWithIntl(view());
    expect(screen.queryByRole('button', { name: /Recovery Kit/ })).not.toBeInTheDocument();
  });

  it('hides four groups of the fingerprint and opens only once all are typed as shown elsewhere', async () => {
    const onCompare = vi.fn();
    const groups = ['11111', '22222', '33333', '44444', '55555', '66666', '77777', '88888', '99999', '00000', '12345', '67890'];
    renderWithIntl(
      <DeviceApprovalView
        email="sam@example.co"
        progress={{ step: 'compare', fingerprint: groups.join(' ') }}
        onCancel={noop}
        onRetry={noop}
        onCompare={onCompare}
      />,
    );
    const inputs = screen.getAllByLabelText(/^Group \d+$/);
    expect(inputs).toHaveLength(4);
    const asked = inputs.map((input) => Number((input as HTMLInputElement).labels?.[0]?.textContent?.replace('Group ', '')));
    expect(new Set(asked).size).toBe(4);
    expect(screen.getByText('Type the hidden groups as your other device shows them')).toBeInTheDocument();
    // The asked groups are not on this screen to copy.
    const shown = groups.map((group, i) => (asked.includes(i + 1) ? '•••••' : group)).join(' ');
    expect(screen.getByText(shown)).toBeInTheDocument();

    const user = userEvent.setup();
    const same = screen.getByRole('button', { name: 'They are the same' });
    expect(same).toBeDisabled();
    for (const i of [0, 1, 2]) {
      await user.type(inputs[i] as HTMLElement, groups[(asked[i] as number) - 1] as string);
    }
    expect(same).toBeDisabled();
    // The last group, which was once all that was asked, or any other wrong digits, opens nothing.
    await user.type(inputs[3] as HTMLElement, '01010');
    expect(same).toBeDisabled();
    expect(screen.getByText(/not the hidden groups/)).toBeInTheDocument();
    await user.clear(inputs[3] as HTMLElement);
    await user.type(inputs[3] as HTMLElement, groups[(asked[3] as number) - 1] as string);
    expect(same).toBeEnabled();
    await user.click(same);
    expect(onCompare).toHaveBeenLastCalledWith(true);
    // Saying they differ needs nothing typed.
    await user.click(screen.getByRole('button', { name: 'They are not the same' }));
    expect(onCompare).toHaveBeenLastCalledWith(false);
  });

  it.each([
    ['requesting' as const, 'Asking for approval'],
    ['signing-in' as const, 'Approved. Opening your vault'],
  ])('says what it is doing at the %s step', (step, words) => {
    renderWithIntl(
      <DeviceApprovalView email="a@b.c" progress={{ step }} onCancel={noop} onRetry={noop} />,
    );
    expect(screen.getByRole('status')).toHaveTextContent(words);
  });

  it.each([
    [{ status: 'denied' as const }, /The other device refused this request/],
    [{ status: 'expired' as const }, /lapsed or was already used/],
    [{ status: 'failed' as const, error: new ApprovalRefused('phrase') }, /did not match this browser's key/],
    [{ status: 'failed' as const, error: new ApprovalRefused('fingerprint') }, /fingerprints were not the same/],
    [{ status: 'failed' as const, error: new ApprovalRefused('keys') }, /not the account.s own/],
    [{ status: 'failed' as const, error: new Error('x') }, /could not be completed/],
  ])('ends with a reason and a way to start again: %#', async (ended, reason) => {
    const onRetry = vi.fn();
    renderWithIntl(
      <DeviceApprovalView
        email="a@b.c"
        progress={{ step: 'requesting' }}
        ended={ended}
        onCancel={noop}
        onRetry={onRetry}
      />,
    );
    expect(screen.getByRole('alert')).toHaveTextContent(reason);
    await userEvent.setup().click(screen.getByRole('button', { name: 'Start again' }));
    expect(onRetry).toHaveBeenCalledOnce();
  });

  it('goes back to the sign-in with the page the person was headed for', () => {
    renderWithIntl(
      <DeviceApprovalView
        email="a@b.c"
        progress={{ step: 'requesting' }}
        ended={{ status: 'expired' }}
        onCancel={noop}
        onRetry={noop}
        next="/trash"
      />,
    );
    expect(screen.getByRole('link')).toHaveAttribute('data-search', '{"next":"/trash"}');
  });
});
