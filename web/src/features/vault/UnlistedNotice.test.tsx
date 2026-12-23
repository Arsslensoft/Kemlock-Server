// What is set aside: read by anyone, signed only by who may edit and has seen all of it.
import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { renderWithIntl } from '@/test/render';
import { UnlistedNotice } from './UnlistedNotice';
import type { VaultItem } from './vault';

const mocks = vi.hoisted(() => ({ items: [] as unknown[], canWrite: true, keep: vi.fn() }));
vi.mock('./hooks', () => {
  const none = { items: [], keep: { mutate: vi.fn() }, remove: { mutate: vi.fn() } };
  return {
    useUnlisted: () => ({ items: mocks.items, keep: { mutate: mocks.keep, reset: vi.fn(), isPending: false } }),
    useUnsignedDeletions: () => none,
    useOldCopies: () => none,
    useCanWrite: () => () => mocks.canWrite,
  };
});

const item: VaultItem = {
  id: '11111111-1111-4111-8111-111111111111',
  owner: 'space:22222222-2222-4222-8222-222222222222',
  kind: 'login',
  format: 'kem1',
  revision: 1,
  keyVersion: 1,
  data: { name: 'Router', password: 'hunter2' },
  opened: true,
  sizes: { ciphertext: 1, itemKey: 1 },
};

describe('what is set aside', () => {
  it('is signed only after its hidden values were shown', async () => {
    mocks.items = [item];
    mocks.canWrite = true;
    renderWithIntl(<UnlistedNotice />);
    const user = userEvent.setup();
    await user.click(screen.getByRole('button', { name: 'Review' }));
    const dialog = screen.getByRole('dialog');
    const keep = within(dialog).getByRole('button', { name: 'Keep and sign' });
    expect(keep).toBeDisabled();
    await user.click(within(dialog).getByRole('button', { name: 'Show hidden values' }));
    expect(keep).toBeEnabled();
  });

  it('can be read by who may only view, and not signed', () => {
    mocks.items = [item];
    mocks.canWrite = false;
    renderWithIntl(<UnlistedNotice />);
    expect(screen.getAllByText('Router').length).toBeGreaterThan(0);
    expect(screen.queryByRole('button', { name: 'Review' })).not.toBeInTheDocument();
  });
});
