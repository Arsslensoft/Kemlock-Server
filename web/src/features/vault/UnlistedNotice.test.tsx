// What is set aside: read by anyone, signed only by who may edit and has seen all of it.
import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { renderWithIntl } from '@/test/render';
import { UnlistedNotice } from './UnlistedNotice';
import type { VaultItem } from './vault';

const mocks = vi.hoisted(() => ({
  items: [] as unknown[],
  held: [] as unknown[],
  canWrite: true,
  keep: vi.fn(),
  keepHeld: vi.fn(),
  removeHeld: vi.fn(),
}));
vi.mock('./hooks', () => {
  const none = { items: [], keep: { mutate: vi.fn() }, remove: { mutate: vi.fn() } };
  return {
    useUnlisted: () => ({ items: mocks.items, keep: { mutate: mocks.keep, reset: vi.fn(), isPending: false } }),
    useUnsignedDeletions: () => none,
    useOldCopies: () => none,
    useHeldItems: () => ({ items: mocks.held, keep: { mutate: mocks.keepHeld }, remove: { mutate: mocks.removeHeld } }),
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

describe('what is held', () => {
  const dto = { id: item.id, owner: item.owner, collectionId: 'c', revision: 2 };

  it('is kept from the copy accepted before, or deleted after a question', async () => {
    mocks.items = [];
    mocks.held = [{ dto, item: { ...item, held: true }, seen: true, flagged: true, ahead: false }];
    mocks.canWrite = true;
    renderWithIntl(<UnlistedNotice />);
    const user = userEvent.setup();
    await user.click(screen.getByRole('button', { name: 'Keep' }));
    expect(mocks.keepHeld).toHaveBeenCalledWith(mocks.held[0]);
    await user.click(screen.getByRole('button', { name: 'Delete' }));
    expect(mocks.removeHeld).not.toHaveBeenCalled();
    await user.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Delete' }));
    expect(mocks.removeHeld).toHaveBeenCalledWith(mocks.held[0], expect.anything());
  });

  it('can only be deleted where no copy was accepted and the server says it holds it', () => {
    mocks.items = [];
    mocks.held = [{ dto, item: null, seen: false, flagged: true, ahead: false }];
    mocks.canWrite = true;
    renderWithIntl(<UnlistedNotice />);
    expect(screen.getByText('An item this browser never accepted')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Keep' })).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Delete' })).toBeInTheDocument();
  });

  it('says where a copy was accepted before, and in the question before deleting it', async () => {
    mocks.items = [];
    mocks.held = [{ dto, item: null, seen: true, flagged: true, ahead: false }];
    mocks.canWrite = true;
    renderWithIntl(<UnlistedNotice />);
    expect(screen.getByText(/accepted before and doesn't have open now/)).toBeInTheDocument();
    expect(screen.queryByText('An item this browser never accepted')).not.toBeInTheDocument();
    expect(screen.getByText('A Klavidor app that still has it can keep it.')).toBeInTheDocument();
    await userEvent.setup().click(screen.getByRole('button', { name: 'Delete' }));
    expect(within(screen.getByRole('dialog')).getByText(/can keep it\. Delete it for everyone/)).toBeInTheDocument();
  });

  it.each([true, false])('offers no delete for a live item the server does not say it holds (seen: %s)', (seen) => {
    mocks.items = [];
    mocks.held = [{ dto, item: null, seen, flagged: false, ahead: false }];
    mocks.canWrite = true;
    renderWithIntl(<UnlistedNotice />);
    expect(screen.queryByRole('button', { name: 'Delete' })).not.toBeInTheDocument();
    expect(screen.getByText(/can encrypt it again from the space's page/)).toBeInTheDocument();
  });

  it('offers nothing for what is only newer than the chain read here', () => {
    mocks.items = [];
    mocks.held = [{ dto, item: { ...item, held: true }, seen: true, flagged: false, ahead: true }];
    mocks.canWrite = true;
    renderWithIntl(<UnlistedNotice />);
    expect(screen.queryByRole('button', { name: 'Keep' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Delete' })).not.toBeInTheDocument();
    expect(screen.getByText(/checked again at the next sync/)).toBeInTheDocument();
  });
});
