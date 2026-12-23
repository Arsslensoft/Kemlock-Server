import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import type { EmergencyItemDto } from '@/api/emergency';
import type { EmergencyKeyHandle, OpenItemInput } from '@/crypto/types';
import { renderWithIntl } from '@/test/render';
import { EmergencyVault } from './EmergencyVault';
import { type EmergencyVaultCrypto, readGrantorVault } from './emergencyVault';

const GRANTOR = '70000000-0000-4000-8000-000000000001';
const HANDLE = 7 as EmergencyKeyHandle;
const GRANT = { grantId: 'g1', grantorId: GRANTOR, sealedKey: 'c2VhbGVk' };

function dto(id: string, kind: string, body: string): EmergencyItemDto {
  return { id, kind, revision: 3, keyVersion: 1, ciphertext: body, itemKey: 'aw', updatedAt: '2026-11-01T00:00:00Z' };
}

/** A worker whose "ciphertext" is the body itself; it records the calls. */
function fakeWorker() {
  const opened: OpenItemInput[] = [];
  const released: number[] = [];
  const crypto: EmergencyVaultCrypto = {
    openEmergencyKey: vi.fn(async () => HANDLE),
    openEmergencyItem: vi.fn(async (_handle: EmergencyKeyHandle, input: OpenItemInput) => {
      opened.push(input);
      if (input.ciphertext === 'broken') throw new Error('invalid');
      return input.ciphertext;
    }),
    release: vi.fn(async (handle: number) => {
      released.push(handle);
    }) as EmergencyVaultCrypto['release'],
  };
  return { crypto, opened, released };
}

const login = dto('i1', 'login', JSON.stringify({ name: 'Bank', username: 'sam', password: 'hunter2' }));
const settings = dto('i2', 'settings', JSON.stringify({ name: 'mine' }));
const bad = dto('i3', 'note', 'broken');
const note = dto('i4', 'note', JSON.stringify({ title: 'Letter', text: 'read me' }));

describe('the grantor’s vault', () => {
  it('reads every page under the grantor’s own owner and then drops the key', async () => {
    const worker = fakeWorker();
    const items = vi.fn(async (_id: string, cursor?: string) =>
      cursor === undefined ? { items: [login, settings, bad], next: 'p2' } : { items: [note], next: null },
    );
    const read = await readGrantorVault({ api: { items }, crypto: worker.crypto }, GRANT, () => false);
    expect(read?.items.map((item) => item.id)).toEqual(['i1', 'i4']);
    expect(read?.unreadable).toBe(1);
    expect(items).toHaveBeenNthCalledWith(2, 'g1', 'p2');
    // The account's own settings are never opened.
    expect(worker.opened.map((input) => input.id)).toEqual(['i1', 'i3', 'i4']);
    expect(worker.opened[0]).toMatchObject({ owner: `user:${GRANTOR}`, kind: 'login', revision: 3 });
    expect(worker.released).toEqual([HANDLE]);
  });

  it('stops and drops the key when the view is closed', async () => {
    const worker = fakeWorker();
    let closed = false;
    const items = vi.fn(async () => {
      closed = true;
      return { items: [login], next: null };
    });
    expect(await readGrantorVault({ api: { items }, crypto: worker.crypto }, GRANT, () => closed)).toBeNull();
    expect(worker.opened).toEqual([]);
    expect(worker.released).toEqual([HANDLE]);
  });

  it('gives up on a list that repeats itself', async () => {
    const worker = fakeWorker();
    const items = vi.fn(async () => ({ items: [], next: 'again' }));
    await expect(readGrantorVault({ api: { items }, crypto: worker.crypto }, GRANT, () => false)).rejects.toThrow();
    expect(worker.released).toEqual([HANDLE]);
  });

  it('marks what is in the Trash, lists it last and shows an item’s tags', async () => {
    const worker = fakeWorker();
    const gone = dto('i5', 'login', JSON.stringify({ name: 'Alpha', username: 'old', trashedAt: 1 }));
    const kept = dto('i6', 'login', JSON.stringify({ name: 'Zeta', username: 'sam', tags: ['work', 'bank'] }));
    const api = { items: vi.fn(async () => ({ items: [gone, kept], next: null })), file: vi.fn() };
    renderWithIntl(<EmergencyVault grant={GRANT} api={api} crypto={worker.crypto} onClose={vi.fn()} />);
    const user = userEvent.setup();
    const buttons = await screen.findAllByRole('button', { name: /^Open / });
    expect(buttons.map((button) => button.getAttribute('aria-label'))).toEqual(['Open Zeta', 'Open Alpha']);
    expect(screen.getByText('In the Trash')).toBeInTheDocument();
    await user.click(buttons[0]!);
    expect(screen.getByText('work, bank')).toBeInTheDocument();
    expect(screen.queryByText('They had moved this item to the Trash.')).not.toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'All items' }));
    await user.click(screen.getByRole('button', { name: 'Open Alpha' }));
    expect(screen.getByText('They had moved this item to the Trash.')).toBeInTheDocument();
  });

  it('shows an item read-only and keeps its password hidden', async () => {
    const worker = fakeWorker();
    const api = { items: vi.fn(async () => ({ items: [login], next: null })), file: vi.fn() };
    const onClose = vi.fn();
    renderWithIntl(<EmergencyVault grant={GRANT} api={api} crypto={worker.crypto} onClose={onClose} />);
    const user = userEvent.setup();
    await user.click(await screen.findByRole('button', { name: 'Open Bank' }));
    expect(screen.getByText('sam')).toBeInTheDocument();
    expect(screen.queryByText('hunter2')).not.toBeInTheDocument();
    expect(screen.queryByRole('link', { name: /edit/i })).not.toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Close' }));
    expect(onClose).toHaveBeenCalled();
    await waitFor(() => expect(worker.released).toContain(HANDLE));
  });
});
