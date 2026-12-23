import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { renderWithIntl } from '@/test/render';
import { HeldContent, hasHidden } from './HeldContent';

describe('what is in a held item', () => {
  it('lists every member, secrets once they are asked for', async () => {
    renderWithIntl(
      <HeldContent data={{ id: 'x', updatedAt: 1, username: 'sam', password: 'hunter2', note: '', myField: 'mine' }} />,
    );
    expect(screen.getByText('sam')).toBeInTheDocument();
    expect(screen.queryByText('hunter2')).not.toBeInTheDocument();
    expect(screen.getByText('myField')).toBeInTheDocument();
    expect(screen.queryByText('updatedAt')).not.toBeInTheDocument();

    await userEvent.setup().click(screen.getByRole('button', { name: 'Show hidden values' }));
    expect(screen.getByText('hunter2')).toBeInTheDocument();
    expect(screen.getByText('mine')).toBeInTheDocument();
  });

  it('says when something is hidden, and tells once it was shown', async () => {
    expect(hasHidden({ username: 'sam' })).toBe(false);
    expect(hasHidden({ username: 'sam', password: 'hunter2' })).toBe(true);
    const shown = vi.fn();
    renderWithIntl(<HeldContent data={{ password: 'hunter2' }} onShown={shown} />);
    expect(shown).not.toHaveBeenCalled();
    await userEvent.setup().click(screen.getByRole('button', { name: 'Show hidden values' }));
    expect(shown).toHaveBeenCalledTimes(1);
  });
});
