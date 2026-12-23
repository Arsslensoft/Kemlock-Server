import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import { renderWithIntl } from '@/test/render';
import { HeldContent } from './HeldContent';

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
});
