import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { NetworkError } from '@/api/errors';
import { renderWithIntl } from '@/test/render';
import { LoadFailed } from './ui';

describe('LoadFailed', () => {
  it('keeps the page’s title, says what went wrong and offers another try', async () => {
    const onRetry = vi.fn();
    renderWithIntl(<LoadFailed title="admin.settings" error={new NetworkError(undefined)} onRetry={onRetry} />);
    expect(screen.getByRole('heading', { level: 1, name: 'Server settings' })).toBeInTheDocument();
    expect(screen.getByRole('alert')).toHaveTextContent("Can't reach the server");
    await userEvent.setup().click(screen.getByRole('button', { name: 'Try again' }));
    expect(onRetry).toHaveBeenCalledOnce();
  });

  it('takes no second press while it is trying', () => {
    renderWithIntl(<LoadFailed title="admin.settings" error={new NetworkError(undefined)} retrying onRetry={vi.fn()} />);
    expect(screen.getByRole('button', { name: 'Try again' })).toBeDisabled();
  });
});
