import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { renderWithIntl } from '@/test/render';
import { RecoveryKitUnlock } from './RecoveryKitUnlock';

describe('RecoveryKitUnlock camera cleanup', () => {
  it('stops camera MediaStream tracks when unmounted while getUserMedia is still pending', async () => {
    const stopTrack = vi.fn();
    let resolveMedia: (stream: MediaStream) => void = () => undefined;
    const getUserMedia = vi.fn(
      () =>
        new Promise<MediaStream>((resolve) => {
          resolveMedia = resolve;
        }),
    );
    Object.defineProperty(navigator, 'mediaDevices', {
      value: { getUserMedia },
      configurable: true,
    });

    const view = renderWithIntl(
      <RecoveryKitUnlock accountId="acct-1" onUnlocked={vi.fn()} onBack={vi.fn()} />,
    );
    const user = userEvent.setup();
    const scanButtons = screen.getAllByRole('button', { name: /Scan/i });
    await user.click(scanButtons[0]!);
    expect(getUserMedia).toHaveBeenCalledTimes(1);

    // Unmount while getUserMedia is still waiting for permission/hardware.
    view.unmount();

    // When getUserMedia later resolves, its tracks must be stopped immediately.
    resolveMedia({ getTracks: () => [{ stop: stopTrack }] } as unknown as MediaStream);
    await Promise.resolve();
    await Promise.resolve();
    expect(stopTrack).toHaveBeenCalledTimes(1);
  });
});
