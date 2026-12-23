// What the space page does around a restore, with two spaces in one sitting.
import { describe, expect, it, vi } from 'vitest';
import { NotStored } from '@/lib/errors';
import type { SpaceTrust } from './chain';
import { createRestoreSteps } from './restoreSteps';

const ONE = '11111111-1111-4111-8111-111111111111';
const TWO = '22222222-2222-4222-8222-222222222222';
const verified = (returned?: string[]) => ({ kind: 'verified', ...(returned ? { returned } : {}) }) as unknown as SpaceTrust;

function setup(stored = true) {
  const parts = { putHeldBy: vi.fn(async () => stored), acceptRestored: vi.fn(async () => undefined) };
  return { parts, steps: createRestoreSteps(parts) };
}

describe('the space page around a restore', () => {
  it('seals what it holds first, and sends the space it was said of', async () => {
    const { parts, steps } = setup();
    await steps.putBy();
    await steps.send(ONE);
    await steps.send(TWO);
    expect(parts.putHeldBy).toHaveBeenCalledTimes(1);
    expect(parts.acceptRestored.mock.calls).toEqual([
      [[`space:${ONE}`], { unstored: false }],
      [[`space:${TWO}`], { unstored: false }],
    ]);
  });

  it('says that it can not be stored before going on, once', async () => {
    const { parts, steps } = setup(false);
    await expect(steps.putBy()).rejects.toBeInstanceOf(NotStored);
    await steps.putBy();
    await steps.send(ONE);
    expect(parts.acceptRestored).toHaveBeenCalledWith([`space:${ONE}`], { unstored: true });
  });

  it('sends a space once its brought-back members are all settled, each space by itself', () => {
    const { steps } = setup();
    expect(steps.settled(ONE, verified())).toBe(false);
    expect(steps.settled(ONE, verified(['a', 'b']))).toBe(false);
    expect(steps.settled(TWO, verified(['c']))).toBe(false);
    expect(steps.settled(ONE, verified(['b']))).toBe(false);
    expect(steps.settled(ONE, undefined)).toBe(false);
    expect(steps.settled(ONE, verified())).toBe(true);
    expect(steps.settled(ONE, verified())).toBe(false);
    expect(steps.settled(TWO, verified([]))).toBe(true);
  });
});

describe('a send that fails once the last member is settled', () => {
  it('is tried again at the next read of the space', async () => {
    let fail = true;
    const steps = createRestoreSteps({
      putHeldBy: async () => true,
      acceptRestored: async () => {
        if (fail) throw new Error('offline');
      },
    });
    steps.settled('s', verified(['carol']));
    expect(steps.settled('s', verified())).toBe(true);
    await expect(steps.send('s')).rejects.toThrow('offline');
    fail = false;
    expect(steps.settled('s', verified())).toBe(true);
    await steps.send('s');
    expect(steps.settled('s', verified())).toBe(false);
  });
});
