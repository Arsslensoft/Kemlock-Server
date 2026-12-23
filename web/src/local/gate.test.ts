// The gate before what this browser keeps sealed: what may run at the same time as what.
import { afterEach, describe, expect, it, vi } from 'vitest';

/** Web Locks as far as the gate asks: one holder of a name at a time, in the order asked. */
function fakeLocks() {
  const tails = new Map<string, Promise<unknown>>();
  return {
    request(name: string, options: unknown, run?: () => unknown): Promise<unknown> {
      const held = (typeof options === 'function' ? options : run) as () => unknown;
      const next = (tails.get(name) ?? Promise.resolve()).catch(() => undefined).then(held);
      tails.set(name, next);
      return next;
    },
  };
}

const A = 'account';

/** A tab of the browser: its own copy of the module, sharing the browser's locks. */
async function tab() {
  vi.resetModules();
  return import('./gate');
}

afterEach(() => vi.unstubAllGlobals());

describe('finishing a key replacement', () => {
  it('holds the keys alone, so no other tab writes meanwhile', async () => {
    vi.stubGlobal('navigator', { locks: fakeLocks() });
    const one = await tab();
    const other = await tab();
    const order: string[] = [];
    let release!: () => void;
    one.setResealFinisher(async () => {
      order.push('finishing');
      await new Promise<void>((resolve) => (release = resolve));
      order.push('finished');
    });
    other.setKeyWatch({
      held: async () => 2,
      marked: async () => undefined,
      mark: async () => undefined,
      behind: () => undefined,
    });

    const first = one.localReady(A);
    await vi.waitFor(() => expect(order).toEqual(['finishing']));
    const write = other.withKeys(A, async () => void order.push('write'));
    await new Promise((resolve) => setTimeout(resolve, 10));
    expect(order).toEqual(['finishing']);

    release();
    await Promise.all([first, write]);
    expect(order).toEqual(['finishing', 'finished', 'write']);
  });
});
