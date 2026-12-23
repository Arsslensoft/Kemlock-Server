// What keeps a signed-in person's decrypted data in the page registers here how to drop it, so
// locking and signing out (src/app/actions.ts) clear it without the sign-in screen loading the
// vault's code: a module that never loaded holds nothing to clear.

const resets = new Set<() => void>();

/** Registers what drops the data a module holds; called once, when the module loads. */
export function onForget(reset: () => void): void {
  resets.add(reset);
}

/** Drops the data every loaded module holds. */
export function forgetLoaded(): void {
  for (const reset of resets) reset();
}

/** The longest a lock or sign-out waits for what still has to reach the server. */
export const LEAVING_MS = 3_000;

const leaving = new Set<() => Promise<unknown> | undefined>();

/** Registers work to finish while the keys are still held: it returns nothing when it has none. */
export function onLeaving(task: () => Promise<unknown> | undefined): void {
  leaving.add(task);
}

/**
 * Runs what has to be done before the keys go. Undefined when there is nothing, so a lock stays
 * immediate; otherwise it resolves when done or after `LEAVING_MS`, and never rejects.
 */
export function beforeLeaving(): Promise<void> | undefined {
  const running: Array<Promise<unknown>> = [];
  for (const task of leaving) {
    const run = task();
    if (run) running.push(run);
  }
  if (running.length === 0) return undefined;
  return new Promise((resolve) => {
    const timer = setTimeout(resolve, LEAVING_MS);
    void Promise.allSettled(running).then(() => {
      clearTimeout(timer);
      resolve();
    });
  });
}
