// A page's files have new names with every version of the server, and the old ones are gone. A tab
// that was open while the server was updated asks for the old ones as soon as it goes to a page it
// hasn't shown yet. The router loads the document again for a script that is gone, once, and a
// reload keeps the tab signed in. It doesn't do so for a style sheet, which Vite asks for first and
// reports in words of its own: here that counts as the same thing.
import { lazyRouteComponent } from '@tanstack/react-router';

const GONE = 'Failed to fetch dynamically imported module';
const STYLES_GONE = 'Unable to preload CSS for ';

/** Whether a page failed because a file of it couldn't be loaded, as browsers and Vite say it. */
export function pageFileGone(error: unknown): boolean {
  if (!(error instanceof Error)) return false;
  return [GONE, STYLES_GONE, 'error loading dynamically imported module', 'Importing a module script failed'].some((start) =>
    error.message.startsWith(start),
  );
}

async function loaded<T>(load: () => Promise<T>): Promise<T> {
  try {
    return await load();
  } catch (error) {
    if (error instanceof Error && error.message.startsWith(STYLES_GONE)) {
      throw new TypeError(`${GONE}: ${error.message.slice(STYLES_GONE.length)}`, { cause: error });
    }
    throw error;
  }
}

/** A route's component in a chunk of its own, loaded when the route is. */
export function lazyPage<T extends Record<string, unknown>, K extends keyof T = 'default'>(load: () => Promise<T>, name?: K): T[K] {
  return lazyRouteComponent(() => loaded(load), name) as T[K];
}
