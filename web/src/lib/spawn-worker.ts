// Starts a module Worker from a script URL under Trusted Types. The server's CSP has
// `require-trusted-types-for 'script'; trusted-types kemlock`, so `new Worker(url)` with a plain
// string or URL throws: the URL has to come out of the `kemlock` policy (src/lib/trusted-types.ts).
//
// Vite only bundles a worker for the literal `new Worker(new URL(...))` form, which leaves nowhere
// to wrap the URL. The `?worker&url` import is Vite's other documented way in: it bundles the
// worker the same way and hands back its URL as a string, which is wrapped here.
import { setStranded } from './stranded';
import { scriptUrl } from './trusted-types';

/**
 * A module worker for the script at `url` (a `?worker&url` import), through the policy. The files have new
 * names with every version of the server: a worker that can't start, or can't load what it needs, asks
 * whether its script is still there, and the page offers a reload when it isn't.
 */
export function spawnWorker(url: string): Worker {
  // `scriptUrl` returns the browser's TrustedScriptURL (a string where Trusted Types is absent).
  const worker = new Worker(scriptUrl(url), { type: 'module' });
  const check = () => void outdated(url).then((is) => is && setStranded('worker', true));
  worker.addEventListener('error', check);
  worker.addEventListener('message', (event: MessageEvent<{ code?: unknown } | null>) => {
    if (event.data?.code === 'unavailable') check();
  });
  return worker;
}

async function outdated(url: string): Promise<boolean> {
  try {
    return (await fetch(url, { method: 'HEAD', cache: 'no-store' })).status === 404;
  } catch {
    // The server can't be reached, which says nothing of its version
    return false;
  }
}
