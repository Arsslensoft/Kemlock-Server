import { afterEach, describe, expect, it, vi } from 'vitest';
import { spawnWorker } from './spawn-worker';
import { isStranded, setStranded } from './stranded';

class TrustedScriptURLStub {
  constructor(readonly value: string) {}
  toString(): string {
    return this.value;
  }
}

afterEach(() => {
  vi.unstubAllGlobals();
});

describe('spawnWorker', () => {
  it('starts the worker with a URL the kemlock policy made, as a module', () => {
    const created: Array<{ name: string }> = [];
    const started: Array<{ url: unknown; options: unknown }> = [];
    vi.stubGlobal('trustedTypes', {
      createPolicy: (name: string, rules: { createScriptURL?: (input: string) => string }) => {
        created.push({ name });
        return {
          createScriptURL: (input: string) =>
            new TrustedScriptURLStub(rules.createScriptURL?.(input) ?? input),
        };
      },
    });
    vi.stubGlobal(
      'Worker',
      class extends EventTarget {
        constructor(url: unknown, options: unknown) {
          super();
          started.push({ url, options });
        }
      },
    );
    spawnWorker('/assets/worker-abc.js');
    spawnWorker('/assets/worker-abc.js');
    expect(started).toHaveLength(2);
    // Not a string the page typed: a value the policy returned, resolved against the origin.
    const first = started[0];
    expect(first?.url).toBeInstanceOf(TrustedScriptURLStub);
    expect(String(first?.url)).toBe(`${globalThis.location.origin}/assets/worker-abc.js`);
    expect(first?.options).toEqual({ type: 'module' });
    // One policy for the page: asking twice never creates a second `kemlock`.
    expect(created.map((c) => c.name)).toEqual(['kemlock']);
  });

  it('refuses a script from another origin', () => {
    vi.stubGlobal('trustedTypes', {
      createPolicy: (_name: string, rules: { createScriptURL?: (input: string) => string }) => ({
        createScriptURL: (input: string) => rules.createScriptURL?.(input) ?? input,
      }),
    });
    vi.stubGlobal('Worker', class {});
    expect(() => spawnWorker('https://evil.example/worker.js')).toThrow(/refusing a script/);
  });

  it('passes the URL as it is where Trusted Types does not exist', () => {
    vi.stubGlobal('trustedTypes', undefined);
    const started: unknown[] = [];
    vi.stubGlobal(
      'Worker',
      class extends EventTarget {
        constructor(url: unknown) {
          super();
          started.push(url);
        }
      },
    );
    spawnWorker('/assets/worker-abc.js');
    expect(started).toEqual(['/assets/worker-abc.js']);
  });
});

describe('a worker of an older version of the server', () => {
  afterEach(() => setStranded('worker', false));

  const start = (answer: () => Promise<Response>) => {
    vi.stubGlobal('trustedTypes', undefined);
    vi.stubGlobal('Worker', class extends EventTarget {});
    const asked = vi.fn(answer);
    vi.stubGlobal('fetch', asked);
    return { worker: spawnWorker('/assets/worker-old.js'), asked };
  };
  const answered = (data: unknown) => new MessageEvent('message', { data });

  it('is said to be gone when its script is', async () => {
    const { worker, asked } = start(async () => new Response(null, { status: 404 }));
    worker.dispatchEvent(new Event('error'));
    await vi.waitFor(() => expect(isStranded()).toBe(true));
    expect(asked).toHaveBeenCalledWith('/assets/worker-old.js', { method: 'HEAD', cache: 'no-store' });
  });

  it('is said to be gone when it runs and what it loads later is not there', async () => {
    const { worker } = start(async () => new Response(null, { status: 404 }));
    worker.dispatchEvent(answered({ id: 1, ok: false, code: 'unavailable' }));
    await vi.waitFor(() => expect(isStranded()).toBe(true));
  });

  it('is not when its script is there, or the server can not be reached', async () => {
    for (const answer of [async () => new Response(null), () => Promise.reject(new TypeError('Failed to fetch'))]) {
      const { worker, asked } = start(answer);
      worker.dispatchEvent(new Event('error'));
      await vi.waitFor(() => expect(asked).toHaveBeenCalled());
      await new Promise((done) => setTimeout(done));
      expect(isStranded()).toBe(false);
    }
  });

  it('asks nothing after a wrong password', () => {
    const { worker, asked } = start(async () => new Response(null, { status: 404 }));
    worker.dispatchEvent(answered({ id: 1, ok: false, code: 'invalid' }));
    worker.dispatchEvent(answered({ id: 2, ok: true, result: 1 }));
    expect(asked).not.toHaveBeenCalled();
  });
});
