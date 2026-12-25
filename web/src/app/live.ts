// The server's "something changed" signal: while the vault is open a socket stays open, and each
// frame on it syncs at once, so a login added on a phone shows here right away. The 30 second read
// stays as it is, for a proxy that lets no WebSocket through.

/** The wait before trying again: a second at first, then twice as long each time, up to a minute. */
export function retryDelay(failures: number): number {
  return Math.min(60_000, 1_000 * 2 ** Math.max(0, failures - 1));
}

/** A socket that was open this long had nothing wrong with it: the next one is opened soon. */
const STEADY_MS = 30_000;

/**
 * The first change shows at once. More of them close behind it (a phone that sends what it wrote while it was
 * offline, an import) are read together this long after the read before: one read for each would use up the
 * requests this browser may make in a minute, and the person's own next save would be refused.
 */
export const GATHER_MS = 2_000;

/**
 * A read that has not ended by now holds back no other: the next change is read whatever became of it.
 * Without this one read that never ends would leave the page with its 30 second read alone.
 */
export const GIVEN_UP_MS = 20_000;

/**
 * Runs `read` when it is asked for: at once, then at most once every `gap()` milliseconds, and once more
 * after the last time it was asked for.
 */
export function spaced(read: () => Promise<unknown>, gap: () => number, now: () => number = () => Date.now()): () => void {
  let last = -Infinity;
  let timer: ReturnType<typeof setTimeout> | undefined;
  const run = () => {
    timer = undefined;
    last = now();
    void read().catch(() => undefined);
  };
  return () => {
    if (timer !== undefined) return;
    const wait = last + gap() - now();
    if (wait <= 0) run();
    else timer = setTimeout(run, wait);
  };
}

/** Settles when `read` does, whichever way, and at the latest after `GIVEN_UP_MS`. */
async function endedOrGivenUp(read: Promise<unknown>): Promise<void> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const late = new Promise((resolve) => {
    timer = setTimeout(resolve, GIVEN_UP_MS);
  });
  await Promise.race([read.catch(() => undefined), late]);
  clearTimeout(timer);
}

export function startLive(deps: {
  /** Whether the vault is open. */
  open(): boolean;
  /** Called whenever `open` may have changed. */
  subscribe(listener: () => void): () => void;
  connect(): Promise<WebSocket>;
  /** The server said that something changed; the sync follows, at once or a moment later. */
  changed?(): void;
  sync(): Promise<unknown>;
  now?: () => number;
}): () => void {
  const now = deps.now ?? (() => Date.now());
  let socket: WebSocket | undefined;
  let timer: ReturnType<typeof setTimeout> | undefined;
  let failures = 0;
  let lastSync = -Infinity;
  /** Counts the starts and stops, so what an earlier one still had under way is dropped. */
  let round = 0;
  let wanted = false;
  let syncing = false;
  let again = false;

  // A frame during a sync asks for one more after it: that sync may have read before the change.
  async function sync(): Promise<void> {
    if (syncing) {
      again = true;
      return;
    }
    syncing = true;
    do {
      const wait = lastSync + GATHER_MS - now();
      if (wait > 0) await new Promise((resolve) => setTimeout(resolve, wait));
      if (!wanted) break;
      again = false;
      lastSync = now();
      await endedOrGivenUp(deps.sync());
    } while (again && wanted);
    syncing = false;
  }

  function retry(mine: number): void {
    if (mine !== round) return;
    failures += 1;
    timer = setTimeout(() => void connect(mine), retryDelay(failures));
  }

  async function connect(mine: number): Promise<void> {
    let opened: WebSocket;
    try {
      opened = await deps.connect();
    } catch {
      retry(mine);
      return;
    }
    if (mine !== round) {
      opened.close();
      return;
    }
    socket = opened;
    let since: number | undefined;
    opened.onopen = () => {
      since = now();
      // Whatever changed while no socket was open.
      void sync();
    };
    opened.onmessage = () => {
      deps.changed?.();
      void sync();
    };
    opened.onclose = () => {
      if (mine !== round) return;
      socket = undefined;
      if (since !== undefined && now() - since >= STEADY_MS) failures = 0;
      retry(mine);
    };
  }

  function follow(): void {
    if (deps.open() === wanted) return;
    wanted = !wanted;
    round += 1;
    clearTimeout(timer);
    failures = 0;
    socket?.close();
    socket = undefined;
    if (wanted) void connect(round);
  }

  const unsubscribe = deps.subscribe(follow);
  follow();
  return () => {
    unsubscribe();
    round += 1;
    wanted = false;
    clearTimeout(timer);
    socket?.close();
  };
}
