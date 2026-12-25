// The server's "something changed" signal: while the vault is open a socket stays open, and each
// frame on it syncs at once, so a login added on a phone shows here right away. The 30 second read
// stays as it is, for a proxy that lets no WebSocket through.

/** The wait before trying again: a second at first, then twice as long each time, up to a minute. */
export function retryDelay(failures: number): number {
  return Math.min(60_000, 1_000 * 2 ** Math.max(0, failures - 1));
}

/** A socket that was open this long had nothing wrong with it: the next one is opened soon. */
const STEADY_MS = 30_000;

export function startLive(deps: {
  /** Whether the vault is open. */
  open(): boolean;
  /** Called whenever `open` may have changed. */
  subscribe(listener: () => void): () => void;
  connect(): Promise<WebSocket>;
  sync(): Promise<unknown>;
  now?: () => number;
}): () => void {
  const now = deps.now ?? (() => Date.now());
  let socket: WebSocket | undefined;
  let timer: ReturnType<typeof setTimeout> | undefined;
  let failures = 0;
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
      again = false;
      await deps.sync().catch(() => undefined);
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
    opened.onmessage = () => void sync();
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
