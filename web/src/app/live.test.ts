import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { GATHER_MS, GIVEN_UP_MS, retryDelay, spaced, startLive } from './live';

class FakeSocket {
  onopen?: () => void;
  onmessage?: () => void;
  onclose?: () => void;
  close = vi.fn();
}

function rig() {
  const sockets: FakeSocket[] = [];
  const listeners = new Set<() => void>();
  let open = true;
  const sync = vi.fn(() => Promise.resolve());
  const changed = vi.fn();
  const connect = vi.fn(() => {
    const socket = new FakeSocket();
    sockets.push(socket);
    return Promise.resolve(socket as unknown as WebSocket);
  });
  const stop = startLive({
    open: () => open,
    subscribe: (listener) => {
      listeners.add(listener);
      return () => listeners.delete(listener);
    },
    connect,
    changed,
    sync,
  });
  const setOpen = (next: boolean) => {
    open = next;
    for (const listener of listeners) listener();
  };
  return { sockets, sync, changed, connect, setOpen, stop };
}

const settle = () => vi.advanceTimersByTimeAsync(0);

describe('startLive', () => {
  beforeEach(() => vi.useFakeTimers());
  afterEach(() => vi.useRealTimers());

  it('syncs when the socket opens and at every frame', async () => {
    const { sockets, sync } = rig();
    await settle();
    sockets[0]!.onopen!();
    await settle();
    expect(sync).toHaveBeenCalledTimes(1);
    await vi.advanceTimersByTimeAsync(GATHER_MS);
    sockets[0]!.onmessage!();
    await settle();
    expect(sync).toHaveBeenCalledTimes(2);
  });

  it('says that something changed for a frame, not because a socket opened', async () => {
    const { sockets, changed } = rig();
    await settle();
    sockets[0]!.onopen!();
    await settle();
    expect(changed).not.toHaveBeenCalled();
    // At once, though the sync itself waits a moment.
    sockets[0]!.onmessage!();
    expect(changed).toHaveBeenCalledTimes(1);
  });

  it('reads changes that come one after the other together', async () => {
    const { sockets, sync } = rig();
    await settle();
    // A phone that was offline sends 40 items, ten a second.
    for (let i = 0; i < 40; i++) {
      sockets[0]!.onmessage!();
      await vi.advanceTimersByTimeAsync(100);
    }
    await vi.advanceTimersByTimeAsync(GATHER_MS);
    expect(sync).toHaveBeenCalledTimes(3);
    // The last one is not missed, and nothing is read once it is quiet.
    await vi.advanceTimersByTimeAsync(60_000);
    expect(sync).toHaveBeenCalledTimes(3);
  });

  it('syncs once more after frames that came during a sync', async () => {
    const { sockets, sync } = rig();
    await settle();
    let finish = () => {};
    sync.mockImplementationOnce(() => new Promise<void>((resolve) => (finish = resolve)));
    sockets[0]!.onmessage!();
    sockets[0]!.onmessage!();
    sockets[0]!.onmessage!();
    expect(sync).toHaveBeenCalledTimes(1);
    finish();
    await vi.advanceTimersByTimeAsync(GATHER_MS);
    expect(sync).toHaveBeenCalledTimes(2);
  });

  it('reads the next change though an earlier read never ends', async () => {
    const { sockets, sync } = rig();
    await settle();
    sync.mockImplementationOnce(() => new Promise<void>(() => {}));
    sockets[0]!.onmessage!();
    sockets[0]!.onmessage!();
    await vi.advanceTimersByTimeAsync(GIVEN_UP_MS);
    expect(sync).toHaveBeenCalledTimes(2);
    await vi.advanceTimersByTimeAsync(GATHER_MS);
    sockets[0]!.onmessage!();
    await settle();
    expect(sync).toHaveBeenCalledTimes(3);
  });

  it('opens again after the socket ends, waiting longer each time', async () => {
    const { sockets, connect } = rig();
    await settle();
    sockets[0]!.onclose!();
    await vi.advanceTimersByTimeAsync(1_000);
    expect(connect).toHaveBeenCalledTimes(2);
    sockets[1]!.onclose!();
    await vi.advanceTimersByTimeAsync(1_000);
    expect(connect).toHaveBeenCalledTimes(2);
    await vi.advanceTimersByTimeAsync(1_000);
    expect(connect).toHaveBeenCalledTimes(3);
  });

  it('closes when the vault locks and opens when it unlocks', async () => {
    const { sockets, connect, setOpen } = rig();
    await settle();
    setOpen(false);
    expect(sockets[0]!.close).toHaveBeenCalled();
    sockets[0]!.onclose!();
    await vi.advanceTimersByTimeAsync(120_000);
    expect(connect).toHaveBeenCalledTimes(1);
    setOpen(true);
    await settle();
    expect(connect).toHaveBeenCalledTimes(2);
  });

  it('closes a socket that opened after the vault locked', async () => {
    const { sockets, setOpen } = rig();
    setOpen(false);
    await settle();
    expect(sockets[0]!.close).toHaveBeenCalled();
  });

  it('waits a minute at most', () => {
    expect([1, 2, 3, 7, 50].map(retryDelay)).toEqual([1_000, 2_000, 4_000, 60_000, 60_000]);
  });
});

describe('spaced', () => {
  beforeEach(() => vi.useFakeTimers());
  afterEach(() => vi.useRealTimers());

  it('reads at once, then once after the gap however often it is asked', async () => {
    const read = vi.fn(() => Promise.resolve());
    const ask = spaced(read, () => 10_000);
    ask();
    expect(read).toHaveBeenCalledTimes(1);
    for (let i = 0; i < 5; i++) {
      await vi.advanceTimersByTimeAsync(1_000);
      ask();
    }
    expect(read).toHaveBeenCalledTimes(1);
    await vi.advanceTimersByTimeAsync(5_000);
    expect(read).toHaveBeenCalledTimes(2);
    await vi.advanceTimersByTimeAsync(60_000);
    expect(read).toHaveBeenCalledTimes(2);
  });

  it('goes on after a read that failed', async () => {
    const read = vi.fn(() => Promise.reject(new Error('offline')));
    const ask = spaced(read, () => 10_000);
    ask();
    await vi.advanceTimersByTimeAsync(10_000);
    ask();
    expect(read).toHaveBeenCalledTimes(2);
  });
});
