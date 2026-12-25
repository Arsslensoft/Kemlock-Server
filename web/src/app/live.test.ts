import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { retryDelay, startLive } from './live';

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
    sync,
  });
  const setOpen = (next: boolean) => {
    open = next;
    for (const listener of listeners) listener();
  };
  return { sockets, sync, connect, setOpen, stop };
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
    sockets[0]!.onmessage!();
    await settle();
    expect(sync).toHaveBeenCalledTimes(2);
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
    await settle();
    expect(sync).toHaveBeenCalledTimes(2);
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
