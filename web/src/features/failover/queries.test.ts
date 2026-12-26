import { QueryClient, QueryObserver } from '@tanstack/react-query';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { placementApi, placementPageQuery, placementQuery } from './queries';

/** How many times the placement is asked for in two minutes of an open page. */
async function asked(answer: Awaited<ReturnType<typeof placementApi.placement>>): Promise<number> {
  vi.useFakeTimers();
  const placement = vi.spyOn(placementApi, 'placement').mockResolvedValue(answer);
  const observer = new QueryObserver(new QueryClient(), placementQuery);
  const stop = observer.subscribe(() => {});
  await vi.advanceTimersByTimeAsync(120_000);
  stop();
  return placement.mock.calls.length;
}

describe('the placement query', () => {
  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  it('asks a server with no others once', async () => {
    expect(await asked(null)).toBe(1);
  });

  it('keeps asking where there are servers to watch', async () => {
    expect(await asked({ vaults: [], apps: [] })).toBeGreaterThan(1);
  });

  it('asks again when the page about it opens, whatever the banner heard before', async () => {
    const placement = vi.spyOn(placementApi, 'placement').mockResolvedValue(null);
    const client = new QueryClient();
    await client.fetchQuery(placementQuery);
    new QueryObserver(client, placementQuery).subscribe(() => {})();
    expect(placement).toHaveBeenCalledTimes(1);
    new QueryObserver(client, placementPageQuery).subscribe(() => {})();
    expect(placement).toHaveBeenCalledTimes(2);
  });
});
