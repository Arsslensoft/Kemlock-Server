import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { AppendChainRequest, SpacesApi } from '@/api/spaces';
import { SHARED_MS, forgetChainReads, sharingChainReads } from './chainReads';

const chain = vi.fn<SpacesApi['chain']>();
const appendChain = vi.fn<SpacesApi['appendChain']>();
const api = sharingChainReads({ chain, appendChain } as unknown as SpacesApi);

beforeEach(() => {
  vi.useFakeTimers();
  forgetChainReads();
  chain.mockReset().mockImplementation(async () => []);
  appendChain.mockReset().mockResolvedValue({ link: 'x', seq: 1 });
});
afterEach(() => vi.useRealTimers());

describe('reads of a chain close to each other', () => {
  it('get one answer, for the same space and the same start', async () => {
    const first = api.chain('s1', 3);
    expect(await api.chain('s1', 3)).toBe(await first);
    expect(chain).toHaveBeenCalledTimes(1);
    await api.chain('s1', 4);
    await api.chain('s1');
    await api.chain('s2', 3);
    expect(chain).toHaveBeenCalledTimes(4);
  });

  it('ask again a moment later', async () => {
    await api.chain('s1', 3);
    vi.advanceTimersByTime(SHARED_MS);
    await api.chain('s1', 3);
    expect(chain).toHaveBeenCalledTimes(2);
  });

  it('ask again once something changed', async () => {
    await api.chain('s1', 3);
    forgetChainReads();
    await api.chain('s1', 3);
    expect(chain).toHaveBeenCalledTimes(2);
  });

  it('ask again after a record was added, and after one was refused', async () => {
    await api.chain('s1', 3);
    await api.appendChain('s1', {} as AppendChainRequest);
    await api.chain('s1', 3);
    expect(chain).toHaveBeenCalledTimes(2);
    appendChain.mockRejectedValueOnce(new Error('conflict'));
    await expect(api.appendChain('s1', {} as AppendChainRequest)).rejects.toThrow('conflict');
    await api.chain('s1', 3);
    expect(chain).toHaveBeenCalledTimes(3);
  });

  it('ask again after one that failed', async () => {
    chain.mockRejectedValueOnce(new Error('offline'));
    await expect(api.chain('s1', 3)).rejects.toThrow('offline');
    await api.chain('s1', 3);
    expect(chain).toHaveBeenCalledTimes(2);
  });
});
