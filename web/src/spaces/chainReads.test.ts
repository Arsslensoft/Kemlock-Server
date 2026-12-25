import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { AppendChainRequest, SpaceSummaryDto, SpacesApi } from '@/api/spaces';
import { SHARED_MS, forgetChainReads, sharingChainReads } from './chainReads';

const chain = vi.fn<SpacesApi['chain']>();
const appendChain = vi.fn<SpacesApi['appendChain']>();
const list = vi.fn<SpacesApi['list']>();
const api = sharingChainReads({ chain, appendChain, list } as unknown as SpacesApi);

beforeEach(() => {
  vi.useFakeTimers();
  forgetChainReads();
  chain.mockReset().mockImplementation(async () => []);
  appendChain.mockReset().mockResolvedValue({ link: 'x', seq: 1 });
  list.mockReset().mockResolvedValue([
    { space: { id: 's1' }, chainHead: { link: 'x', seq: 3 } },
    { space: { id: 's2' }, chainHead: null },
  ] as SpaceSummaryDto[]);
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

describe('the last record of a chain', () => {
  it('is told for all the spaces by one list, also one the page asked for itself', async () => {
    await api.list();
    expect(await api.headOf('s1')).toEqual({ link: 'x', seq: 3 });
    expect(await api.headOf('s2')).toBeUndefined();
    expect(await api.headOf('s3')).toBeUndefined();
    expect(list).toHaveBeenCalledTimes(1);
  });

  it('is asked for again a moment later, and once something changed', async () => {
    await api.headOf('s1');
    vi.advanceTimersByTime(SHARED_MS);
    await api.headOf('s1');
    expect(list).toHaveBeenCalledTimes(2);
    forgetChainReads();
    await api.headOf('s1');
    expect(list).toHaveBeenCalledTimes(3);
  });

  it('is not known while the list can\'t be read', async () => {
    list.mockRejectedValueOnce(new Error('offline'));
    expect(await api.headOf('s1')).toBeUndefined();
  });
});
