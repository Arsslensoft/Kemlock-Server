// One change to a space makes the page check that space's chain several times over: for its keys, its
// items, its signed list and what may be done in it. Each check asks the server for what is new. Asked
// for within a moment of each other they get one answer, or a few changes in a row, or one page load with many
// spaces, would use up the requests this browser may make in a minute. The live connection says when another
// device changed something, and that ends the moment.
//
// The list of spaces names the last record of every chain, so one request tells for all the spaces at once
// whether a chain has more than what was read of it (`headOf`).
import type { ChainHeadDto, ChainRecordDto, SpaceSummaryDto, SpacesApi } from '@/api/spaces';

/** How long an answer is given again. */
export const SHARED_MS = 3_000;

const reads = new Map<string, { until: number; records: Promise<ChainRecordDto[]> }>();

let listed: { until: number; list: Promise<SpaceSummaryDto[]> } | undefined;

/** Something changed: the next check asks the server again. */
export const forgetChainReads = () => {
  reads.clear();
  listed = undefined;
};

export interface ChainReads extends SpacesApi {
  /** The last record of a space's chain as the server names it now; undefined when it says none, or can't be asked. */
  headOf: (space: string) => Promise<ChainHeadDto | undefined>;
}

export function sharingChainReads(api: SpacesApi): ChainReads {
  const list = () => {
    listed = { until: Date.now() + SHARED_MS, list: api.list() };
    return listed.list;
  };
  return {
    ...api,
    list,
    headOf: async (space) => {
      const all = await (listed && Date.now() < listed.until ? listed.list : list()).catch(() => []);
      return all.find((entry) => entry.space.id === space)?.chainHead ?? undefined;
    },
    chain: (space, from) => {
      const key = `${space} ${from}`;
      const held = reads.get(key);
      if (held && Date.now() < held.until) return held.records;
      const records = api.chain(space, from);
      const read = { until: Date.now() + SHARED_MS, records };
      reads.set(key, read);
      // A read that failed is not an answer.
      records.catch(() => reads.get(key) === read && reads.delete(key));
      return records;
    },
    // Forgotten when it is refused too: then the chain moved on since it was read.
    appendChain: (space, body) => api.appendChain(space, body).finally(forgetChainReads),
  };
}
