import { queryOptions } from '@tanstack/react-query';
import { createPlacementApi } from '@/api/placement';
import { api } from '@/app/services';

export const placementApi = createPlacementApi(api);

/**
 * Polled slowly: the banner has to notice a home server that went away or came back. A server with
 * no others answers 404 (`null` here), which only an admin changes: it is not asked again on a timer.
 */
export const placementQuery = queryOptions({
  queryKey: ['placement'],
  queryFn: () => placementApi.placement(),
  refetchInterval: (query) => (query.state.data === null ? false : 30_000),
  staleTime: (query) => (query.state.data === null ? 300_000 : 10_000),
  retry: false,
});

/** For the page about where the vault is stored: an admin may have started copying since the last answer. */
export const placementPageQuery = queryOptions({ ...placementQuery, refetchOnMount: 'always' });
