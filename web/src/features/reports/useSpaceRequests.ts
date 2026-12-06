// The change-password requests of one space, as the screens use them: the open list, read again after
// every sync (the vault's sync invalidates it, hooks.ts), the date fallback once the list is loaded, and
// the ask. Who may see which request is the server's rule; a space the person is no member of reads as
// none.
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useEffect, useMemo } from 'react';
import { type ChangePasswordRequestDto, isHomeOnly } from '@/api/spaceReports';
import type { SpaceViewDto } from '@/api/spaces';
import { decodeB64 } from '@/lib/b64url';
import { spaceDeps } from '@/features/spaces/deps';
import { canEditCollection, openSpaceKeys } from '@/features/spaces/keys';
import { useVault } from '@/features/vault/hooks';
import { spaceReportsApi } from './client';
import { requestsByItemId } from './changePasswordRequests';
import { clearByDate, loginsForDateRule, spaceRequestsKey } from './spaceRequests';

/** The requests already sent by the date rule in this browser, so a refusal is not asked again at every refresh. */
const triedByDate = new Set<string>();

const NO_REQUESTS: ChangePasswordRequestDto[] = [];

export function useSpaceRequests(space: string | null) {
  const client = useQueryClient();
  const { active } = useVault();
  const query = useQuery({
    queryKey: spaceRequestsKey(space ?? ''),
    enabled: space !== null,
    queryFn: () => spaceReportsApi.requests(space ?? ''),
    staleTime: 15_000,
    // A replica never answers: the requests are kept at the home, so there is nothing to poll for.
    refetchInterval: (current) => (isHomeOnly(current.state.error) ? false : 30_000),
    retry: false,
  });
  const requests = query.data ?? NO_REQUESTS;
  const homeOnly = query.isError && isHomeOnly(query.error);
  const byItem = useMemo(() => requestsByItemId(requests), [requests]);

  // The fallback: a request on a login of this space that this browser holds, whose password was changed
  // after the request, is cleared (a DELETE a client missed). Only logins of collections the person may
  // edit are looked at: the server refuses a viewer's DELETE, and each refusal costs a write of the hour.
  const access = useSpaceAccess(space);
  const view = access.data?.view;
  const logins = useMemo(
    () =>
      space === null || view === undefined
        ? []
        : loginsForDateRule(active, space, (collection) => canEditCollection(view, view.groups, collection)),
    [active, space, view],
  );
  useEffect(() => {
    if (space === null || query.data === undefined || query.data.length === 0 || logins.length === 0) return;
    void clearByDate(spaceReportsApi, { space, requests: query.data, logins, tried: triedByDate }).then((cleared) => {
      if (cleared.length > 0) void client.invalidateQueries({ queryKey: spaceRequestsKey(space) });
    });
  }, [client, logins, query.data, space]);

  return { requests, byItem, isLoading: query.isPending && space !== null, homeOnly };
}

/** Asks the editors of an item of `space` to change its password. */
export function useAskChangePassword(space: string | null) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: (itemId: string) => spaceReportsApi.ask(space ?? '', itemId),
    onSuccess: () => client.invalidateQueries({ queryKey: spaceRequestsKey(space ?? '') }),
  });
}

/** The space as this person sees it: the served view (the chain's, for a chained space) and its name. */
export interface SpaceAccess {
  view: SpaceViewDto;
  /** null when the name can't be opened. */
  name: string | null;
}

/**
 * The space as this person sees it, for the access rules (spaceAccess.ts): its keys are opened for the
 * worker on the way, and a space whose chain can't be checked has no answer (a failed query).
 */
export function useSpaceAccess(space: string | null) {
  return useQuery({
    queryKey: ['space-access', space],
    enabled: space !== null,
    queryFn: async (): Promise<SpaceAccess> => {
      const id = space ?? '';
      const view = await openSpaceKeys(spaceDeps, id);
      const name = await spaceDeps.crypto
        .openName({ spaceId: id, keyVersion: view.space.keyVersion, kind: 'space', id, ciphertext: decodeB64(view.space.name) })
        .catch(() => null);
      return { view, name };
    },
    staleTime: 60_000,
    retry: false,
  });
}
