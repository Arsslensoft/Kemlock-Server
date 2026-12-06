// Sending and clearing change-password requests (docs/security-reports.md of kemlock-core, section
// 13.5), over the pure rules of changePasswordRequests.ts. Clearing is best effort: a client that may not
// clear a request (a 403) or can't reach the server leaves it, and the date rule or the next edit
// catches it later.
import { isApiError } from '@/api/errors';
import type { ChangePasswordRequestDto, SpaceReportsApi } from '@/api/spaceReports';
import { type VaultItem, spaceOf } from '@/features/vault/vault';
import { passwordChangedByEdit, requestsClearedByDate, requestsClearedByEdit } from './changePasswordRequests';
import { epoch } from './mapper';

type Api = Pick<SpaceReportsApi, 'requests' | 'clear'>;

/** The query key of a space's open requests. */
export const spaceRequestsKey = (space: string) => ['space-requests', space] as const;
/** The prefix of every space's requests: what a sync invalidates. */
export const ALL_SPACE_REQUESTS = ['space-requests'] as const;

/** How one `DELETE` ended: sent, refused because the person may not clear it (403), or not sent (offline, 429, a server error). */
export type ClearOutcome = 'cleared' | 'forbidden' | 'failed';

/** Sends the `DELETE` for one request. */
export async function clearOne(api: Pick<SpaceReportsApi, 'clear'>, space: string, request: ChangePasswordRequestDto): Promise<ClearOutcome> {
  try {
    await api.clear(space, request.itemId);
    return 'cleared';
  } catch (error) {
    return isApiError(error) && error.status === 403 ? 'forbidden' : 'failed';
  }
}

/** Sends a `DELETE` for each request, one by one; the ones that were cleared are returned, a refusal or failure leaves its request. */
export async function clearRequests(api: Pick<SpaceReportsApi, 'clear'>, space: string, requests: readonly ChangePasswordRequestDto[]): Promise<ChangePasswordRequestDto[]> {
  const cleared: ChangePasswordRequestDto[] = [];
  for (const request of requests) {
    // A 403 is a member who may not clear it; anything else is tried again by the date rule or the next edit.
    if ((await clearOne(api, space, request)) === 'cleared') cleared.push(request);
  }
  return cleared;
}

/**
 * The logins of `space` among `items` that the date rule may clear a request for: those in a collection the
 * person may edit or manage, which are the ones the server lets them `DELETE` for. A viewer's `DELETE` is
 * refused, and every refusal counts against the 120 writes an hour.
 */
export function loginsForDateRule(
  items: readonly VaultItem[],
  space: string,
  mayEdit: (collection: string) => boolean,
): Array<{ id: string; passwordChangedAt: number | null }> {
  return items
    .filter((item) => item.kind === 'login' && spaceOf(item.owner) === space && item.collectionId !== undefined && mayEdit(item.collectionId))
    .map((item) => ({ id: item.id, passwordChangedAt: epoch(item.data?.['passwordChangedAt']) }));
}

/**
 * After an edit of a login of `space` is saved: when it changed the password and the item has an open
 * request, clears it. The list is read only when the password changed. Returns the requests cleared.
 */
export async function clearAfterEdit(
  api: Api,
  input: { space: string; itemId: string; before: { password?: unknown } | null | undefined; after: { password?: unknown } },
): Promise<ChangePasswordRequestDto[]> {
  if (!passwordChangedByEdit(input.before, input.after)) return [];
  let requests: ChangePasswordRequestDto[];
  try {
    requests = await api.requests(input.space);
  } catch {
    return [];
  }
  return clearRequests(api, input.space, requestsClearedByEdit({ ...input, requests }));
}

/**
 * The fallback: the requests on logins this client holds whose `passwordChangedAt` is after the request,
 * cleared. `tried` holds the requests already sent, or being sent, so none is sent twice at once and a
 * refusal (403) is not asked again at every refresh. A `DELETE` that did not get through (offline, a 429
 * or a server error) is taken out again, so the next refresh tries it again.
 */
export async function clearByDate(
  api: Pick<SpaceReportsApi, 'clear'>,
  input: {
    space: string;
    requests: readonly ChangePasswordRequestDto[];
    logins: ReadonlyArray<{ id: string; passwordChangedAt: number | null }>;
    tried: Set<string>;
  },
): Promise<ChangePasswordRequestDto[]> {
  const cleared: ChangePasswordRequestDto[] = [];
  for (const request of requestsClearedByDate(input.requests, input.logins)) {
    const mark = `${input.space}:${request.itemId.toLowerCase()}:${request.requestedAt}`;
    if (input.tried.has(mark)) continue;
    input.tried.add(mark);
    const outcome = await clearOne(api, input.space, request);
    if (outcome === 'cleared') cleared.push(request);
    if (outcome === 'failed') input.tried.delete(mark);
  }
  return cleared;
}
