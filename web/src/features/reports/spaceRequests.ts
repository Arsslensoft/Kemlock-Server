// Sending and clearing change-password requests (docs/security-reports.md of kemlock-core, section
// 13.5), over the pure rules of changePasswordRequests.ts. Clearing is best effort: a client that may not
// clear a request (a 403) or can't reach the server leaves it, and the date rule or the next edit
// catches it later.
import type { ChangePasswordRequestDto, SpaceReportsApi } from '@/api/spaceReports';
import { passwordChangedByEdit, requestsClearedByDate, requestsClearedByEdit } from './changePasswordRequests';

type Api = Pick<SpaceReportsApi, 'requests' | 'clear'>;

/** The query key of a space's open requests. */
export const spaceRequestsKey = (space: string) => ['space-requests', space] as const;
/** The prefix of every space's requests: what a sync invalidates. */
export const ALL_SPACE_REQUESTS = ['space-requests'] as const;

/** Sends a `DELETE` for each request, one by one; the ones that were cleared are returned, a refusal or failure leaves its request. */
export async function clearRequests(api: Pick<SpaceReportsApi, 'clear'>, space: string, requests: readonly ChangePasswordRequestDto[]): Promise<ChangePasswordRequestDto[]> {
  const cleared: ChangePasswordRequestDto[] = [];
  for (const request of requests) {
    try {
      await api.clear(space, request.itemId);
      cleared.push(request);
    } catch {
      // A 403 is a member who may not clear it; anything else is tried again by the date rule or the next edit.
    }
  }
  return cleared;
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
 * cleared. `tried` remembers the requests already sent, so a refusal is not asked again at every refresh.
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
  const due = requestsClearedByDate(input.requests, input.logins).filter((request) => {
    const mark = `${input.space}:${request.itemId.toLowerCase()}:${request.requestedAt}`;
    if (input.tried.has(mark)) return false;
    input.tried.add(mark);
    return true;
  });
  return clearRequests(api, input.space, due);
}
