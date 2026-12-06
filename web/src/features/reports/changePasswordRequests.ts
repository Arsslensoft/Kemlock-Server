// The client's side of change-password requests (docs/security-reports.md of kemlock-core, section
// 13.5): which open requests an edit clears, which ones a client may clear by comparing times, and
// which items get a banner. A request is the server's row (`ChangePasswordRequestDto`); everything here
// is pure, and the client sends the `DELETE` itself (spaceRequests.ts).
//
// A request names the item by the server's item id. An item of this vault is known by that same id (a
// UUID), compared in lower case.
import type { ChangePasswordRequestDto } from '@/api/spaceReports';

const key = (itemId: string): string => itemId.toLowerCase();

/** The request on each item that has one, by lower-case item id, for the banner of the item. */
export function requestsByItemId(requests: Iterable<ChangePasswordRequestDto>): Map<string, ChangePasswordRequestDto> {
  return new Map([...requests].map((request) => [key(request.itemId), request]));
}

/** The request on `itemId`, if there is one. */
export function requestOn(requests: Iterable<ChangePasswordRequestDto>, itemId: string): ChangePasswordRequestDto | undefined {
  const wanted = key(itemId);
  for (const request of requests) if (key(request.itemId) === wanted) return request;
  return undefined;
}

/**
 * Whether the edit that turned `before` into `after` changed the password: `before` had a password and it
 * is not `after`'s (a missing password and an empty one are the same). An item that is new (`before`
 * undefined) changed nothing.
 */
export function passwordChangedByEdit(before: { password?: unknown } | null | undefined, after: { password?: unknown }): boolean {
  if (before === null || before === undefined) return false;
  const text = (value: unknown) => (typeof value === 'string' ? value : '');
  return text(before.password) !== text(after.password);
}

/**
 * The requests the edit that turned `before` into `after` clears: the one on `itemId`, when the edit
 * changed the password. The client sends a `DELETE` for each.
 */
export function requestsClearedByEdit(input: {
  requests: Iterable<ChangePasswordRequestDto>;
  itemId: string;
  before: { password?: unknown } | null | undefined;
  after: { password?: unknown };
}): ChangePasswordRequestDto[] {
  if (!passwordChangedByEdit(input.before, input.after)) return [];
  const wanted = key(input.itemId);
  return [...input.requests].filter((request) => key(request.itemId) === wanted);
}

/**
 * The fallback rule: the login's password was changed after the request was made, by `passwordChangedAt`
 * (this client's clock, epoch ms) against `requestedAt` (the server's clock, Unix seconds, so times 1000),
 * strictly greater. A login with no `passwordChangedAt` never clears. The clocks are not compared in
 * general: this only catches a `DELETE` a client missed, so a clock a little off leaves a request standing
 * or clears one a moment early at worst.
 */
export function passwordChangedAfterRequest(request: ChangePasswordRequestDto, login: { passwordChangedAt: number | null }): boolean {
  return login.passwordChangedAt !== null && login.passwordChangedAt > request.requestedAt * 1000;
}

/**
 * The requests the fallback rule clears over `logins`, the space's logins as they are now. A request whose
 * item is not among `logins` stays.
 */
export function requestsClearedByDate(
  requests: Iterable<ChangePasswordRequestDto>,
  logins: Iterable<{ id: string; passwordChangedAt: number | null }>,
): ChangePasswordRequestDto[] {
  const byItem = new Map([...logins].map((login) => [key(login.id), login]));
  return [...requests].filter((request) => {
    const login = byItem.get(key(request.itemId));
    return login !== undefined && passwordChangedAfterRequest(request, login);
  });
}
