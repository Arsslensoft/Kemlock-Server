// The two places the vault's own work touches change-password requests: a save that changes the password
// of a login of a space clears the request on it, and every sync of the vault reads the lists again
// (the notice a manager's ask sends is a "sync now"; there is no socket here, the vault syncs on a
// timer and on focus, and the lists follow it). Kept apart from the hooks so `hooks.ts` can import it.
import { queryClient } from '@/app/services';
import { type VaultItem, spaceOf } from '@/features/vault/vault';
import { spaceReportsApi } from './client';
import { ALL_SPACE_REQUESTS, clearAfterEdit, spaceRequestsKey } from './spaceRequests';

/** Called after `saved` was written over `before` (undefined for a new item): clears the request its new password answers. Never throws. */
export function requestsAfterSave(saved: VaultItem, before: VaultItem | undefined): void {
  const space = spaceOf(saved.owner);
  if (space === null || saved.kind !== 'login' || before === undefined) return;
  void clearAfterEdit(spaceReportsApi, { space, itemId: saved.id, before: passwordOf(before.data), after: passwordOf(saved.data) ?? {} })
    .then((cleared) => (cleared.length > 0 ? queryClient.invalidateQueries({ queryKey: spaceRequestsKey(space) }) : undefined))
    .catch(() => undefined);
}

/** The login's password, the one field the clearing rule reads; a login's data is an object with an optional `password`. */
function passwordOf(data: unknown): { password?: unknown } | null {
  return typeof data === 'object' && data !== null ? { password: (data as { password?: unknown }).password } : null;
}

/** Called after the vault synced: the open requests are read again. */
export function requestsAfterSync(): void {
  void queryClient.invalidateQueries({ queryKey: ALL_SPACE_REQUESTS });
}
