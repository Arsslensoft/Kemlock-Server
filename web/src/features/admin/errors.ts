// The console's words for a refusal. The server gives the reason of a `wrong-state` or a
// `not-configured` in `detail` alone; without these the person reads "Something went wrong".
import { type ApiError, isApiError } from '@/api/errors';
import type { MessageId } from '@/i18n';
import { type Described, describeError } from '@/lib/errors';

/** What the server says in `detail` when it refuses a change as things stand. */
const REFUSALS: ReadonlyArray<readonly [string, MessageId]> = [
  ['your own', 'admin.refused.ownAccount'],
  ['the last admin', 'admin.refused.lastAdmin'],
  ['only owner of a space', 'admin.refused.soleOwner'],
  ['an account with that email exists', 'admin.refused.accountExists'],
  ['already invited', 'admin.refused.invited'],
  ['already accepted', 'admin.refused.accepted'],
  ['no Klavidor password to check', 'admin.refused.noPassword'],
  ['no authenticator app', 'admin.refused.noApp'],
  ['no passkey or security key', 'admin.refused.noKey'],
  ["passkeys aren't set up", 'admin.refused.passkeysOff'],
  ['another custom field already has that name', 'admin.refused.fieldName'],
  ['at most 100 custom fields', 'admin.refused.fieldLimit'],
  ['no erasure is pending', 'admin.refused.noErasure'],
  ["deleting accounts isn't set up", 'admin.refused.erasureOff'],
  ["isn't a member of the space", 'admin.refused.notMember'],
  ['must be a confirmed member', 'admin.refused.ownerUnconfirmed'],
  ['already an owner', 'admin.refused.alreadyOwner'],
  ['at least one confirmed owner', 'space.error.lastOwner'],
  ['deadline was already extended', 'admin.refused.extendedOnce'],
  ["opt-out's deadline", 'admin.refused.optOutDeadline'],
  ['the request is closed', 'admin.refused.requestClosed'],
  ["DNS record isn't there", 'admin.refused.dnsMissing'],
  ["single sign-on isn't set up", 'error.ssoNotSetUp'],
  ['KEMLOCK_PUSH_RELAY_URL', 'admin.settings.relayNoAddress'],
  ['push relay could not be reached', 'admin.refused.relayUnreachable'],
  ['no push relay', 'admin.refused.relayNone'],
  ['that already exists', 'error.exists'],
  ["isn't an email address", 'admin.refused.notEmail'],
  ['arrived in the future', 'admin.refused.futureRequest'],
  ['due date is before', 'admin.refused.dueBeforeArrival'],
  ['passkey challenge has expired', 'admin.refused.passkeyExpired'],
  ['not waiting to be allowed', 'admin.refused.notKept'],
  ["can't be given back", 'admin.refused.notGivenBack'],
];

/** A failed call of the console: the server's own reason for a refusal, else as everywhere else. */
export function describeAdminError(error: unknown): Described {
  if (isApiError(error, 'push-relay-no-address')) return { id: 'admin.settings.relayNoAddress' };
  if (isApiError(error, 'setting-read-only')) return { id: 'admin.refused.readOnly' };
  if (isApiError(error, 'account-kept-here')) return { id: 'admin.refused.accountKeptHere' };
  if (isApiError(error, 'account-no-way-in')) return { id: 'admin.users.allow.nobody' };
  if (['wrong-state', 'not-configured', 'invalid-request'].some((slug) => isApiError(error, slug))) {
    const refusal = REFUSALS.find(([words]) => (error as ApiError).detail?.includes(words));
    if (refusal) return { id: refusal[1] };
  }
  return describeError(error);
}
