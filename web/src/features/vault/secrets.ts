// What "passwords hidden" covers in an item: the password of a login, and the hidden custom fields of any
// item. Where a space hides them from a person (`useHidesSecrets`), an item that has one is not copied,
// sent, merged or moved out of the space either: each would hand over what is hidden.
import { readCustomFields } from './customFields';
import { type VaultItem, loginOf } from './vault';

export function hasSecrets(item: VaultItem): boolean {
  if (item.data === null) return false;
  if (item.kind === 'login' && loginOf(item).password !== '') return true;
  return readCustomFields(item.data).some((field) => field.kind === 'hidden' && field.value !== '');
}
