import type { MessageId, Values } from '@/i18n';
import { shortId } from './format';

export interface NamedVault {
  id: string;
  kind: 'personal' | 'space';
  name?: string | null;
  /** The owner's address: of the account, or of one of a space's owners. */
  ownerEmail?: string | null;
}

/**
 * How the console names a vault. Its name is ciphertext the server can't read, so it is named by an
 * address the server knows, and by the start of its id only when it knows none.
 */
export function vaultName(vault: NamedVault, t: (id: MessageId, values?: Values) => string): string {
  if (vault.name) return vault.name;
  if (vault.kind === 'space') {
    return vault.ownerEmail
      ? t('admin.fed.name.spaceOf', { email: vault.ownerEmail })
      : t('admin.fed.name.space', { id: shortId(vault.id) });
  }
  return vault.ownerEmail ?? t('admin.fed.name.personal', { id: shortId(vault.id) });
}
