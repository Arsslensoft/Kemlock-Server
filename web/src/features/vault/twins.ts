// The Klavidor apps keep one contact for a PGP key, and one MFA code for an issuer and a secret, in each
// vault or space: of two, they delete one at their next sync (kemlock-core `sync_merge.dart`). So the
// web vault doesn't save a second one, and names the one that is there.
import type { MessageId } from '@/i18n';
import { normaliseSecret } from './forms/otp';
import { keyFactsOf } from './keyFacts';
import type { ItemData, VaultItem } from './vault';

/** What the apps tell an item of these kinds by; undefined for another kind, or a contact with no key. */
async function identityOf(kind: string, data: ItemData | null | undefined): Promise<string | undefined> {
  if (!data) return undefined;
  if (kind === 'contact') return (await keyFactsOf({ kind, data }))?.fingerprint;
  if (kind !== 'otp' || typeof data['secret'] !== 'string') return undefined;
  const issuer = typeof data['issuer'] === 'string' ? data['issuer'] : '';
  return `${issuer}::${normaliseSecret(data['secret']).replace(/=/g, '')}`;
}

/** The message that names the item which is there already, by kind. */
export const TWIN_MESSAGES: Record<string, MessageId> = {
  contact: 'newItem.twin.contact',
  otp: 'newItem.twin.otp',
};

/**
 * The item of `items` that the apps would take for the one being saved in the vault or space `owner`.
 * An edit that leaves the key or the secret as it was is never held back.
 */
export async function twinOf(
  { kind, fields, owner, before, selfId }: { kind: string; fields: ItemData; owner: string; before?: VaultItem | undefined; selfId?: string | undefined },
  items: readonly VaultItem[],
): Promise<VaultItem | undefined> {
  const identity = await identityOf(kind, fields);
  if (identity === undefined || identity === (await identityOf(kind, before?.data))) return undefined;
  for (const item of items) {
    if (item.kind !== kind || item.owner !== owner || item.id === before?.id || item.id === selfId) continue;
    if ((await identityOf(kind, item.data)) === identity) return item;
  }
  return undefined;
}
