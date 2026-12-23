// Emergency access from the contact's side: the grantor's items, opened read-only with the released
// root key. The key stays in the crypto worker behind a handle that is dropped as soon as the items
// are open; nothing read here is stored, cached or logged.
import type { EmergencyApi } from '@/api/emergency';
import type { CryptoApi, EmergencyKeyHandle } from '@/crypto/types';
import { isHiddenKind } from '@/features/vault/kinds';
import type { ItemData, VaultItem } from '@/features/vault/vault';

export type EmergencyVaultCrypto = Pick<CryptoApi, 'openEmergencyKey' | 'openEmergencyItem' | 'release'>;

export interface GrantorVault {
  items: VaultItem[];
  /** How many items the released key did not open. */
  unreadable: number;
}

export interface ReleasedGrant {
  grantId: string;
  grantorId: string;
  /** The root key sealed to this account, as the key route answered it. */
  sealedKey: string;
}

function bodyOf(json: string): ItemData | null {
  const value: unknown = JSON.parse(json);
  return typeof value === 'object' && value !== null && !Array.isArray(value) ? (value as ItemData) : null;
}

/**
 * Every item of the grantor's own vault. `closed` says the view was closed (or the vault locked):
 * reading stops and nothing is returned.
 */
export async function readGrantorVault(
  deps: { api: Pick<EmergencyApi, 'items'>; crypto: EmergencyVaultCrypto },
  grant: ReleasedGrant,
  closed: () => boolean,
): Promise<GrantorVault | null> {
  const owner = `user:${grant.grantorId}`;
  const items = new Map<string, VaultItem>();
  let unreadable = 0;
  let handle: EmergencyKeyHandle | undefined;
  try {
    handle = await deps.crypto.openEmergencyKey(grant.sealedKey);
    const cursors = new Set<string>();
    let cursor: string | undefined;
    do {
      if (closed()) return null;
      const page = await deps.api.items(grant.grantId, cursor);
      for (const dto of page.items) {
        if (closed()) return null;
        // The account's own settings and chain memory are not things a person kept.
        if (isHiddenKind(dto.kind)) continue;
        const { id, kind, revision, keyVersion, ciphertext, itemKey } = dto;
        let data: ItemData | null = null;
        try {
          data = bodyOf(
            await deps.crypto.openEmergencyItem(handle, { id, owner, kind, revision, keyVersion, ciphertext, itemKey }),
          );
        } catch {
          data = null;
        }
        if (data === null) {
          unreadable += 1;
          continue;
        }
        items.set(id, { id, owner, kind, revision, keyVersion, data, sizes: { ciphertext: 0, itemKey: 0 } });
      }
      cursor = page.next ?? undefined;
      // A server that hands the same page out again would never end.
      if (cursor !== undefined && cursors.has(cursor)) throw new Error('the item list repeats itself');
      if (cursor !== undefined) cursors.add(cursor);
    } while (cursor !== undefined);
    return closed() ? null : { items: [...items.values()], unreadable };
  } finally {
    // Every item is open (or the read stopped), so the grantor's key is not needed any more. After a
    // lock the worker has already dropped it, and releasing again does nothing.
    if (handle !== undefined) await deps.crypto.release(handle).catch(() => undefined);
  }
}
