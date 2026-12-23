// After the person said the server was restored from a backup (docs/crypto.md, "Sync cursor"),
// what this page still holds that is newer than what the server serves is written to it again.
// No React in here.
import type { ItemDto } from '@/api/types';
import { encodeB64 } from '@/lib/b64url';
import { type VaultDeps, type VaultItem, type VaultStore, sealFor, spaceOf } from './vault';

/**
 * Writes each of `held` (the items as this page had them) that the server now serves older or not
 * at all, content untouched. One at a time, so that one the server refuses (deleted before the
 * backup, a key it no longer has) does not keep the others back. Says how many were refused.
 */
export async function resendNewer(
  deps: Pick<VaultDeps, 'api' | 'crypto'>,
  store: VaultStore,
  held: VaultItem[],
): Promise<{ sent: number; failed: number }> {
  const epoch = store.epoch;
  let sent = 0;
  let failed = 0;
  for (const item of held) {
    if (store.epoch !== epoch) break;
    const served = store.items.get(item.id);
    if (item.data === null || item.readOnlyKey || (served && served.revision >= item.revision)) continue;
    const revision = (served?.revision ?? 0) + 1;
    try {
      const sealed = await sealFor(deps.crypto, {
        id: item.id,
        owner: item.owner,
        kind: item.kind,
        revision,
        json: JSON.stringify(item.data),
        collectionId: item.collectionId,
      });
      const inCollection =
        spaceOf(item.owner) !== null && item.collectionId ? { collectionId: item.collectionId } : {};
      const dto: ItemDto = {
        id: item.id,
        owner: item.owner,
        kind: item.kind,
        format: 'kem1',
        revision,
        keyVersion: sealed.keyVersion,
        ciphertext: encodeB64(sealed.ciphertext),
        itemKey: encodeB64(sealed.itemKey),
        deleted: false,
        ...inCollection,
      };
      await deps.api.putItem(dto, served ? { ifMatch: served.revision } : { ifNoneMatch: true });
      if (store.epoch !== epoch) break;
      store.items.set(item.id, {
        id: item.id,
        owner: item.owner,
        kind: item.kind,
        format: 'kem1',
        revision,
        keyVersion: sealed.keyVersion,
        ...inCollection,
        data: item.data,
        opened: true,
        sizes: { ciphertext: sealed.ciphertext.length, itemKey: sealed.itemKey.length },
      });
      sent += 1;
    } catch {
      failed += 1;
    }
  }
  return { sent, failed };
}
