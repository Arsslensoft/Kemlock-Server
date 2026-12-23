// The writes behind Duplicates and DuplicateMerge: one batch to merge, one to undo. A merge of notes
// first copies the files the kept note lacks onto it (attachmentCopy.ts); the batch then names them,
// so a merge that fails leaves no file behind and no item naming one the server lacks.
import { useMutation } from '@tanstack/react-query';
import { mayHaveLanded } from '@/api/errors';
import { queryClient } from '@/app/services';
import { saveBatch } from '@/features/vault/batch';
import { removeFiles } from '@/features/vault/fileCopy';
// The vault's own writes: signed, and listed in the signed manifest.
import { deps, itemFiles, vaultKey } from '@/features/vault/hooks';
import { type VaultItem, syncVault, vaultStore } from '@/features/vault/vault';
import { copyAttachments } from './attachmentCopy';
import { type MergePlan, applyCopies, mergeWrites, undoWrites } from './merge';

function publish(): void {
  // As in the vault's hooks: not after a lock or sign-out took the list away.
  if (vaultStore.items.size === 0 && queryClient.getQueryData(vaultKey) === undefined) return;
  queryClient.setQueryData(vaultKey, vaultStore.snapshot());
}

export interface Merged {
  /** The plan as it was written: the kept note names the files that were copied. */
  plan: MergePlan;
  /** The items as saved, in the order of the plan: what Undo reverses. */
  saved: VaultItem[];
  /** The files made on the kept note's id, which Undo removes once the note names its own again. */
  copiedFiles: string[];
}

/**
 * Whether the copied files may come off the kept note after the merge failed: it may have been
 * stored with its answer lost, and then the note names them. Kept when that can't be found out.
 */
async function notNamed(kept: VaultItem, error: unknown): Promise<boolean> {
  if (!mayHaveLanded(error)) return true;
  try {
    await syncVault(deps, vaultStore);
  } catch {
    return false;
  }
  const now = vaultStore.items.get(kept.id);
  return now !== undefined && now.data !== null && now.revision === kept.revision;
}

export function useMergeActions() {
  const merge = useMutation({
    mutationFn: async (plan: MergePlan): Promise<Merged> => {
      const copied = await copyAttachments(itemFiles, plan.kept.id, plan.copies);
      const written = applyCopies(plan, copied.entries);
      try {
        const saved = await saveBatch(deps, vaultStore, mergeWrites(written, new Date()));
        return { plan: written, saved, copiedFiles: copied.files };
      } catch (error) {
        if (await notNamed(plan.kept, error)) await removeFiles(itemFiles, plan.kept.id, copied.files);
        throw error;
      }
    },
    onSuccess: publish,
    onError: () => queryClient.invalidateQueries({ queryKey: vaultKey }),
  });
  const undo = useMutation({
    mutationFn: async (merged: Merged) => {
      // An item the merge rewrote is read as the vault holds it now, to put back only what still holds.
      const restored = await saveBatch(
        deps,
        vaultStore,
        undoWrites(merged.plan, merged.saved, (id) => vaultStore.items.get(id)),
      );
      await removeFiles(itemFiles, merged.plan.kept.id, merged.copiedFiles);
      return restored;
    },
    onSuccess: publish,
    onError: () => queryClient.invalidateQueries({ queryKey: vaultKey }),
  });
  return { merge, undo };
}
