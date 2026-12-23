// What the space page does around a restore. What the page holds is sealed into the browser before
// a step a restore can't take back; it is sent once the history is accepted, and again once the
// members the restore brought back are all settled. No React in here.
import { NotStored } from '@/lib/errors';
import type { SpaceTrust } from './chain';

export interface RestoreStepParts {
  /** Seals what the page holds; false when only this page holds it then. */
  putHeldBy(): Promise<boolean>;
  acceptRestored(owners: string[], options: { unstored: boolean }): Promise<unknown>;
}

export function createRestoreSteps(parts: RestoreStepParts) {
  // Said once that this browser can't store what it holds: the next try goes on.
  let warned = false;
  /** Spaces seen with a member a restore brought back. */
  const broughtBack = new Set<string>();
  return {
    /** Throws `NotStored` the first time what is held can't be stored, so that it is said first. */
    async putBy(): Promise<void> {
      if ((await parts.putHeldBy()) || warned) return;
      warned = true;
      throw new NotStored();
    },
    /** Sends what was put by to the restored server, and takes what it serves as the base. */
    async send(space: string): Promise<unknown> {
      try {
        return await parts.acceptRestored([`space:${space}`], { unstored: warned });
      } catch (error) {
        // Still to be sent: the next time the space is read with nobody back, it goes again.
        broughtBack.add(space);
        throw error;
      }
    },
    /** True once, when the last member a restore brought back to `space` is settled. */
    settled(space: string, trust: SpaceTrust | undefined): boolean {
      if (trust?.kind !== 'verified') return false;
      if (trust.returned?.length) {
        broughtBack.add(space);
        return false;
      }
      return broughtBack.delete(space);
    },
  };
}
