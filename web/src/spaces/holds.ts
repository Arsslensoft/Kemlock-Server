// The spaces nothing is written to for now: a server restored from a backup brought back a member
// who had been removed, and the person has neither removed them again nor chosen to keep them
// (docs/crypto.md, "Restored server"). Set by the chain check (features/spaces/chain.ts), asked by
// whatever seals an item of a space. Kept for the page, and read again with the chain after a lock.
import { onForget } from '@/app/forget';

const held = new Set<string>();
onForget(() => held.clear());

export function holdSpaceWrites(space: string, hold: boolean): void {
  if (hold) held.add(space);
  else held.delete(space);
}

export function spaceWritesHeld(space: string): boolean {
  return held.has(space);
}
