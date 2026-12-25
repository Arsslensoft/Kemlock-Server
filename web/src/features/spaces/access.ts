// What the person may do in the spaces they belong to, read once for the whole vault: where an item may
// be saved, whose passwords may be shown, and which items to list. No React in here.
import { isPassing } from '@/api/errors';
import type { SpaceViewDto } from '@/api/spaces';
import { shownCollections } from '@/features/reports/hidden';
import { holdsCollection } from '@/features/reports/spaceAccess';
import { SpaceUnreachableError, type WritableCollection, canEditCollection, writableIn } from './keys';
import type { SpaceDeps } from './model';

/** Sets hold `spaceId:collectionId` keys, of the spaces the person is a confirmed member of. */
export interface SpaceAccess {
  /** The collections they hold a key for and may edit. A space whose keys don't open offers none. */
  writable: WritableCollection[];
  /** The collections whose passwords they may read (`shownCollections`). */
  shown: ReadonlySet<string>;
  /** The collections they hold a grant of, whatever it allows. */
  held: ReadonlySet<string>;
  /** How many spaces were read: each takes requests of its own. */
  spaces: number;
  /** The last record of the chain of each space that was read whole: while the server names the same one, nothing of it changed. */
  heads: ReadonlyMap<string, string>;
  /** Some space couldn't be read just now, and has what was last known of it: this is to be read again soon. */
  partial: boolean;
}

/**
 * Reads the access to every space. A request that didn't get through (offline, too many of them, a server
 * error) says nothing of what the person may do: that space keeps what `last` had, or shows nothing yet.
 */
export async function loadSpaceAccess(deps: SpaceDeps, last?: SpaceAccess): Promise<SpaceAccess> {
  const writable: WritableCollection[] = [];
  const shown = new Set<string>();
  const held = new Set<string>();
  const heads = new Map<string, string>();
  let spaces = 0;
  let partial = false;
  const keep = (into: Set<string>, from: ReadonlySet<string> | undefined, spaceId: string) => {
    for (const key of from ?? []) if (key.startsWith(`${spaceId}:`)) into.add(key);
  };
  const keepWritable = (spaceId: string) => {
    writable.push(...(last?.writable ?? []).filter((entry) => entry.spaceId === spaceId));
  };
  for (const { space, member, chainHead } of await deps.api.list()) {
    if (member.state !== 'confirmed') continue;
    spaces += 1;
    const head = chainHead ? `${chainHead.seq} ${chainHead.link}` : undefined;
    if (head && last?.heads.get(space.id) === head) {
      heads.set(space.id, head);
      keep(shown, last.shown, space.id);
      keep(held, last.held, space.id);
      keepWritable(space.id);
      continue;
    }
    let view: SpaceViewDto;
    try {
      view = await deps.api.get(space.id);
    } catch (error) {
      // Refused: they have just left it, and it offers nothing.
      if (!isPassing(error)) continue;
      keep(shown, last?.shown, space.id);
      keep(held, last?.held, space.id);
      keepWritable(space.id);
      partial = true;
      continue;
    }
    for (const key of shownCollections(space.id, view, view.groups)) shown.add(key);
    for (const { id } of view.collections) if (holdsCollection(view, view.groups, id)) held.add(`${space.id}:${id}`);
    if (!member.sealedSpaceKey) continue;
    try {
      const found = await writableIn(deps, view);
      writable.push(...found);
      // One that is held back (a key to check, a restored server) may open without a new record.
      const mayWrite = view.collections.filter(({ id }) => canEditCollection(view, view.groups, id));
      if (head && found.length === mayWrite.length) heads.set(space.id, head);
    } catch (error) {
      if (error instanceof SpaceUnreachableError || isPassing(error)) {
        keepWritable(space.id);
        partial = true;
      }
      // Otherwise this space's keys did not open here: it offers nothing, and the others still do.
    }
  }
  return { writable, shown, held, spaces, heads, partial };
}
