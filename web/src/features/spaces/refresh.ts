import type { QueryClient } from '@tanstack/react-query';

/** The query key of the space list; one space is ['spaces', id]. */
export const spacesKey = ['spaces'] as const;

/** The collections a new item may be saved to. */
export const writableCollectionsKey = ['writable-collections'] as const;

/**
 * Reads the spaces again after a change to one (every ['spaces', id] is under `spacesKey`), and
 * the writable collections too, so New item's "Where" doesn't offer what is gone.
 *
 * A read under way began before the change. With nothing on the page showing it, invalidating leaves it running, and its
 * old answer would then count as fresh: it is dropped first.
 */
export async function refreshSpaces(client: QueryClient): Promise<void> {
  await Promise.all([
    client.cancelQueries({ queryKey: spacesKey }),
    client.cancelQueries({ queryKey: writableCollectionsKey }),
  ]);
  await Promise.all([
    client.invalidateQueries({ queryKey: spacesKey }),
    client.invalidateQueries({ queryKey: writableCollectionsKey }),
  ]);
}
