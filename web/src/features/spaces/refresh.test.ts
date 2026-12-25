import { QueryClient } from '@tanstack/react-query';
import { describe, expect, it } from 'vitest';
import { refreshSpaces, spacesKey, spaceAccessKey } from './refresh';

describe('refreshSpaces', () => {
  it('stales the space list, one space, and what may be done in every space', async () => {
    const client = new QueryClient();
    client.setQueryData(spacesKey, []);
    client.setQueryData(['spaces', 's1'], {});
    client.setQueryData(spaceAccessKey, []);
    client.setQueryData(['vault'], []);
    await refreshSpaces(client);
    expect(client.getQueryState(spacesKey)?.isInvalidated).toBe(true);
    expect(client.getQueryState(['spaces', 's1'])?.isInvalidated).toBe(true);
    expect(client.getQueryState(spaceAccessKey)?.isInvalidated).toBe(true);
    expect(client.getQueryState(['vault'])?.isInvalidated).toBe(false);
  });

  it('drops a read that began before the change, so its old answer does not count as fresh', async () => {
    const client = new QueryClient();
    let answer: (spaces: string[]) => void = () => undefined;
    const early = client
      .fetchQuery({
        queryKey: spaceAccessKey,
        queryFn: () => new Promise<string[]>((resolve) => (answer = resolve)),
      })
      .catch(() => undefined);
    await refreshSpaces(client);
    answer(['without the new space']);
    await early;
    const read = await client.fetchQuery({
      queryKey: spaceAccessKey,
      queryFn: () => Promise.resolve(['with the new space']),
      staleTime: 60_000,
    });
    expect(read).toEqual(['with the new space']);
  });
});
