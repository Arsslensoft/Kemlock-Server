import { beforeEach, describe, expect, it, vi } from 'vitest';
import { ApiError, NetworkError } from '@/api/errors';
import type { MemberDto, SpaceSummaryDto, SpaceViewDto } from '@/api/spaces';
import { isPasswordHidden } from '@/features/reports/hidden';
import { loadSpaceAccess } from './access';
import { SpaceUnreachableError, type WritableCollection, writableIn } from './keys';
import type { SpaceDeps } from './model';

vi.mock('./keys', async (original) => ({ ...(await original<typeof import('./keys')>()), writableIn: vi.fn() }));

const ME = 'u1';
const summary = (id: string, state: MemberDto['state'] = 'confirmed') =>
  ({ space: { id }, member: { state, sealedSpaceKey: 'k' } }) as unknown as SpaceSummaryDto;
const grant = (permission: string, collection = 'c1') => ({ collection, grantee: `user:${ME}`, permission });
const view = (id: string, grants: unknown[]) =>
  ({ space: { id }, me: { user: ME, role: 'member', state: 'confirmed' }, grants, groups: [], collections: [{ id: 'c1' }, { id: 'c2' }, { id: 'c3' }] }) as unknown as SpaceViewDto;
const place = (spaceId: string) => ({ spaceId, collectionId: 'c1' }) as WritableCollection;
const busy = () => new ApiError(429, undefined);

function rig(views: Record<string, SpaceViewDto>, list = Object.keys(views).map((id) => summary(id))) {
  const get = vi.fn(async (id: string) => views[id] as SpaceViewDto);
  return { get, deps: { api: { list: async () => list, get } } as unknown as SpaceDeps };
}

beforeEach(() => {
  vi.mocked(writableIn).mockReset().mockImplementation(async (_deps, read) => [place(read.space.id)]);
});

describe('loadSpaceAccess', () => {
  const views = { s1: view('s1', [grant('edit')]), s2: view('s2', [grant('view', 'c2'), grant('view-hide-passwords')]) };

  it('joins the confirmed spaces, and reads nothing of one the person is not a member of yet', async () => {
    const { deps, get } = rig(views, [summary('s1'), summary('s2'), summary('s3', 'invited')]);
    const access = await loadSpaceAccess(deps);
    expect([...access.shown].sort()).toEqual(['s1:', 's1:c1', 's2:', 's2:c2']);
    expect([...access.held].sort()).toEqual(['s1:c1', 's2:c1', 's2:c2']);
    expect(access.writable.map((entry) => entry.spaceId)).toEqual(['s1', 's2']);
    expect(access).toMatchObject({ spaces: 2, partial: false });
    expect(get.mock.calls).toEqual([['s1'], ['s2']]);
    expect(isPasswordHidden({ owner: 'space:s3', collectionId: 'c1' }, access.shown)).toBe(true);
  });

  it.each([['too many requests', busy()], ['a server error', new ApiError(503, undefined)], ['no network', new NetworkError('down')]])(
    'keeps what was known of a space that could not be read: %s',
    async (_name, error) => {
      const { deps, get } = rig(views);
      const last = await loadSpaceAccess(deps);
      get.mockImplementation(async (id) => {
        if (id === 's1') throw error;
        return views.s2;
      });
      expect(await loadSpaceAccess(deps, last)).toEqual({ ...last, partial: true });
    },
  );

  it('keeps where to save when only the chain of the space could not be read', async () => {
    const { deps } = rig(views);
    const last = await loadSpaceAccess(deps);
    vi.mocked(writableIn).mockImplementation(async (_deps, read) => {
      if (read.space.id === 's1') throw new SpaceUnreachableError();
      return [place(read.space.id)];
    });
    expect(await loadSpaceAccess(deps, last)).toEqual({ ...last, partial: true });
  });

  it('shows nothing of a space that could never be read, and says it is to be read again', async () => {
    const { deps, get } = rig({ s1: views.s1 });
    get.mockRejectedValue(busy());
    const access = await loadSpaceAccess(deps);
    expect(access).toEqual({ writable: [], shown: new Set(), held: new Set(), spaces: 1, heads: new Map(), partial: true });
  });

  describe('with the last record of each chain in the list', () => {
    const at = (id: string, seq: number) => ({ ...summary(id), chainHead: { seq, link: `l${seq}` } });
    const again = async (list: SpaceSummaryDto[], written?: (id: string) => WritableCollection[]) => {
      const { deps, get } = rig(views, list);
      if (written) vi.mocked(writableIn).mockImplementation(async (_deps, read) => written(read.space.id));
      const last = await loadSpaceAccess(deps);
      get.mockClear();
      return { deps, get, last };
    };

    it('reads only the space whose chain has another one', async () => {
      const list = [at('s1', 1), at('s2', 1)];
      const { deps, get, last } = await again(list, (id) => (id === 's1' ? [place(id)] : []));
      expect(await loadSpaceAccess(deps, last)).toEqual(last);
      expect(get).not.toHaveBeenCalled();
      list[0] = at('s1', 2);
      expect((await loadSpaceAccess(deps, last)).writable).toEqual([place('s1')]);
      expect(get.mock.calls).toEqual([['s1']]);
    });

    it('reads one again that has no chain, that holds a collection back, or that could not be read', async () => {
      const { deps, get, last } = await again([at('s1', 1), summary('s2')], () => []);
      await loadSpaceAccess(deps, last);
      expect(get.mock.calls).toEqual([['s1'], ['s2']]);
      get.mockRejectedValue(busy());
      const missed = await loadSpaceAccess(deps, last);
      get.mockClear();
      await loadSpaceAccess(deps, missed);
      expect(get.mock.calls).toEqual([['s1'], ['s2']]);
    });

    it('drops what was known of a space the list no longer has', async () => {
      const list = [at('s1', 1), at('s2', 1)];
      const { deps, last } = await again(list, (id) => (id === 's1' ? [place(id)] : []));
      list.shift();
      const access = await loadSpaceAccess(deps, last);
      expect(access).toMatchObject({ writable: [], spaces: 1 });
      expect([...access.held].sort()).toEqual(['s2:c1', 's2:c2']);
    });
  });

  it('forgets a space the person has just left, and offers nothing where the keys do not open', async () => {
    const { deps, get } = rig(views);
    const last = await loadSpaceAccess(deps);
    get.mockImplementation(async (id) => {
      if (id === 's1') throw new ApiError(404, undefined);
      return views.s2;
    });
    vi.mocked(writableIn).mockRejectedValue(new Error('invalid'));
    const access = await loadSpaceAccess(deps, last);
    expect([...access.held].sort()).toEqual(['s2:c1', 's2:c2']);
    expect(access).toMatchObject({ writable: [], partial: false });
  });
});
