import { describe, expect, it, vi } from 'vitest';
import { ApiError } from '@/api/errors';
import type { ChangePasswordRequestDto } from '@/api/spaceReports';
import { vaultItem } from '@/test/tools-fixtures';
import { clearAfterEdit, clearByDate, clearOne, clearRequests, loginsForDateRule } from './spaceRequests';

const SPACE = '11111111-1111-4111-8111-111111111111';
const A = '0a0a0a0a-0a0a-4a0a-8a0a-0a0a0a0a0a0a';
const B = '0b0b0b0b-0b0b-4b0b-8b0b-0b0b0b0b0b0b';
const ME = '00000000-0000-4000-8000-00000000000a';
const request = (itemId: string, requestedAt = 1_700_000_000): ChangePasswordRequestDto => ({ itemId, requestedAt, requestedBy: ME });
const forbidden = () => new ApiError(403, { type: 'urn:kemlock:problem:forbidden', title: 'forbidden', status: 403 });

function fakeApi(requests: ChangePasswordRequestDto[], clear: (item: string) => Promise<void> = async () => undefined) {
  return {
    requests: vi.fn(async () => requests),
    clear: vi.fn(async (_space: string, item: string) => clear(item)),
  };
}

describe('clearing requests', () => {
  it('sends a DELETE for each request and says which were cleared', async () => {
    const api = fakeApi([]);
    expect(await clearRequests(api, SPACE, [request(A), request(B)])).toEqual([request(A), request(B)]);
    expect(api.clear.mock.calls).toEqual([
      [SPACE, A],
      [SPACE, B],
    ]);
  });

  it('leaves a request it may not clear (403) or cannot reach, and goes on to the next', async () => {
    const api = fakeApi([], async (item) => {
      if (item === A) throw forbidden();
      if (item === B) throw new Error('offline');
    });
    expect(await clearRequests(api, SPACE, [request(A), request(B), request('0c0c0c0c-0c0c-4c0c-8c0c-0c0c0c0c0c0c')])).toEqual([
      request('0c0c0c0c-0c0c-4c0c-8c0c-0c0c0c0c0c0c'),
    ]);
    expect(api.clear).toHaveBeenCalledTimes(3);
  });
});

describe('saving a login', () => {
  it('with a new password clears the request on its item, and only that one', async () => {
    const api = fakeApi([request(A), request(B)]);
    const cleared = await clearAfterEdit(api, { space: SPACE, itemId: A, before: { password: 'old' }, after: { password: 'new' } });
    expect(cleared).toEqual([request(A)]);
    expect(api.clear.mock.calls).toEqual([[SPACE, A]]);
  });

  it('reads no list and sends nothing when the password is the same, or the item is new', async () => {
    const api = fakeApi([request(A)]);
    expect(await clearAfterEdit(api, { space: SPACE, itemId: A, before: { password: 'x' }, after: { password: 'x' } })).toEqual([]);
    expect(await clearAfterEdit(api, { space: SPACE, itemId: A, before: undefined, after: { password: 'x' } })).toEqual([]);
    expect(api.requests).not.toHaveBeenCalled();
    expect(api.clear).not.toHaveBeenCalled();
  });

  it('sends nothing for an item with no request, and nothing when the list cannot be read', async () => {
    const none = fakeApi([request(B)]);
    await clearAfterEdit(none, { space: SPACE, itemId: A, before: { password: 'a' }, after: { password: 'b' } });
    expect(none.clear).not.toHaveBeenCalled();

    const down = fakeApi([]);
    down.requests.mockRejectedValue(new Error('offline'));
    expect(await clearAfterEdit(down, { space: SPACE, itemId: A, before: { password: 'a' }, after: { password: 'b' } })).toEqual([]);
    expect(down.clear).not.toHaveBeenCalled();
  });

  it('leaves the request when the DELETE is refused', async () => {
    const api = fakeApi([request(A)], async () => {
      throw forbidden();
    });
    expect(await clearAfterEdit(api, { space: SPACE, itemId: A, before: { password: 'a' }, after: { password: 'b' } })).toEqual([]);
  });
});

describe('the date fallback', () => {
  const logins = [
    { id: A, passwordChangedAt: 1_700_000_500_000 },
    { id: B, passwordChangedAt: null },
  ];

  it('clears the requests whose login changed its password after them, and no other', async () => {
    const api = fakeApi([]);
    const cleared = await clearByDate(api, { space: SPACE, requests: [request(A), request(B)], logins, tried: new Set() });
    expect(cleared).toEqual([request(A)]);
    expect(api.clear.mock.calls).toEqual([[SPACE, A]]);
  });

  it('sends each request once, so a refusal is not asked again at every refresh', async () => {
    const api = fakeApi([], async () => {
      throw forbidden();
    });
    const tried = new Set<string>();
    await clearByDate(api, { space: SPACE, requests: [request(A)], logins, tried });
    await clearByDate(api, { space: SPACE, requests: [request(A)], logins, tried });
    expect(api.clear).toHaveBeenCalledTimes(1);
    // A new request on the same item (a later ask) is a request of its own.
    await clearByDate(api, { space: SPACE, requests: [request(A, 1_700_000_100)], logins, tried });
    expect(api.clear).toHaveBeenCalledTimes(2);
  });
});

describe('how a DELETE ends', () => {
  const tooMany = () => new ApiError(429, { type: 'urn:kemlock:problem:rate-limited', title: 'slow down', status: 429 });

  it('is cleared, forbidden for a 403, and failed for anything else', async () => {
    expect(await clearOne(fakeApi([]), SPACE, request(A))).toBe('cleared');
    expect(await clearOne(fakeApi([], async () => { throw forbidden(); }), SPACE, request(A))).toBe('forbidden');
    expect(await clearOne(fakeApi([], async () => { throw tooMany(); }), SPACE, request(A))).toBe('failed');
    expect(await clearOne(fakeApi([], async () => { throw new Error('offline'); }), SPACE, request(A))).toBe('failed');
  });

  it('is tried again at the next refresh by the date rule after a network failure or a 429, until it gets through', async () => {
    const logins = [{ id: A, passwordChangedAt: 1_700_000_500_000 }];
    const tried = new Set<string>();
    let failures: Array<() => Error> = [() => new Error('offline'), tooMany];
    const api = fakeApi([], async () => {
      const next = failures.shift();
      if (next) throw next();
    });
    expect(await clearByDate(api, { space: SPACE, requests: [request(A)], logins, tried })).toEqual([]);
    expect(await clearByDate(api, { space: SPACE, requests: [request(A)], logins, tried })).toEqual([]);
    expect(await clearByDate(api, { space: SPACE, requests: [request(A)], logins, tried })).toEqual([request(A)]);
    expect(api.clear).toHaveBeenCalledTimes(3);
    // Once cleared it is not sent again.
    failures = [];
    await clearByDate(api, { space: SPACE, requests: [request(A)], logins, tried });
    expect(api.clear).toHaveBeenCalledTimes(3);
  });

  it('is not sent again while a first send is still going', async () => {
    const logins = [{ id: A, passwordChangedAt: 1_700_000_500_000 }];
    const tried = new Set<string>();
    let release: () => void = () => undefined;
    const api = fakeApi([], () => new Promise<void>((resolve) => { release = resolve; }));
    const first = clearByDate(api, { space: SPACE, requests: [request(A)], logins, tried });
    await clearByDate(api, { space: SPACE, requests: [request(A)], logins, tried });
    expect(api.clear).toHaveBeenCalledTimes(1);
    release();
    await first;
  });
});

describe('the logins the date rule looks at', () => {
  const owner = `space:${SPACE}`;
  const login = (id: string, collectionId: string | undefined, over: Record<string, unknown> = {}) => ({
    ...vaultItem('login', { name: id, passwordChangedAt: 1_700_000_500_000, ...over }, { id, owner }),
    ...(collectionId === undefined ? {} : { collectionId }),
  });

  it('are those of a collection the person may edit, and no viewer\'s', () => {
    const items = [login('e', 'edit'), login('v', 'view'), login('none', undefined)];
    const found = loginsForDateRule(items, SPACE, (collection) => collection === 'edit');
    expect(found).toEqual([{ id: 'e', passwordChangedAt: 1_700_000_500_000 }]);
  });

  it('are those of this space and logins only', () => {
    const other = vaultItem('login', { name: 'x' }, { id: 'o', owner: 'space:other' });
    const note = vaultItem('note', { name: 'n' }, { id: 'n', owner });
    const found = loginsForDateRule([{ ...other, collectionId: 'edit' }, { ...note, collectionId: 'edit' }, login('l', 'edit')], SPACE, () => true);
    expect(found.map((l) => l.id)).toEqual(['l']);
  });

  it('carry no time for a login with no passwordChangedAt', () => {
    const found = loginsForDateRule([login('l', 'edit', { passwordChangedAt: undefined })], SPACE, () => true);
    expect(found).toEqual([{ id: 'l', passwordChangedAt: null }]);
  });
});

