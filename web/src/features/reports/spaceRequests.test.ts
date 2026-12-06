import { describe, expect, it, vi } from 'vitest';
import { ApiError } from '@/api/errors';
import type { ChangePasswordRequestDto } from '@/api/spaceReports';
import { clearAfterEdit, clearByDate, clearRequests } from './spaceRequests';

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
