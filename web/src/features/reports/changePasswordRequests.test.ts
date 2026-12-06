import { describe, expect, it } from 'vitest';
import type { ChangePasswordRequestDto } from '@/api/spaceReports';
import {
  passwordChangedAfterRequest,
  passwordChangedByEdit,
  requestOn,
  requestsByItemId,
  requestsClearedByDate,
  requestsClearedByEdit,
} from './changePasswordRequests';

const A = '0a0a0a0a-0a0a-4a0a-8a0a-0a0a0a0a0a0a';
const B = '0b0b0b0b-0b0b-4b0b-8b0b-0b0b0b0b0b0b';
const ME = '00000000-0000-4000-8000-00000000000a';

const request = (itemId: string, requestedAt = 1_700_000_000): ChangePasswordRequestDto => ({ itemId, requestedAt, requestedBy: ME });

describe('an edit', () => {
  const requests = [request(A), request(B)];

  it('that changes the password clears the request on its item, and only that one', () => {
    expect(requestsClearedByEdit({ requests, itemId: A, before: { password: 'old' }, after: { password: 'new' } })).toEqual([request(A)]);
  });

  it('that changes another field leaves the request', () => {
    expect(requestsClearedByEdit({ requests, itemId: A, before: { password: 'same' }, after: { password: 'same' } })).toEqual([]);
  });

  it('that adds or removes the password counts as a change; a missing password and an empty one are the same', () => {
    expect(passwordChangedByEdit({ password: '' }, { password: 'x' })).toBe(true);
    expect(passwordChangedByEdit({ password: 'x' }, { password: '' })).toBe(true);
    expect(passwordChangedByEdit({}, { password: 'x' })).toBe(true);
    expect(passwordChangedByEdit({ password: 'x' }, {})).toBe(true);
    expect(passwordChangedByEdit({}, { password: '' })).toBe(false);
    expect(passwordChangedByEdit({ password: '' }, {})).toBe(false);
    expect(passwordChangedByEdit({ password: 3 }, { password: '' })).toBe(false);
  });

  it('of an item that is new changes nothing', () => {
    expect(passwordChangedByEdit(undefined, { password: 'x' })).toBe(false);
    expect(passwordChangedByEdit(null, { password: 'x' })).toBe(false);
    expect(requestsClearedByEdit({ requests, itemId: A, before: undefined, after: { password: 'x' } })).toEqual([]);
  });

  it('of an item with no request clears nothing', () => {
    expect(requestsClearedByEdit({ requests: [request(B)], itemId: A, before: { password: 'a' }, after: { password: 'b' } })).toEqual([]);
  });

  it('finds the request by item id without regard to case', () => {
    expect(requestsClearedByEdit({ requests: [request(A.toUpperCase())], itemId: A, before: { password: 'a' }, after: { password: 'b' } })).toHaveLength(1);
  });
});

describe('the fallback rule', () => {
  it('clears when passwordChangedAt, in ms, is after requestedAt, in seconds times 1000', () => {
    const r = request(A, 1_700_000_000);
    expect(passwordChangedAfterRequest(r, { passwordChangedAt: 1_700_000_000_001 })).toBe(true);
    expect(passwordChangedAfterRequest(r, { passwordChangedAt: 1_700_000_000_000 })).toBe(false);
    expect(passwordChangedAfterRequest(r, { passwordChangedAt: 1_699_999_999_999 })).toBe(false);
    // The seconds are not compared with milliseconds: a time in seconds is far before the request.
    expect(passwordChangedAfterRequest(r, { passwordChangedAt: 1_700_000_100 })).toBe(false);
  });

  it('never clears a login with no passwordChangedAt', () => {
    expect(passwordChangedAfterRequest(request(A), { passwordChangedAt: null })).toBe(false);
  });

  it('over a space\'s logins gives the requests whose login changed its password since, and leaves the others', () => {
    const requests = [request(A, 1_700_000_000), request(B, 1_700_000_000), request('0c0c0c0c-0c0c-4c0c-8c0c-0c0c0c0c0c0c')];
    const logins = [
      { id: A, passwordChangedAt: 1_700_000_500_000 },
      { id: B, passwordChangedAt: 1_600_000_000_000 },
    ];
    expect(requestsClearedByDate(requests, logins)).toEqual([request(A, 1_700_000_000)]);
  });

  it('leaves a request whose login this client does not hold', () => {
    expect(requestsClearedByDate([request(A)], [])).toEqual([]);
  });
});

describe('the banner', () => {
  it('has the request of each item that has one, by lower-case item id', () => {
    const map = requestsByItemId([request(A.toUpperCase()), request(B)]);
    expect([...map.keys()].sort()).toEqual([A, B]);
    expect(map.get(A)?.requestedBy).toBe(ME);
  });

  it('has none when there are no requests', () => {
    expect(requestsByItemId([]).size).toBe(0);
    expect(requestOn([], A)).toBeUndefined();
    expect(requestOn([request(B)], A)).toBeUndefined();
    expect(requestOn([request(B)], B.toUpperCase())).toEqual(request(B));
  });
});
