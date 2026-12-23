import { beforeEach, describe, expect, it } from 'vitest';
import { forgetInviteToken, heldInviteToken, takeInviteToken } from './token';

beforeEach(() => {
  forgetInviteToken();
  window.history.replaceState(null, '', '/');
});

describe('the token of an invitation link', () => {
  it('is taken out of the address and its history entry, and held', () => {
    window.history.replaceState(null, '', '/invite?token=abc_123#frag');
    takeInviteToken();
    expect(heldInviteToken()).toBe('abc_123');
    expect(window.location.pathname).toBe('/invite');
    expect(window.location.search).toBe('');
    expect(window.location.hash).toBe('');
    // Looking again at the clean address keeps what is held.
    takeInviteToken();
    expect(heldInviteToken()).toBe('abc_123');
    forgetInviteToken();
    expect(heldInviteToken()).toBeUndefined();
  });

  it('leaves the token of another page alone', () => {
    window.history.replaceState(null, '', '/confirm-email?token=abc');
    takeInviteToken();
    expect(heldInviteToken()).toBeUndefined();
    expect(window.location.search).toBe('?token=abc');
  });
});
