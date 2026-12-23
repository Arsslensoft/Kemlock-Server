// The token of an invitation link (`/invite?token=…`), taken out of the address before the app
// starts, so it stays out of the address bar, the tab's history and every address made from this
// one later (a lock's `next`, say). It is held in this module's memory only: a reload forgets it.
let held: string | undefined;

type Page = Pick<Window, 'location' | 'history'>;

export function takeInviteToken(page: Page = window): void {
  const { pathname, search, hash } = page.location;
  if (pathname !== '/invite' && pathname !== '/invite/') return;
  held = new URLSearchParams(search).get('token') || held;
  if (!search && !hash) return;
  try {
    page.history.replaceState(page.history.state, '', '/invite');
  } catch {
    // A frame or an old browser that refuses: the address keeps what it had.
  }
}

export function heldInviteToken(): string | undefined {
  return held;
}

/** The account it was for is made: the token is spent. */
export function forgetInviteToken(): void {
  held = undefined;
}
