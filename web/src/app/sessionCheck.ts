// A session the server has ended (signed out from another device, a password changed elsewhere) is
// found even where the page asks nothing of its own: at the next focus, and within a minute. The
// call's refusal is what ends it (api/client.ts, `onSessionEnded`).

export const SESSION_CHECK_MS = 60_000;

export function startSessionCheck(deps: {
  /** Whether there is something on screen that the end of the session should take away. */
  open(): boolean;
  /** Any authenticated call. */
  ping(): Promise<unknown>;
}): () => void {
  const check = () => {
    // Offline or a server error says nothing about the session.
    if (deps.open()) void deps.ping().catch(() => undefined);
  };
  const shown = () => {
    if (document.visibilityState === 'visible') check();
  };
  const timer = window.setInterval(check, SESSION_CHECK_MS);
  window.addEventListener('focus', check);
  document.addEventListener('visibilitychange', shown);
  return () => {
    window.clearInterval(timer);
    window.removeEventListener('focus', check);
    document.removeEventListener('visibilitychange', shown);
  };
}
