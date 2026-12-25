import { ApiError, NetworkError } from '@/api/errors';

const RETRIES = 2;
/** The longest wait after "too many requests" that a page still waits out by itself. */
const LONGEST_WAIT_S = 60;

const pause = (error: unknown) =>
  error instanceof ApiError && error.status === 429 ? error.retryAfter : undefined;

/**
 * A 4xx is an answer. Only the network, a 5xx and a short pause are worth another try: a page read
 * again because of someone else's change would show what was there before until something else happens.
 */
export const worthAnotherTry = (count: number, error: unknown): boolean =>
  count < RETRIES &&
  (error instanceof NetworkError ||
    (error instanceof ApiError && error.status >= 500) ||
    (pause(error) ?? Infinity) <= LONGEST_WAIT_S);

/** In milliseconds: as long as the server said, else a second, then two. */
export const beforeAnotherTry = (count: number, error: unknown): number =>
  1000 * (pause(error) ?? 2 ** count);
