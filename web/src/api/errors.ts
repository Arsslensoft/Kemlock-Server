import type { ProblemBody } from './types';

const PROBLEM_PREFIX = 'urn:kemlock:problem:';

/** A non-2xx answer from the server, read from its RFC 9457 problem body. */
export class ApiError extends Error {
  readonly status: number;
  /** The problem type without its `urn:kemlock:problem:` prefix, e.g. `setup-code-wrong`. */
  readonly slug: string;
  readonly detail: string | undefined;
  readonly problem: ProblemBody | undefined;

  constructor(status: number, problem: ProblemBody | undefined, fallback?: string) {
    const slug = problem?.type?.startsWith(PROBLEM_PREFIX)
      ? problem.type.slice(PROBLEM_PREFIX.length)
      : 'unknown';
    super(problem?.title ?? fallback ?? `HTTP ${status}`);
    this.name = 'ApiError';
    this.status = status;
    this.slug = slug;
    this.detail = problem?.detail;
    this.problem = problem;
  }

  /** Seconds to wait after a 429, when the server said. */
  get retryAfter(): number | undefined {
    const value = this.problem?.['retryAfter'];
    return typeof value === 'number' ? value : undefined;
  }

  /** The revision on the server after a 409 `stale-revision`; null when the item isn't there. */
  get currentRevision(): number | null | undefined {
    const value = this.problem?.['currentRevision'];
    return typeof value === 'number' || value === null ? value : undefined;
  }
}

/** The server couldn't be reached at all (offline, wrong address, blocked). */
export class NetworkError extends Error {
  constructor(cause: unknown) {
    super('The server could not be reached');
    this.name = 'NetworkError';
    this.cause = cause;
  }
}

/**
 * The access token ran out on a call whose body works once (a one-shot proof or challenge). The
 * session was renewed and the call was not made again. Not an {@link ApiError}: a screen that takes
 * a 401 for a wrong password must not take this for one.
 */
export class SessionRenewedError extends Error {
  constructor() {
    super('The session was renewed: try again');
    this.name = 'SessionRenewedError';
  }
}

/**
 * Whether a write that failed like this may have been stored all the same: the answer was lost, or
 * the server failed after it could have committed. Only a refusal (4xx) says nothing was written.
 */
export function mayHaveLanded(error: unknown): boolean {
  return !(error instanceof ApiError) || error.status >= 500 || error.status === 408;
}

/** Whether a request that failed may well get through later: the network, the server, or too many requests, not an answer. */
export function isPassing(error: unknown): boolean {
  if (error instanceof ApiError) return error.status >= 500 || error.status === 408 || error.status === 429;
  return error instanceof NetworkError;
}

export function isApiError(error: unknown, slug?: string): error is ApiError {
  return error instanceof ApiError && (slug === undefined || error.slug === slug);
}
