// The space report routes (docs/security-reports.md, "Space reports"; crates/kemlock-api-kem
// `change_password.rs` and `report_meta.rs`). All under `/kem/v1/spaces/{id}`: ids are UUIDs, times are
// Unix seconds, binary values are unpadded base64url. Every one needs a signed-in account.
//
//   POST   .../items/{item}/change-password-request   ask the editors of an item to change its password
//   DELETE .../items/{item}/change-password-request   clear the request (204 whether or not one stood)
//   GET    .../change-password-requests               the open requests, oldest first
//   GET    .../report-meta                            the space's sealed report data
//   PUT    .../report-meta                            replace it, under optimistic concurrency
import type { Api } from './client';
import { ApiError } from './errors';

/** A change-password request: the server's row, and nothing else. */
export interface ChangePasswordRequestDto {
  itemId: string;
  /** Unix seconds, the server's clock. */
  requestedAt: number;
  /** The member who asked. */
  requestedBy: string;
}

/** A space's sealed report data. A space with none reads as revision 0 with the other three null. */
export interface ReportMetaDto {
  sealed: string | null;
  keyVersion: number | null;
  revision: number;
  updatedAt: number | null;
}

/** The sealed blob is at most 64 KiB (the server refuses more with a 400). */
export const MAX_REPORT_META_BYTES = 64 * 1024;

/**
 * How a `PUT` of the report data ended, apart from an error. The three refusals that are about the
 * data, not the caller, are results: the caller reads again, fetches the keys, or waits.
 */
export type PutReportMetaResult =
  | { kind: 'stored'; meta: ReportMetaDto }
  /** Another manager wrote first: `currentRevision` is the server's now. */
  | { kind: 'stale-revision'; currentRevision: number | null }
  /** The space key was replaced: `currentKeyVersion` is the version to seal under. */
  | { kind: 'stale-key-version'; currentKeyVersion: number | null }
  /** The space waits for new keys (423); nothing is written until they are replaced. */
  | { kind: 'keys-pending' };

/**
 * A replica of a replicated space answers the report routes with `409 home-only`: the report data and the
 * requests are kept at the space's home server, and the writes are the home's.
 */
export function isHomeOnly(error: unknown): boolean {
  return error instanceof ApiError && error.status === 409 && error.slug === 'home-only';
}

type Http = Pick<Api, 'request' | 'send'>;

const base = (space: string) => `/kem/v1/spaces/${space}`;

function numberOrNull(value: unknown): number | null {
  return typeof value === 'number' ? value : null;
}

export function createSpaceReportsApi(http: Http) {
  return {
    /** The open requests of the space that this member can see (an Owner or Admin sees all), oldest first. */
    requests: async (space: string): Promise<ChangePasswordRequestDto[]> =>
      (await http.request<{ requests: ChangePasswordRequestDto[] }>({ method: 'GET', path: `${base(space)}/change-password-requests` }))
        .requests,
    /** Asks the editors of `item` to change its password; a second ask keeps the first request. */
    ask: (space: string, item: string) =>
      http.request<ChangePasswordRequestDto>({ method: 'POST', path: `${base(space)}/items/${item}/change-password-request` }),
    /** Clears the request on `item`; a 204 whether or not one stood. */
    clear: (space: string, item: string) =>
      http.send({ method: 'DELETE', path: `${base(space)}/items/${item}/change-password-request` }),
    getReportMeta: (space: string) => http.request<ReportMetaDto>({ method: 'GET', path: `${base(space)}/report-meta` }),
    /**
     * Writes the sealed report data over the revision the caller read (`expectedRevision`, 0 for none).
     * A stale revision, a stale key version and a space waiting for keys come back as results; a 403 (not
     * an Owner or Admin), 409 `home-only` and the rest are thrown as `ApiError`.
     */
    putReportMeta: async (
      space: string,
      body: { sealed: string; keyVersion: number; expectedRevision: number },
    ): Promise<PutReportMetaResult> => {
      try {
        return { kind: 'stored', meta: await http.request<ReportMetaDto>({ method: 'PUT', path: `${base(space)}/report-meta`, body }) };
      } catch (error) {
        if (error instanceof ApiError) {
          if (error.status === 409 && error.slug === 'stale-revision') {
            return { kind: 'stale-revision', currentRevision: numberOrNull(error.problem?.['currentRevision']) };
          }
          if (error.status === 409 && error.slug === 'stale-key-version') {
            return { kind: 'stale-key-version', currentKeyVersion: numberOrNull(error.problem?.['currentKeyVersion']) };
          }
          if (error.status === 423) return { kind: 'keys-pending' };
        }
        throw error;
      }
    },
  };
}

export type SpaceReportsApi = ReturnType<typeof createSpaceReportsApi>;
