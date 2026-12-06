// Reads and edits the report settings of a space (docs/security-reports.md of kemlock-core, section
// 13.4): the sealed blob of `GET` and `PUT /spaces/{id}/report-meta`, opened by the crypto worker with
// the space key, changed by the caller's function, sealed again and written back under optimistic
// concurrency.
//
// Two managers may edit at once. A `PUT` names the revision it replaces, so the server refuses the
// later one (`stale-revision`); `editSpaceReportMeta` then reads the blob again, applies the same
// change to what it finds and writes again, 4 attempts in all, so neither change is lost. The change
// is a function of the settings as they stand (`(meta) => withSite(meta, ...)`), never a finished list.
import { MAX_REPORT_META_BYTES, type PutReportMetaResult, type ReportMetaDto, type SpaceReportsApi } from '@/api/spaceReports';
import type { SpaceCrypto } from '@/spaces/crypto';
import { decodeB64, encodeB64 } from '@/lib/b64url';
import { type SpaceReportMeta, emptyMeta, metaToText, parseMeta, sameMeta } from './spaceReportMeta';

export interface SpaceReportStoreDeps {
  api: Pick<SpaceReportsApi, 'getReportMeta' | 'putReportMeta'>;
  crypto: Pick<SpaceCrypto, 'sealSpaceReport' | 'openSpaceReport'>;
  /** Makes sure the worker holds the space's keys (opens them from the server); left out, it is taken as done. */
  ensureKeys?: (space: string) => Promise<void>;
}

/** The report settings of a space as they stand on the server. */
export interface SpaceReportMetaRead {
  meta: SpaceReportMeta;
  /** The server's revision: 0 for none. */
  revision: number;
  /** The space key version the blob is sealed under; null for none. */
  keyVersion: number | null;
}

/** The number of times `editSpaceReportMeta` reads, applies and writes before it gives up. */
export const DEFAULT_ATTEMPTS = 4;

/** The server's answer is not one a server gives: data with no key version, or a key version with no data. Nothing is written over it. */
export class SpaceReportDataInconsistent extends Error {
  constructor() {
    super('the space report data has a sealed blob or a key version, but not both');
    this.name = 'SpaceReportDataInconsistent';
  }
}

async function open(deps: SpaceReportStoreDeps, space: string, stored: ReportMetaDto): Promise<SpaceReportMetaRead> {
  // A space with none reads as neither; one of the two without the other is not that, and is not
  // taken for it, or the next save would write over what the server holds.
  if ((stored.sealed === null) !== (stored.keyVersion === null)) throw new SpaceReportDataInconsistent();
  if (stored.sealed === null || stored.keyVersion === null) return { meta: emptyMeta(), revision: stored.revision, keyVersion: null };
  const text = await deps.crypto.openSpaceReport({ spaceId: space, keyVersion: stored.keyVersion, sealed: decodeB64(stored.sealed) });
  return { meta: parseMeta(text), revision: stored.revision, keyVersion: stored.keyVersion };
}

/**
 * Reads and opens the report settings of `space`. A space that has none gives an empty meta at revision
 * 0. A blob that doesn't open (the worker's error) or isn't of this version's format
 * (`SpaceReportFormatError`) throws, and nothing is written over it.
 */
export async function readSpaceReportMeta(deps: SpaceReportStoreDeps, space: string): Promise<SpaceReportMetaRead> {
  await deps.ensureKeys?.(space);
  return open(deps, space, await deps.api.getReportMeta(space));
}

/** How `editSpaceReportMeta` ended, apart from throwing. */
export type SpaceReportMetaOutcome =
  /** The change was written, and the server's revision is now `revision`. */
  | { kind: 'written'; meta: SpaceReportMeta; revision: number }
  /** The change left the settings as they were, so nothing was written. */
  | { kind: 'unchanged'; meta: SpaceReportMeta }
  /** The space key was replaced (`currentKeyVersion`, when the server said): fetch the space's keys and try later. */
  | { kind: 'keys-moved'; currentKeyVersion: number | null }
  /** The space waits for new keys (423): nothing is written until they are replaced. */
  | { kind: 'keys-pending' }
  /** Every attempt lost the race with another writer. */
  | { kind: 'contended' };

/**
 * Changes the report settings of `space` by `change`, a function of the settings as they stand: reads and
 * opens them, applies `change`, seals the result under the space key of `keyVersion` (the space's current
 * version) and writes it, naming the revision it read. On `stale-revision` it reads again, applies `change`
 * to what it finds and tries again, up to `attempts` times.
 *
 * When `change` returns the settings unchanged nothing is written, unless `rewrite` is set and the blob is
 * sealed under another key version than `keyVersion`: a client uses that after a key replacement to seal the
 * blob again under the new key (`resealSpaceReportMeta`). Nothing stored is nothing to seal again. Only an Owner or Admin may write: a
 * member without the right gets the server's 403 as an `ApiError`.
 */
export async function editSpaceReportMeta(
  deps: SpaceReportStoreDeps,
  input: {
    space: string;
    keyVersion: number;
    change: (current: SpaceReportMeta) => SpaceReportMeta;
    rewrite?: boolean;
    attempts?: number;
  },
): Promise<SpaceReportMetaOutcome> {
  const { space, keyVersion, change, rewrite = false, attempts = DEFAULT_ATTEMPTS } = input;
  await deps.ensureKeys?.(space);
  for (let attempt = 0; attempt < attempts; attempt += 1) {
    const read = await open(deps, space, await deps.api.getReportMeta(space));
    const next = change(read.meta);
    const resealing = rewrite && read.keyVersion !== null && read.keyVersion !== keyVersion;
    if (!resealing && sameMeta(next, read.meta)) return { kind: 'unchanged', meta: read.meta };
    const sealed = await deps.crypto.sealSpaceReport({ spaceId: space, keyVersion, text: metaToText(next) });
    if (sealed.length > MAX_REPORT_META_BYTES) throw new RangeError('sealed report data is at most 64 KiB');
    const result: PutReportMetaResult = await deps.api.putReportMeta(space, {
      sealed: encodeB64(sealed),
      keyVersion,
      expectedRevision: read.revision,
    });
    switch (result.kind) {
      case 'stored':
        return { kind: 'written', meta: next, revision: result.meta.revision };
      case 'stale-revision':
        continue;
      case 'stale-key-version':
        return { kind: 'keys-moved', currentKeyVersion: result.currentKeyVersion };
      case 'keys-pending':
        return { kind: 'keys-pending' };
    }
  }
  return { kind: 'contended' };
}

/**
 * After the space key was replaced (the blob is under the old version, which the worker still holds while the
 * replacement runs): reads the blob, opens it with the old key, seals it again under `keyVersion` and writes it
 * over the revision it read, four attempts in all. Nothing stored, or already under `keyVersion`, writes nothing.
 * Only an Owner or Admin may write; for anyone else the 403 is thrown.
 */
export function resealSpaceReportMeta(deps: SpaceReportStoreDeps, input: { space: string; keyVersion: number }): Promise<SpaceReportMetaOutcome> {
  return editSpaceReportMeta(deps, { ...input, change: (current) => current, rewrite: true });
}
