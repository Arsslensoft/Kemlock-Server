import { describe, expect, it, vi } from 'vitest';
import type { PutReportMetaResult, ReportMetaDto } from '@/api/spaceReports';
import { ApiError } from '@/api/errors';
import { decodeB64, encodeB64 } from '@/lib/b64url';
import { fakeSpaceCrypto } from '@/test/fake-space-crypto';
import { SPACE_REPORT_FORMAT, SpaceReportFormatError, makeMeta, metaToText, parseMeta, withSite, withoutSite } from './spaceReportMeta';
import {
  type SpaceReportStoreDeps,
  DEFAULT_ATTEMPTS,
  SpaceReportDataInconsistent,
  editSpaceReportMeta,
  readSpaceReportMeta,
  readSpaceReportState,
  resealSpaceReportMeta,
  resetSpaceReportMeta,
} from './spaceReportStore';

const SPACE = '11111111-1111-4111-8111-111111111111';

/** A server that holds one blob, as the routes keep it, and the real fake crypto in front of it. */
function server(start?: { meta: ReturnType<typeof makeMeta>; keyVersion: number }) {
  const crypto = fakeSpaceCrypto();
  let stored: { sealed: Uint8Array; keyVersion: number; revision: number } | undefined;
  let currentKeyVersion = start?.keyVersion ?? 1;
  const puts: Array<{ expectedRevision: number; keyVersion: number }> = [];
  const gets = { count: 0 };
  let beforePut: (() => Promise<void>) | undefined;
  let answer: PutReportMetaResult | undefined;

  const seal = (text: string, keyVersion: number) => crypto.sealSpaceReport({ spaceId: SPACE, keyVersion, text });
  const api: SpaceReportStoreDeps['api'] = {
    getReportMeta: async (): Promise<ReportMetaDto> => {
      gets.count += 1;
      return stored
        ? { sealed: encodeB64(stored.sealed), keyVersion: stored.keyVersion, revision: stored.revision, updatedAt: 1 }
        : { sealed: null, keyVersion: null, revision: 0, updatedAt: null };
    },
    putReportMeta: async (_space, body) => {
      puts.push({ expectedRevision: body.expectedRevision, keyVersion: body.keyVersion });
      await beforePut?.();
      beforePut = undefined;
      if (answer) return answer;
      if (body.keyVersion !== currentKeyVersion) return { kind: 'stale-key-version', currentKeyVersion };
      if (body.expectedRevision !== (stored?.revision ?? 0)) return { kind: 'stale-revision', currentRevision: stored?.revision ?? 0 };
      stored = { sealed: decodeB64(body.sealed), keyVersion: body.keyVersion, revision: (stored?.revision ?? 0) + 1 };
      return { kind: 'stored', meta: { sealed: body.sealed, keyVersion: body.keyVersion, revision: stored.revision, updatedAt: 2 } };
    },
  };
  const deps: SpaceReportStoreDeps = { api, crypto };
  const write = async (meta: ReturnType<typeof makeMeta>, keyVersion = currentKeyVersion) => {
    stored = { sealed: await seal(metaToText(meta), keyVersion), keyVersion, revision: (stored?.revision ?? 0) + 1 };
  };
  const writeText = async (text: string, keyVersion = currentKeyVersion) => {
    stored = { sealed: await seal(text, keyVersion), keyVersion, revision: (stored?.revision ?? 0) + 1 };
  };
  return {
    deps,
    puts,
    gets,
    crypto,
    write,
    writeText,
    current: async () => (stored ? parseMeta(await crypto.openSpaceReport({ spaceId: SPACE, keyVersion: stored.keyVersion, sealed: stored.sealed })) : undefined),
    revision: () => stored?.revision ?? 0,
    sealedKeyVersion: () => stored?.keyVersion,
    setKeyVersion: (version: number) => {
      currentKeyVersion = version;
    },
    before: (fn: () => Promise<void>) => {
      beforePut = fn;
    },
    answer: (result: PutReportMetaResult) => {
      answer = result;
    },
  };
}

const mark = (domain: string) => (meta: ReturnType<typeof makeMeta>) => withSite(meta, domain, 1000);

describe('reading', () => {
  it('reads a space with no settings as an empty meta at revision 0', async () => {
    const { deps } = server();
    expect(await readSpaceReportMeta(deps, SPACE)).toEqual({ meta: makeMeta(), revision: 0, keyVersion: null });
  });

  it('opens the settings with the key version the server names', async () => {
    const s = server();
    s.setKeyVersion(3);
    await s.write(makeMeta({ criticalSites: ['bank.example'], changedAt: 5 }), 3);
    const read = await readSpaceReportMeta(s.deps, SPACE);
    expect(read.meta.criticalSites).toEqual(['bank.example']);
    expect(read).toMatchObject({ revision: 1, keyVersion: 3 });
  });

  it('asks for the keys first, when it is told how', async () => {
    const ensureKeys = vi.fn(async () => undefined);
    const s = server();
    await readSpaceReportMeta({ ...s.deps, ensureKeys }, SPACE);
    expect(ensureKeys).toHaveBeenCalledWith(SPACE);
  });

  it('throws for a blob that does not open, and for one of another format', async () => {
    const s = server();
    await s.write(makeMeta({ criticalSites: ['a.example'] }), 2);
    await expect(readSpaceReportMeta({ ...s.deps, crypto: { ...s.crypto, openSpaceReport: async () => { throw new Error('corrupted'); } } }, SPACE)).rejects.toThrow('corrupted');
    await s.writeText('{"format":"kemlock-space-report-v2","criticalSites":[]}');
    await expect(readSpaceReportMeta(s.deps, SPACE)).rejects.toBeInstanceOf(SpaceReportFormatError);
  });
});

describe('data that is half there', () => {
  /** The server answers `stored` as it is, and the puts it gets are counted. */
  function halfServer(stored: ReportMetaDto) {
    const s = server();
    const puts: unknown[] = [];
    const deps: SpaceReportStoreDeps = {
      ...s.deps,
      api: {
        getReportMeta: async () => stored,
        putReportMeta: async (_space, body) => {
          puts.push(body);
          return { kind: 'stored', meta: stored };
        },
      },
    };
    return { deps, puts };
  }

  it.each([
    ['a blob and no key version', { sealed: 'c2VhbGVk', keyVersion: null, revision: 3, updatedAt: 1 }],
    ['a key version and no blob', { sealed: null, keyVersion: 2, revision: 3, updatedAt: 1 }],
  ] as const)('is an error, not an empty list: %s', async (_name, stored) => {
    const { deps, puts } = halfServer(stored);
    await expect(readSpaceReportMeta(deps, SPACE)).rejects.toBeInstanceOf(SpaceReportDataInconsistent);
    await expect(editSpaceReportMeta(deps, { space: SPACE, keyVersion: 2, change: mark('a.example') })).rejects.toBeInstanceOf(
      SpaceReportDataInconsistent,
    );
    expect(puts).toEqual([]);
  });
});

describe('editing', () => {
  it('writes the first mark with revision 0 and stores the sealed list', async () => {
    const s = server();
    const outcome = await editSpaceReportMeta(s.deps, { space: SPACE, keyVersion: 1, change: mark('Bank.Example') });
    expect(outcome).toMatchObject({ kind: 'written', revision: 1 });
    expect(s.puts).toEqual([{ expectedRevision: 0, keyVersion: 1 }]);
    expect((await s.current())?.criticalSites).toEqual(['bank.example']);
    expect((await s.current())?.changedAt).toBe(1000);
  });

  it('keeps what is there, and the keys it does not know', async () => {
    const s = server();
    await s.writeText(`{"format":"${SPACE_REPORT_FORMAT}","criticalSites":["a.example"],"changedAt":7,"later":{"x":[1]}}`);
    await editSpaceReportMeta(s.deps, { space: SPACE, keyVersion: 1, change: mark('b.example') });
    expect(metaToText((await s.current()) as ReturnType<typeof makeMeta>)).toContain('"later":{"x":[1]}');
    expect((await s.current())?.criticalSites).toEqual(['a.example', 'b.example']);
    expect(s.puts).toEqual([{ expectedRevision: 1, keyVersion: 1 }]);
  });

  it('writes nothing for a change that changes nothing, and a space with none stays with none', async () => {
    const s = server();
    await s.write(makeMeta({ criticalSites: ['a.example'], changedAt: 5 }));
    const again = await editSpaceReportMeta(s.deps, { space: SPACE, keyVersion: 1, change: mark('a.example') });
    expect(again).toMatchObject({ kind: 'unchanged' });
    expect(s.puts).toEqual([]);

    const empty = server();
    expect(await editSpaceReportMeta(empty.deps, { space: SPACE, keyVersion: 1, change: (m) => withoutSite(m, 'x.example', 1) })).toMatchObject({ kind: 'unchanged' });
    expect(empty.puts).toEqual([]);
    expect(empty.revision()).toBe(0);
  });

  it('reads again on a stale revision and applies the same change to what it finds, keeping the other manager\'s site', async () => {
    const s = server();
    await s.write(makeMeta({ criticalSites: ['a.example'], changedAt: 5 }));
    // Another manager marks mail.example between our read and our write.
    s.before(async () => {
      await s.write(makeMeta({ criticalSites: ['a.example', 'mail.example'], changedAt: 6 }));
    });
    const outcome = await editSpaceReportMeta(s.deps, { space: SPACE, keyVersion: 1, change: mark('bank.example') });
    expect(outcome).toMatchObject({ kind: 'written', revision: 3 });
    expect(s.puts.map((p) => p.expectedRevision)).toEqual([1, 2]);
    expect((await s.current())?.criticalSites).toEqual(['a.example', 'bank.example', 'mail.example']);
  });

  it('stops without a write when the other manager made the same change while it waited', async () => {
    const s = server();
    s.before(async () => {
      await s.write(makeMeta({ criticalSites: ['bank.example'], changedAt: 6 }));
    });
    const outcome = await editSpaceReportMeta(s.deps, { space: SPACE, keyVersion: 1, change: mark('bank.example') });
    expect(outcome).toMatchObject({ kind: 'unchanged' });
    expect(s.puts).toHaveLength(1);
  });

  it('gives up as contended after as many tries as attempts', async () => {
    const s = server();
    s.answer({ kind: 'stale-revision', currentRevision: 9 });
    const outcome = await editSpaceReportMeta(s.deps, { space: SPACE, keyVersion: 1, change: mark('a.example') });
    expect(outcome).toEqual({ kind: 'contended' });
    expect(s.puts).toHaveLength(DEFAULT_ATTEMPTS);
    expect(DEFAULT_ATTEMPTS).toBe(4);
    expect(s.gets.count).toBe(4);

    const few = server();
    few.answer({ kind: 'stale-revision', currentRevision: 9 });
    await editSpaceReportMeta(few.deps, { space: SPACE, keyVersion: 1, change: mark('a.example'), attempts: 2 });
    expect(few.puts).toHaveLength(2);
  });

  it('answers a stale key version as a result that names the server\'s version, and does not retry', async () => {
    const s = server();
    s.setKeyVersion(5);
    const outcome = await editSpaceReportMeta(s.deps, { space: SPACE, keyVersion: 4, change: mark('a.example') });
    expect(outcome).toEqual({ kind: 'keys-moved', currentKeyVersion: 5 });
    expect(s.puts).toHaveLength(1);
  });

  it('answers a space waiting for keys as a result, and does not retry', async () => {
    const s = server();
    s.answer({ kind: 'keys-pending' });
    expect(await editSpaceReportMeta(s.deps, { space: SPACE, keyVersion: 1, change: mark('a.example') })).toEqual({ kind: 'keys-pending' });
    expect(s.puts).toHaveLength(1);
  });

  it('seals the blob again under the new key after a key replacement, when asked to', async () => {
    const s = server();
    await s.write(makeMeta({ criticalSites: ['a.example'], changedAt: 5 }), 1);
    s.setKeyVersion(2);
    const outcome = await editSpaceReportMeta(s.deps, { space: SPACE, keyVersion: 2, change: (m) => m, rewrite: true });
    expect(outcome).toMatchObject({ kind: 'written' });
    expect(s.sealedKeyVersion()).toBe(2);
    expect((await s.current())?.criticalSites).toEqual(['a.example']);
    expect((await s.current())?.changedAt).toBe(5);
  });

  it('leaves an unchanged blob under an old key version alone without rewrite', async () => {
    const s = server();
    await s.write(makeMeta({ criticalSites: ['a.example'] }), 1);
    s.setKeyVersion(2);
    expect(await editSpaceReportMeta(s.deps, { space: SPACE, keyVersion: 2, change: (m) => m })).toMatchObject({ kind: 'unchanged' });
    expect(s.puts).toEqual([]);
  });

  it('never writes over a blob that does not open or is of another format', async () => {
    const corrupted = server();
    await corrupted.write(makeMeta({ criticalSites: ['a.example'] }));
    const broken = { ...corrupted.deps, crypto: { ...corrupted.crypto, openSpaceReport: async () => { throw new Error('corrupted'); } } };
    await expect(editSpaceReportMeta(broken, { space: SPACE, keyVersion: 1, change: mark('b.example') })).rejects.toThrow('corrupted');
    expect(corrupted.puts).toEqual([]);

    const later = server();
    await later.writeText('{"format":"kemlock-space-report-v2","criticalSites":["x.example"]}');
    await expect(editSpaceReportMeta(later.deps, { space: SPACE, keyVersion: 1, change: mark('b.example') })).rejects.toBeInstanceOf(SpaceReportFormatError);
    expect(later.puts).toEqual([]);
  });

  it('asks for the keys before reading', async () => {
    const order: string[] = [];
    const s = server();
    const deps: SpaceReportStoreDeps = {
      ...s.deps,
      ensureKeys: async () => {
        order.push('keys');
      },
      api: { ...s.deps.api, getReportMeta: async (space) => (order.push('get'), s.deps.api.getReportMeta(space)) },
    };
    await editSpaceReportMeta(deps, { space: SPACE, keyVersion: 1, change: mark('a.example') });
    expect(order.slice(0, 2)).toEqual(['keys', 'get']);
  });

  it('throws the server\'s 403 for a member who may not write', async () => {
    const s = server();
    const refusal = new ApiError(403, { type: 'urn:kemlock:problem:forbidden', title: 'forbidden', status: 403 });
    const deps: SpaceReportStoreDeps = { ...s.deps, api: { ...s.deps.api, putReportMeta: async () => { throw refusal; } } };
    await expect(editSpaceReportMeta(deps, { space: SPACE, keyVersion: 1, change: mark('a.example') })).rejects.toBe(refusal);
  });

  it('refuses a sealed blob over 64 KiB before it is sent', async () => {
    const s = server();
    const big = { ...s.crypto, sealSpaceReport: async () => new Uint8Array(64 * 1024 + 1) };
    await expect(editSpaceReportMeta({ ...s.deps, crypto: big }, { space: SPACE, keyVersion: 1, change: mark('a.example') })).rejects.toThrow(RangeError);
    expect(s.puts).toEqual([]);
  });
});

describe('sealing again after a key replacement', () => {
  it('opens the blob with the old key and writes it under the new one over the revision it read', async () => {
    const s = server();
    await s.write(makeMeta({ criticalSites: ['a.example', 'b.example'], changedAt: 5 }), 1);
    s.setKeyVersion(2);
    const outcome = await resealSpaceReportMeta(s.deps, { space: SPACE, keyVersion: 2 });
    expect(outcome).toMatchObject({ kind: 'written', revision: 2 });
    expect(s.puts).toEqual([{ expectedRevision: 1, keyVersion: 2 }]);
    expect(s.sealedKeyVersion()).toBe(2);
    const now = await s.current();
    expect(now?.criticalSites).toEqual(['a.example', 'b.example']);
    // Nothing of the settings changed, not even the time.
    expect(now?.changedAt).toBe(5);
  });

  it('reads again when another admin wrote meanwhile, and seals what is there now', async () => {
    const s = server();
    await s.write(makeMeta({ criticalSites: ['a.example'] }), 1);
    s.setKeyVersion(2);
    s.before(async () => {
      await s.write(makeMeta({ criticalSites: ['a.example', 'late.example'], changedAt: 9 }), 1);
    });
    await resealSpaceReportMeta(s.deps, { space: SPACE, keyVersion: 2 });
    expect(s.puts.map((p) => p.expectedRevision)).toEqual([1, 2]);
    expect((await s.current())?.criticalSites).toEqual(['a.example', 'late.example']);
    expect(s.sealedKeyVersion()).toBe(2);
  });

  it('writes nothing for a space with no report data, or data already under the new key', async () => {
    const none = server();
    expect(await resealSpaceReportMeta(none.deps, { space: SPACE, keyVersion: 2 })).toMatchObject({ kind: 'unchanged' });
    expect(none.puts).toEqual([]);

    const current = server();
    current.setKeyVersion(2);
    await current.write(makeMeta({ criticalSites: ['a.example'] }), 2);
    expect(await resealSpaceReportMeta(current.deps, { space: SPACE, keyVersion: 2 })).toMatchObject({ kind: 'unchanged' });
    expect(current.puts).toEqual([]);
  });

  it('throws the 403 of a member who may not write, and a blob the worker can no longer open', async () => {
    const s = server();
    await s.write(makeMeta({ criticalSites: ['a.example'] }), 1);
    s.setKeyVersion(2);
    const refusal = new ApiError(403, { type: 'urn:kemlock:problem:forbidden', title: 'forbidden', status: 403 });
    const denied: SpaceReportStoreDeps = { ...s.deps, api: { ...s.deps.api, putReportMeta: async () => { throw refusal; } } };
    await expect(resealSpaceReportMeta(denied, { space: SPACE, keyVersion: 2 })).rejects.toBe(refusal);

    const lost: SpaceReportStoreDeps = { ...s.deps, crypto: { ...s.crypto, openSpaceReport: async () => { throw new Error('no key'); } } };
    await expect(resealSpaceReportMeta(lost, { space: SPACE, keyVersion: 2 })).rejects.toThrow('no key');
    expect(s.sealedKeyVersion()).toBe(1);
  });
});

describe('data a lost key left unreadable', () => {
  /** A blob under space key version 1 that the worker can no longer open, in a space whose key is at 2. */
  async function lost() {
    const s = server();
    await s.write(makeMeta({ criticalSites: ['a.example'], changedAt: 5 }), 1);
    s.setKeyVersion(2);
    const noKey: SpaceReportStoreDeps = { ...s.deps, crypto: { ...s.crypto, openSpaceReport: async () => { throw new Error('no key'); } } };
    return { s, noKey };
  }

  it('is read as lost when it is under an older key version that does not open', async () => {
    const { noKey } = await lost();
    expect(await readSpaceReportState(noKey, SPACE, 2)).toEqual({ kind: 'lost', revision: 1, keyVersion: 1 });
  });

  it('is read as it is when the key of its version is still held, or it is under the current version', async () => {
    const { s } = await lost();
    expect(await readSpaceReportState(s.deps, SPACE, 2)).toMatchObject({ kind: 'read', revision: 1, keyVersion: 1 });
    const same = server();
    await same.write(makeMeta({ criticalSites: ['a.example'] }), 1);
    expect(await readSpaceReportState(same.deps, SPACE, 1)).toMatchObject({ kind: 'read' });
    expect(await readSpaceReportState(server().deps, SPACE, 3)).toMatchObject({ kind: 'read', revision: 0, keyVersion: null });
  });

  it('is an error, not lost, when it fails under its own current key, is of another format or is half there', async () => {
    const { s, noKey } = await lost();
    await expect(readSpaceReportState(noKey, SPACE, 1)).rejects.toThrow('no key');
    await s.writeText('{"format":"kemlock-space-report-v2","criticalSites":[]}', 1);
    await expect(readSpaceReportState(s.deps, SPACE, 2)).rejects.toBeInstanceOf(SpaceReportFormatError);
    const half: SpaceReportStoreDeps = {
      ...s.deps,
      api: { ...s.deps.api, getReportMeta: async () => ({ sealed: 'c2VhbGVk', keyVersion: null, revision: 2, updatedAt: 1 }) },
    };
    await expect(readSpaceReportState(half, SPACE, 2)).rejects.toBeInstanceOf(SpaceReportDataInconsistent);
  });

  it('is reset by an empty list under the current key, over the revision that was read', async () => {
    const { s } = await lost();
    const outcome = await resetSpaceReportMeta(s.deps, { space: SPACE, keyVersion: 2, expectedRevision: 1, now: 777 });
    expect(outcome).toMatchObject({ kind: 'written', revision: 2 });
    expect(s.puts).toEqual([{ expectedRevision: 1, keyVersion: 2 }]);
    const now = await s.current();
    expect(now?.criticalSites).toEqual([]);
    expect(now?.changedAt).toBe(777);
    expect(s.sealedKeyVersion()).toBe(2);
  });

  it('is not reset over a revision another admin has written since: it is read again first', async () => {
    const { s } = await lost();
    await s.write(makeMeta({ criticalSites: ['new.example'] }), 2);
    expect(await resetSpaceReportMeta(s.deps, { space: SPACE, keyVersion: 2, expectedRevision: 1, now: 1 })).toEqual({ kind: 'contended' });
    expect((await s.current())?.criticalSites).toEqual(['new.example']);
  });

  it('answers a replaced key and a space waiting for keys as results, and throws a 403', async () => {
    const { s } = await lost();
    s.setKeyVersion(5);
    expect(await resetSpaceReportMeta(s.deps, { space: SPACE, keyVersion: 2, expectedRevision: 1, now: 1 })).toEqual({ kind: 'keys-moved', currentKeyVersion: 5 });
    const pending = server();
    pending.answer({ kind: 'keys-pending' });
    expect(await resetSpaceReportMeta(pending.deps, { space: SPACE, keyVersion: 2, expectedRevision: 0, now: 1 })).toEqual({ kind: 'keys-pending' });
    const refusal = new ApiError(403, { type: 'urn:kemlock:problem:forbidden', title: 'forbidden', status: 403 });
    const denied: SpaceReportStoreDeps = { ...s.deps, api: { ...s.deps.api, putReportMeta: async () => { throw refusal; } } };
    await expect(resetSpaceReportMeta(denied, { space: SPACE, keyVersion: 2, expectedRevision: 1, now: 1 })).rejects.toBe(refusal);
  });
});

