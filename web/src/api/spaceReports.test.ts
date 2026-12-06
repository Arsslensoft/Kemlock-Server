import { describe, expect, it } from 'vitest';
import type { FeatureCall } from './client';
import { ApiError } from './errors';
import { type ReportMetaDto, createSpaceReportsApi, isHomeOnly } from './spaceReports';
import type { ProblemBody } from './types';

const SPACE = '11111111-1111-4111-8111-111111111111';
const ITEM = '22222222-2222-4222-8222-222222222222';

const REQUEST = { itemId: ITEM, requestedAt: 1_764_892_800, requestedBy: '33333333-3333-4333-8333-333333333333' };
const META: ReportMetaDto = { sealed: 'c2VhbGVk', keyVersion: 2, revision: 3, updatedAt: 1_764_892_900 };

function problem(status: number, slug: string, extra: Record<string, unknown> = {}): ApiError {
  const body: ProblemBody = { type: `urn:kemlock:problem:${slug}`, title: slug, status, ...extra };
  return new ApiError(status, body);
}

function transport(answer: (call: FeatureCall) => unknown) {
  const calls: FeatureCall[] = [];
  const sends: FeatureCall[] = [];
  const reports = createSpaceReportsApi({
    request: (async (call: FeatureCall) => {
      calls.push(call);
      const out = answer(call);
      if (out instanceof Error) throw out;
      return out;
    }) as never,
    send: async (call: FeatureCall) => {
      sends.push(call);
      const out = answer(call);
      if (out instanceof Error) throw out;
    },
  });
  return { calls, sends, reports };
}

describe('the change-password request routes', () => {
  it('reads the open requests of a space', async () => {
    const { reports, calls } = transport(() => ({ requests: [REQUEST] }));
    expect(await reports.requests(SPACE)).toEqual([REQUEST]);
    expect(calls[0]).toMatchObject({ method: 'GET', path: `/kem/v1/spaces/${SPACE}/change-password-requests` });
  });

  it('asks with a POST that has no body', async () => {
    const { reports, calls } = transport(() => REQUEST);
    expect(await reports.ask(SPACE, ITEM)).toEqual(REQUEST);
    expect(calls[0]).toMatchObject({ method: 'POST', path: `/kem/v1/spaces/${SPACE}/items/${ITEM}/change-password-request` });
    expect(calls[0]?.body).toBeUndefined();
  });

  it('clears with a DELETE that has no body', async () => {
    const { reports, sends } = transport(() => undefined);
    await reports.clear(SPACE, ITEM);
    expect(sends[0]).toMatchObject({ method: 'DELETE', path: `/kem/v1/spaces/${SPACE}/items/${ITEM}/change-password-request` });
    expect(sends[0]?.body).toBeUndefined();
  });

  it('lets a refusal through', async () => {
    const refusal = problem(403, 'forbidden');
    const { reports } = transport(() => refusal);
    await expect(reports.ask(SPACE, ITEM)).rejects.toBe(refusal);
    await expect(reports.clear(SPACE, ITEM)).rejects.toBe(refusal);
  });
});

describe('the report-meta routes', () => {
  it('reads the data, which for a space with none is revision 0', async () => {
    const none: ReportMetaDto = { sealed: null, keyVersion: null, revision: 0, updatedAt: null };
    const { reports, calls } = transport(() => none);
    expect(await reports.getReportMeta(SPACE)).toEqual(none);
    expect(calls[0]).toMatchObject({ method: 'GET', path: `/kem/v1/spaces/${SPACE}/report-meta` });
  });

  it('writes the sealed data with the revision it read', async () => {
    const { reports, calls } = transport(() => META);
    const result = await reports.putReportMeta(SPACE, { sealed: 'c2VhbGVk', keyVersion: 2, expectedRevision: 2 });
    expect(result).toEqual({ kind: 'stored', meta: META });
    expect(calls[0]).toMatchObject({
      method: 'PUT',
      path: `/kem/v1/spaces/${SPACE}/report-meta`,
      body: { sealed: 'c2VhbGVk', keyVersion: 2, expectedRevision: 2 },
    });
  });

  const body = { sealed: 'c2VhbGVk', keyVersion: 2, expectedRevision: 2 };

  it('reports a stale revision as a result, with the server\'s revision', async () => {
    const { reports } = transport(() => problem(409, 'stale-revision', { currentRevision: 5 }));
    expect(await reports.putReportMeta(SPACE, body)).toEqual({ kind: 'stale-revision', currentRevision: 5 });
  });

  it('reports a stale key version as a result, with the current version', async () => {
    const { reports } = transport(() => problem(409, 'stale-key-version', { currentKeyVersion: 4 }));
    expect(await reports.putReportMeta(SPACE, body)).toEqual({ kind: 'stale-key-version', currentKeyVersion: 4 });
  });

  it('reports a space that waits for keys (423) as a result', async () => {
    const { reports } = transport(() => problem(423, 'space-keys-pending'));
    expect(await reports.putReportMeta(SPACE, body)).toEqual({ kind: 'keys-pending' });
  });

  it('throws the other refusals: 403, home-only and a network failure', async () => {
    for (const refusal of [problem(403, 'forbidden'), problem(409, 'home-only'), new Error('offline')]) {
      const { reports } = transport(() => refusal);
      await expect(reports.putReportMeta(SPACE, body)).rejects.toBe(refusal);
    }
  });
});

describe('a replica of a replicated space', () => {
  it('answers the reads with 409 home-only, which is told apart from every other refusal', async () => {
    const refusal = problem(409, 'home-only');
    const { reports } = transport(() => refusal);
    await expect(reports.getReportMeta(SPACE)).rejects.toSatisfy(isHomeOnly);
    await expect(reports.requests(SPACE)).rejects.toSatisfy(isHomeOnly);
    expect(isHomeOnly(refusal)).toBe(true);
    expect(isHomeOnly(problem(409, 'stale-revision'))).toBe(false);
    expect(isHomeOnly(problem(403, 'home-only'))).toBe(false);
    expect(isHomeOnly(new Error('offline'))).toBe(false);
  });
});
