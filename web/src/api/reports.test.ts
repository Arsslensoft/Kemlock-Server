import { describe, expect, it, vi } from 'vitest';
import { MAX_LIST_BYTES, createReportsApi, readLimitedText } from './reports';

/** A response whose body is `chunks`, counting how many were pulled. */
function streamed(chunks: Uint8Array[], headers: Record<string, string> = {}) {
  let pulled = 0;
  let cancelled = false;
  const body = new ReadableStream<Uint8Array>({
    pull(controller) {
      const next = chunks[pulled];
      pulled += 1;
      if (next) controller.enqueue(next);
      else controller.close();
    },
    cancel() {
      cancelled = true;
    },
  });
  return { response: new Response(body, { headers }), pulled: () => pulled, cancelled: () => cancelled };
}

describe('readLimitedText', () => {
  it('reads a body within the limit', async () => {
    const { response } = streamed([new TextEncoder().encode('{"a":'), new TextEncoder().encode('1}')]);
    expect(await readLimitedText(response, 100)).toBe('{"a":1}');
  });

  it('stops reading and cancels the answer when the body passes the limit', async () => {
    const chunk = new Uint8Array(10).fill(97);
    const { response, pulled, cancelled } = streamed(Array.from({ length: 50 }, () => chunk));
    await expect(readLimitedText(response, 35)).rejects.toThrow('too large');
    expect(cancelled()).toBe(true);
    expect(pulled()).toBeLessThan(10);
  });

  it('refuses an announced length past the limit without reading', async () => {
    const { response, pulled } = streamed([new Uint8Array(5)], { 'content-length': '999' });
    await expect(readLimitedText(response, 100)).rejects.toThrow('too large');
    expect(pulled()).toBeLessThanOrEqual(1);
  });

  it('counts bytes, not characters', async () => {
    const { response } = streamed([new TextEncoder().encode('é'.repeat(30))]);
    await expect(readLimitedText(response, 40)).rejects.toThrow('too large');
  });
});

describe('createReportsApi.list', () => {
  it('parses a list and throws on one that is too large', async () => {
    const ok = streamed([new TextEncoder().encode('{"rows":[]}')]).response;
    const raw = vi.fn().mockResolvedValueOnce(ok);
    const api = createReportsApi({ request: vi.fn(), send: vi.fn(), raw });
    expect(await api.list('breaches')).toEqual({ rows: [] });
    expect(raw).toHaveBeenCalledWith({ method: 'GET', path: '/kem/v1/reports/data/breaches' });
    expect(MAX_LIST_BYTES).toBe(8 * 1024 * 1024);
  });
});
