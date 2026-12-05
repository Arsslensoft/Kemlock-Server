// Runs kemlock-core's shared engine vectors (`test/vectors/reports/phase1/*.json`, copied to
// `vectors/phase1/`, see fixtures/README.md). Every case gives an input and the result expected; the
// numbers inside `detail` (the log10 of the guesses) are compared within 0.01.
import { describe, expect, it } from 'vitest';
import { report } from './engine';
import { estimate } from './testing';
import type { ReportInput, ReportResult } from './types';

interface Case {
  name?: string;
  description?: string;
  input: ReportInput;
  expected?: Partial<ReportResult>;
  result?: Partial<ReportResult>;
  output?: Partial<ReportResult>;
}

const files = import.meta.glob<{ default: unknown }>('./vectors/phase1/*.json', { eager: true });

function casesOf(file: unknown): Case[] {
  if (Array.isArray(file)) return file as Case[];
  const record = file as Record<string, unknown>;
  for (const key of ['vectors', 'cases', 'tests']) {
    if (Array.isArray(record[key])) return record[key] as Case[];
  }
  return [];
}

/** `actual` must equal `expected`, but numbers may differ by 0.01. */
function expectClose(actual: unknown, expected: unknown, path: string): void {
  if (typeof expected === 'number' && typeof actual === 'number') {
    expect(Math.abs(actual - expected), path).toBeLessThanOrEqual(0.01);
  } else if (Array.isArray(expected)) {
    expect(Array.isArray(actual), path).toBe(true);
    expect((actual as unknown[]).length, path).toBe(expected.length);
    expected.forEach((item, index) => expectClose((actual as unknown[])[index], item, `${path}[${index}]`));
  } else if (typeof expected === 'object' && expected !== null) {
    expect(typeof actual, path).toBe('object');
    expect(Object.keys(actual as object).sort(), path).toEqual(Object.keys(expected).sort());
    for (const [key, value] of Object.entries(expected)) expectClose((actual as Record<string, unknown>)[key], value, `${path}.${key}`);
  } else {
    expect(actual, path).toEqual(expected);
  }
}

describe('engine vectors of kemlock-core (phase 1)', () => {
  it('has the vectors', () => {
    expect(Object.keys(files).length).toBeGreaterThan(0);
  });

  for (const [path, module] of Object.entries(files)) {
    const cases = casesOf(module.default);
    describe(path, () => {
      it('has cases', () => {
        expect(cases.length).toBeGreaterThan(0);
      });
      for (const [index, vector] of cases.entries()) {
        it(vector.name ?? vector.description ?? `case ${index}`, async () => {
          const expected = vector.expected ?? vector.result ?? vector.output;
          expect(expected).toBeDefined();
          const actual = await report(vector.input, { estimate });
          expectClose(actual.findings, expected?.findings ?? [], 'findings');
          expectClose(actual.counts, expected?.counts ?? {}, 'counts');
          if (expected?.dismissed !== undefined) expectClose(actual.dismissed, expected.dismissed, 'dismissed');
          expect(actual.score).toBe(expected?.score ?? null);
        });
      }
    });
  }
});
