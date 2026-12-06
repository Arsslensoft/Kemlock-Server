// Runs kemlock-core's shared engine vectors (`test/vectors/reports/phase1/*.json`, copied to
// `vectors/phase1/`, see fixtures/README.md). Every case gives an input and the result expected; the
// numbers inside `detail` (the log10 of the guesses) are compared within 0.01.
import { createHash } from 'node:crypto';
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
// The same files as text, for their hashes (import.meta.url is not a file path in the test runner).
const raw = import.meta.glob<string>('./vectors/phase1/*.json', { query: '?raw', import: 'default', eager: true });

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

// SHA-256 of the copies of core's files at the pinned commit (fixtures/README.md).
const SHA256: Record<string, string> = {
  'compromised_site.json': 'b596e953af0d31f4c9c75b9c83b2089f7b403a901ded49ec5f6259513540ebe1',
  'dismissals.json': 'ea29ae19b5f1d985e7cd76e82387d0c9f4bd4c3269819c4b058931c3eabadd87',
  'dismissals_local.json': '7ffff64a8cc2bcabfe09f838993fb9ce8e668bd6d6cc42d89c8b35e0eadb700f',
  'exposed_reused.json': '355864d3ce2f5debdc1a7280dcd0b36986c60253fff01e94d9a223002afeab19',
  'mixed.json': '6972cb429e699a7c3f846f5b45decd6910fd85b9f610729356ddb985bbe98c51',
  'no_two_step.json': '04ec243bf64e4f423239ddbbe2d4a51b3b48c1cb4e366c4449e9b3e9f82f332b',
  'unsecured.json': '0f0eb5b7df68f10f7366a4cbe4fc7e9f370cdb4933f768e8afa4d94e64e60fb7',
  'unsecured_edge.json': 'a7e50974bd66940ca3f298077bd12382d2342ee41796d807dd4c0c1e92e2dc3f',
  'weak.json': '923ae06e6badbe8b2da65616bd643c686cd7dc2e81aaceb5894790e2f71e3c82',
  'weak_domain_order.json': '04599d02d15d204d58a3a72e19303b8adabc96e62ec45f431ff2f6e1f0598054',
};

describe('engine vectors of kemlock-core (phase 1)', () => {
  it('are the files of the pinned core commit', () => {
    expect(Object.keys(files).map((path) => path.split('/').pop()).sort()).toEqual(Object.keys(SHA256).sort());
    for (const [file, sha] of Object.entries(SHA256)) {
      const text = raw[`./vectors/phase1/${file}`];
      expect(text, file).toBeTypeOf('string');
      expect(createHash('sha256').update(text ?? '', 'utf8').digest('hex'), file).toBe(sha);
    }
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
