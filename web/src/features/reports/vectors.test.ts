// Runs kemlock-core's shared vectors (`test/vectors/reports/phase1/*.json` and `phase2/*.json`,
// copied to `vectors/phase1/` and `vectors/phase2/`, see fixtures/README.md). A runner reads the
// `format` of a file's header first (contract section 1) and runs the formats it knows:
//  - `kemlock-report-vectors`: engine vectors. Every case gives an input and the result expected; the
//    numbers inside `detail` (the log10 of the guesses) are compared within 0.01. The header's phase
//    is the engine's, and a case is run again with the logins and dated items reversed unless the
//    header says `orderSensitive`;
//  - `kemlock-report-link-vectors`: publicHostname, changePasswordUrl and siteUrl of links.ts;
//  - `kemlock-report-builder-vectors`: the date, card and identity builders of expiry.ts.
import { createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { report } from './engine';
import { cardExpiresAt, expiresAtOfDate, identityExpiry } from './expiry';
import { changePasswordUrl, publicHostname, siteUrl } from './links';
import { estimate } from './testing';
import type { ReportInput, ReportResult } from './types';

interface Vectors {
  format?: string;
  version?: number;
  phase: 1 | 2;
  check?: string;
  /** The cases depend on the order of `expiring`: never run them reversed. */
  orderSensitive?: boolean;
  cases: Case[];
}

const ENGINE = 'kemlock-report-vectors';
const LINKS = 'kemlock-report-link-vectors';
const BUILDER = 'kemlock-report-builder-vectors';

interface LinkCase {
  name: string;
  host: string;
  expected: { publicHostname: string | null; changePasswordUrl: string | null; siteUrl: string | null };
}

interface BuilderCase {
  name: string;
  kind: 'date' | 'card' | 'identity';
  input: { text?: string | null; expMonth?: number | null; expYear?: number | null; documents?: Array<{ type: string; expiresOn: string | null }> | null };
  expected: { expiresAt: number | null; type?: string | null };
}

interface Case {
  name?: string;
  description?: string;
  input: ReportInput;
  expected?: Partial<ReportResult>;
  result?: Partial<ReportResult>;
  output?: Partial<ReportResult>;
}

const files = import.meta.glob<{ default: unknown }>('./vectors/*/*.json', { eager: true });
// The same files as text, for their hashes (import.meta.url is not a file path in the test runner).
const raw = import.meta.glob<string>('./vectors/*/*.json', { query: '?raw', import: 'default', eager: true });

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

// SHA-256 of the copies of core's files at the pinned commit (fixtures/README.md), by directory and file.
const SHA256: Record<string, string> = {
  'phase1/compromised_site.json': 'b596e953af0d31f4c9c75b9c83b2089f7b403a901ded49ec5f6259513540ebe1',
  'phase1/dismissals.json': 'ea29ae19b5f1d985e7cd76e82387d0c9f4bd4c3269819c4b058931c3eabadd87',
  'phase1/dismissals_local.json': '7ffff64a8cc2bcabfe09f838993fb9ce8e668bd6d6cc42d89c8b35e0eadb700f',
  'phase1/exposed_reused.json': '355864d3ce2f5debdc1a7280dcd0b36986c60253fff01e94d9a223002afeab19',
  'phase1/mixed.json': '6972cb429e699a7c3f846f5b45decd6910fd85b9f610729356ddb985bbe98c51',
  'phase1/no_two_step.json': '04ec243bf64e4f423239ddbbe2d4a51b3b48c1cb4e366c4449e9b3e9f82f332b',
  'phase1/unsecured.json': '0f0eb5b7df68f10f7366a4cbe4fc7e9f370cdb4933f768e8afa4d94e64e60fb7',
  'phase1/unsecured_edge.json': 'a7e50974bd66940ca3f298077bd12382d2342ee41796d807dd4c0c1e92e2dc3f',
  'phase1/weak.json': '923ae06e6badbe8b2da65616bd643c686cd7dc2e81aaceb5894790e2f71e3c82',
  'phase1/weak_domain_order.json': '04599d02d15d204d58a3a72e19303b8adabc96e62ec45f431ff2f6e1f0598054',
  'phase2/dated_builder.json': '3dd28b164857d651681104cf2828f936ee27e882d7b4e96c274f7f7d91ef6010',
  'phase2/dated_duplicates.json': '256d8ab419a8f719eb899cc4188b6aada8012b2b8b2d361be88a964323c0ba93',
  'phase2/dismissals_phase2.json': '903c5671dd611b4d356a58724cf3e7dbd898aac30b2431f9faba36554d9ed3fc',
  'phase2/expiry.json': 'a0a35689d13509194593ad5297b9fe454ac65a8c88706d89f79444e2e09e3eb5',
  'phase2/history_reused.json': '147056c0d11269411d95b1c26ff93cf75e55c16c58ec13e7aac8b3c5c44b2464',
  'phase2/links.json': '68b2cd806d011038cf4296f547f2e1021b3a5f59c41cb93e845df1011c8685fe',
  'phase2/missing_fields.json': 'c86a533658c47add1c88f6efff8bd6623da155b9bcc2331d2ca39edbfbe6256c',
  'phase2/mixed_phase2.json': 'd16e1bf532a7cb6594dc2e2d2fada92a384a9f56eb5bb6372f88b627d3175fe7',
  'phase2/old.json': '93cb0b4c52821210fb6431fd59708d506a7a109c613ff12ee20df81b3aa7c4f9',
  'phase2/passkey_available.json': '13fe5aa4ee84b743b70e3737d197398c6cf1db12026881c4cf6017648b6b0480',
  'phase2/score.json': 'cb579631c3769be4ada456dd0e39984294caa1f97ed9d619d6983e1587e7c7ff',
  'phase2/score_large.json': 'ad9e64e0c4b345a7d9e3923f65cceae6deef912630f2bc2decc228829ac9bbc7',
};

const allPaths = Object.keys(files).sort();
const vectorsOf = (path: string): Vectors => (files[path] as { default: Vectors }).default;
const formatOf = (path: string): string | undefined => vectorsOf(path).format;
const paths = allPaths.filter((path) => formatOf(path) === ENGINE);
const linkPaths = allPaths.filter((path) => formatOf(path) === LINKS);
const builderPaths = allPaths.filter((path) => formatOf(path) === BUILDER);

describe('vectors of kemlock-core', () => {
  it('are the files of the pinned core commit', () => {
    expect(allPaths.map((path) => path.replace('./vectors/', '')).sort()).toEqual(Object.keys(SHA256).sort());
    for (const [file, sha] of Object.entries(SHA256)) {
      const text = raw[`./vectors/${file}`];
      expect(text, file).toBeTypeOf('string');
      expect(createHash('sha256').update(text ?? '', 'utf8').digest('hex'), file).toBe(sha);
    }
  });

  it('are of a format this runner knows', () => {
    expect(paths.length + linkPaths.length + builderPaths.length).toBe(allPaths.length);
    expect(linkPaths).toEqual(['./vectors/phase2/links.json']);
    expect(builderPaths).toEqual(['./vectors/phase2/dated_builder.json']);
  });

  it('have headers, and case names of their own', () => {
    const names: string[] = [];
    for (const path of paths) {
      const vectors = vectorsOf(path);
      expect(vectors.format, path).toBe(ENGINE);
      expect(vectors.version, path).toBe(1);
      expect([1, 2], path).toContain(vectors.phase);
      for (const [index, vector] of casesOf(vectors).entries()) names.push(vector.name ?? `${path} ${index}`);
    }
    expect(names.length).toBeGreaterThanOrEqual(25);
    expect(new Set(names).size).toBe(names.length);
  });

  for (const path of paths) {
    const vectors = vectorsOf(path);
    const cases = casesOf(vectors);
    describe(`${path} (phase ${vectors.phase})`, () => {
      it('has cases', () => {
        expect(cases.length).toBeGreaterThan(0);
      });
      for (const [index, vector] of cases.entries()) {
        it(vector.name ?? vector.description ?? `case ${index}`, async () => {
          const expected = vector.expected ?? vector.result ?? vector.output;
          expect(expected).toBeDefined();
          const check = async (input: ReportInput) => {
            const actual = await report(input, { estimate, phase: vectors.phase });
            expectClose(actual.findings, expected?.findings ?? [], 'findings');
            expectClose(actual.counts, expected?.counts ?? {}, 'counts');
            if (expected?.dismissed !== undefined) expectClose(actual.dismissed, expected.dismissed, 'dismissed');
            expect(actual.score).toBe(expected?.score ?? null);
          };
          await check(vector.input);
          // The order the logins and dated items come in changes nothing, as in core's runner, except
          // in a file that says it is order sensitive.
          if (vectors.orderSensitive === true) return;
          await check({
            ...vector.input,
            logins: [...vector.input.logins].reverse(),
            expiring: [...(vector.input.expiring ?? [])].reverse(),
          });
        });
      }
    });
  }
});

describe('link vectors of kemlock-core', () => {
  for (const path of linkPaths) {
    const vectors = vectorsOf(path) as unknown as { version: number; phase: number; check: string; cases: LinkCase[] };
    describe(path, () => {
      it('has its header and cases of their own names', () => {
        expect(vectors.version).toBe(1);
        expect(vectors.phase).toBe(2);
        expect(vectors.check).toBe('links');
        expect(vectors.cases.length).toBeGreaterThan(0);
        expect(new Set(vectors.cases.map((vector) => vector.name)).size).toBe(vectors.cases.length);
      });
      for (const vector of vectors.cases) {
        // The host is passed as written, with no trimming.
        it(vector.name, () => {
          expect(
            { publicHostname: publicHostname(vector.host), changePasswordUrl: changePasswordUrl(vector.host), siteUrl: siteUrl(vector.host) },
            JSON.stringify(vector.host),
          ).toEqual(vector.expected);
        });
      }
    });
  }
});

describe('builder vectors of kemlock-core', () => {
  for (const path of builderPaths) {
    const vectors = vectorsOf(path) as unknown as { version: number; phase: number; check: string; cases: BuilderCase[] };
    describe(path, () => {
      it('has its header and cases of their own names', () => {
        expect(vectors.version).toBe(1);
        expect(vectors.phase).toBe(2);
        expect(vectors.check).toBe('dated_builder');
        expect(vectors.cases.length).toBeGreaterThan(0);
        expect(new Set(vectors.cases.map((vector) => vector.name)).size).toBe(vectors.cases.length);
      });
      for (const vector of vectors.cases) {
        it(vector.name, () => {
          const { input, expected } = vector;
          if (vector.kind === 'date') {
            expect(expiresAtOfDate(input.text)).toBe(expected.expiresAt);
          } else if (vector.kind === 'card') {
            expect(cardExpiresAt({ expMonth: input.expMonth ?? undefined, expYear: input.expYear ?? undefined })).toBe(expected.expiresAt);
          } else {
            // The web's builder gives null for an identity that reports no expiry; core's case spells it as two nulls.
            const dated = identityExpiry({ documents: input.documents ?? undefined });
            expect({ type: dated?.type ?? null, expiresAt: dated?.expiresAt ?? null }).toEqual({
              type: expected.type ?? null,
              expiresAt: expected.expiresAt,
            });
          }
        });
      }
    });
  }
});
