import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import caseVectors from '../fixtures/strength_case.json';
import vectors from '../fixtures/strength.json';
import data from './strength_data.json';
import { REFERENCE_YEAR, type StrengthData, createEstimator, scoreOf } from './estimator';

// The copies of kemlock-core's files (../fixtures/README.md): these are their SHA-256 at the core
// commit this repository pins for the security reports.
const DATA_SHA256 = 'e1b2c9988eb5a6c4a74b2b31cb53568c0baf71da74b88af544ba38d8c51c933b';
const VECTORS_SHA256 = '4e6554a7be8b27c914e67f6885e88c88abdb8db11e2b5b533002d80ab9cc09fb';
// The lower-casing that differs between runtimes (contract section 5)
const CASE_VECTORS_SHA256 = '67c088451302fed69bc1d0aa2672700864c1652c8e751d56d5f7b22707d617e0';

function sha256(path: string): string {
  return createHash('sha256').update(readFileSync(new URL(path, import.meta.url))).digest('hex');
}

const estimate = createEstimator(data as unknown as StrengthData);

describe('the copies of the shared files', () => {
  it('are the files of the pinned core commit', () => {
    expect(sha256('./strength_data.json')).toBe(DATA_SHA256);
    expect(sha256('../fixtures/strength.json')).toBe(VECTORS_SHA256);
    expect(sha256('../fixtures/strength_case.json')).toBe(CASE_VECTORS_SHA256);
  });
});

describe('strength vectors of kemlock-core', () => {
  it('has the format the runner reads', () => {
    expect(vectors.format).toBe('kemlock-strength-vectors');
    expect(vectors.version).toBe(1);
    expect(vectors.vectors.length).toBeGreaterThan(50);
  });

  for (const [index, vector] of [...vectors.vectors, ...caseVectors.vectors].entries()) {
    const label = `${index}: ${JSON.stringify(vector.password).slice(0, 40)} ${vector.userInputs.length > 0 ? '+inputs' : ''}`;
    it(label, () => {
      const result = estimate(vector.password, vector.userInputs);
      expect(result.score).toBe(vector.score);
      expect(Math.abs(result.guessesLog10 - vector.guessesLog10)).toBeLessThanOrEqual(0.01);
    });
  }
});

describe('the estimator', () => {
  it('measures from 2026', () => {
    expect(REFERENCE_YEAR).toBe(2026);
  });

  it('scores by the zxcvbn thresholds', () => {
    expect(scoreOf(1004)).toBe(0);
    expect(scoreOf(1005)).toBe(1);
    expect(scoreOf(1e6 + 5)).toBe(2);
    expect(scoreOf(1e8 + 5)).toBe(3);
    expect(scoreOf(1e10 + 5)).toBe(4);
  });

  it('cuts a long password to its first 100 code points', () => {
    const base = 'kL9#mQ2$vR7!'.repeat(20);
    expect(estimate(`${base}${'z'.repeat(50)}`)).toEqual(estimate(base.slice(0, 100)));
  });

  it('keeps at most 20 inputs', () => {
    const filler = Array.from({ length: 20 }, (_, i) => `filler${i}`);
    expect(estimate('zebrafish77', [...filler, 'zebrafish77'])).toEqual(estimate('zebrafish77'));
    expect(estimate('zebrafish77', ['zebrafish77']).guessesLog10).toBeLessThan(estimate('zebrafish77').guessesLog10);
  });

  it('does not throw on an empty password, a lone surrogate or a long run', () => {
    expect(estimate('')).toEqual({ score: 0, guessesLog10: 0 });
    expect(() => estimate('\ud83d')).not.toThrow();
    expect(() => estimate('ab'.repeat(300))).not.toThrow();
  });
});
