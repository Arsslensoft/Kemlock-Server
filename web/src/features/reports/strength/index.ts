// Loads the strength data on first use. The data file is 700 KiB, so it is a chunk of its own that
// only a page which scores a password fetches (sign-in and the unlock screen never do).
import { type StrengthData, type StrengthEstimator, createEstimator } from './estimator';

export { REFERENCE_YEAR, createEstimator, scoreOf } from './estimator';
export type { Score, StrengthData, StrengthEstimator, StrengthResult } from './estimator';

let loaded: StrengthEstimator | undefined;
let pending: Promise<StrengthEstimator> | undefined;

/** The estimator, once the data has loaded. */
export function loadedEstimator(): StrengthEstimator | undefined {
  return loaded;
}

/** Loads the data (once) and returns the estimator. A failed load is tried again next time. */
export function loadEstimator(): Promise<StrengthEstimator> {
  pending ??= import('./strength_data.json').then(
    (module) => {
      loaded = createEstimator(module.default as unknown as StrengthData);
      return loaded;
    },
    (error: unknown) => {
      pending = undefined;
      throw error;
    },
  );
  return pending;
}
