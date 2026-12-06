// The password strength estimator of the security reports (docs/security-reports.md, section 5):
// zxcvbn 4.4.2's guess estimation, ported (matching.ts, scoring.ts), over the shared data file.
// This file ties them together: the input caps, the year, the data and the score.
import {
  type Graph,
  type StrengthContext,
  buildRankedDictionary,
  omnimatch,
} from './matching';
import { averageDegree, mostGuessableMatchSequence } from './scoring';

/** The year the date and year patterns measure from: fixed, so every client and every vector agree. */
export const REFERENCE_YEAR = 2026;
/** A password is cut to this many code points before matching, and so is each of the user inputs. */
export const MAX_PASSWORD_POINTS = 100;
export const MAX_USER_INPUTS = 20;

export type Score = 0 | 1 | 2 | 3 | 4;

export interface StrengthResult {
  score: Score;
  /** log10 of the guesses, rounded to two decimals. */
  guessesLog10: number;
}

/** `data/reports/strength_data.json`: the trimmed ranked lists and the keyboard graphs. */
export interface StrengthData {
  format: 'kemlock-strength-data';
  version: 1;
  frequencyLists: Record<string, string[]>;
  adjacencyGraphs: Record<string, Graph>;
}

export type StrengthEstimator = (password: string, userInputs?: readonly string[]) => StrengthResult;

function capPoints(text: string): string {
  const points = [...text];
  return points.length <= MAX_PASSWORD_POINTS ? text : points.slice(0, MAX_PASSWORD_POINTS).join('');
}

/** zxcvbn's score from its guess count. */
export function scoreOf(guesses: number): Score {
  const delta = 5;
  if (guesses < 1e3 + delta) return 0;
  if (guesses < 1e6 + delta) return 1;
  if (guesses < 1e8 + delta) return 2;
  if (guesses < 1e10 + delta) return 3;
  return 4;
}

export function createEstimator(data: StrengthData): StrengthEstimator {
  const dictionaries = Object.entries(data.frequencyLists).map(
    ([name, words]) => [name, buildRankedDictionary(words)] as const,
  );
  const graphs = Object.entries(data.adjacencyGraphs).map(([name, graph]) => [name, graph] as const);
  const qwerty = data.adjacencyGraphs['qwerty'] ?? {};
  const keypad = data.adjacencyGraphs['keypad'] ?? {};
  const base = {
    graphs,
    keyboardAverageDegree: averageDegree(qwerty),
    keypadAverageDegree: averageDegree(keypad),
    keyboardStartingPositions: Object.keys(qwerty).length,
    keypadStartingPositions: Object.keys(keypad).length,
    referenceYear: REFERENCE_YEAR,
  };
  return (password, userInputs = []) => {
    const capped = capPoints(password);
    if (capped === '') return { score: 0, guessesLog10: 0 };
    // zxcvbn lower-cases the inputs and ranks them in the order given, as one more dictionary.
    const user = buildRankedDictionary(userInputs.slice(0, MAX_USER_INPUTS).map((input) => capPoints(input).toLowerCase()));
    const ctx: StrengthContext = { ...base, dictionaries: [...dictionaries, ['user_inputs', user] as const] };
    const analysis = mostGuessableMatchSequence(capped, omnimatch(capped, ctx), ctx);
    return {
      score: scoreOf(analysis.guesses),
      guessesLog10: Math.round(analysis.guessesLog10 * 100) / 100,
    };
  };
}
