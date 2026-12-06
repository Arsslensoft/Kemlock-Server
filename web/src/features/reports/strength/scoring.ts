// The guess estimation of zxcvbn 4.4.2 (Dropbox, MIT: lib/scoring.js), ported to typed TypeScript:
// the guess counts of each pattern and `most_guessable_match_sequence`. Feedback and crack times are
// left out. See strength/README.md for the licence.
import type { Graph, Match, StrengthContext } from './matching';

const BRUTEFORCE_CARDINALITY = 10;
const MIN_GUESSES_BEFORE_GROWING_SEQUENCE = 10_000;
const MIN_SUBMATCH_GUESSES_SINGLE_CHAR = 10;
const MIN_SUBMATCH_GUESSES_MULTI_CHAR = 50;
const MIN_YEAR_SPACE = 20;

export function averageDegree(graph: Graph): number {
  const keys = Object.keys(graph);
  let total = 0;
  for (const key of keys) total += (graph[key] ?? []).filter((n) => n).length;
  return total / keys.length;
}

function nCk(n: number, k: number): number {
  if (k > n) return 0;
  if (k === 0) return 1;
  let r = 1;
  for (let d = 1; d <= k; d += 1) {
    r *= n;
    r /= d;
    n -= 1;
  }
  return r;
}

export function log10(n: number): number {
  return Math.log(n) / Math.log(10);
}

function factorial(n: number): number {
  if (n < 2) return 1;
  let f = 1;
  for (let i = 2; i <= n; i += 1) f *= i;
  return f;
}

export interface Analysis {
  password: string;
  guesses: number;
  guessesLog10: number;
  sequence: Match[];
}

// Entries are kept by sequence length. Integer keys of an object are walked in ascending order, which
// is the order the original relies on when it breaks ties.
type ByLength<T> = Record<number, T>;

function lengths<T>(table: ByLength<T>): number[] {
  return Object.keys(table).map(Number);
}

export function mostGuessableMatchSequence(password: string, matches: Match[], ctx: StrengthContext): Analysis {
  const n = password.length;
  const matchesByJ: Match[][] = Array.from({ length: n }, () => []);
  for (const m of matches) matchesByJ[m.j]?.push(m);
  for (const list of matchesByJ) list.sort((a, b) => a.i - b.i);

  const optimal = {
    m: Array.from({ length: n }, (): ByLength<Match> => ({})),
    pi: Array.from({ length: n }, (): ByLength<number> => ({})),
    g: Array.from({ length: n }, (): ByLength<number> => ({})),
  };

  const update = (m: Match, l: number): void => {
    const k = m.j;
    let pi = estimateGuesses(m, password, ctx);
    if (l > 1) pi *= optimal.pi[m.i - 1]?.[l - 1] ?? 0;
    const g = factorial(l) * pi + MIN_GUESSES_BEFORE_GROWING_SEQUENCE ** (l - 1);
    const gk = optimal.g[k];
    if (!gk) return;
    for (const competing of lengths(gk)) {
      if (competing > l) continue;
      if ((gk[competing] ?? Infinity) <= g) return;
    }
    gk[l] = g;
    const mk = optimal.m[k];
    if (mk) mk[l] = m;
    const pk = optimal.pi[k];
    if (pk) pk[l] = pi;
  };

  const makeBruteforceMatch = (i: number, j: number): Match => ({
    pattern: 'bruteforce',
    token: password.slice(i, j + 1),
    i,
    j,
  });

  const bruteforceUpdate = (k: number): void => {
    update(makeBruteforceMatch(0, k), 1);
    for (let i = 1; i <= k; i += 1) {
      const m = makeBruteforceMatch(i, k);
      const previous = optimal.m[i - 1] ?? {};
      for (const l of lengths(previous)) {
        if (previous[l]?.pattern === 'bruteforce') continue;
        update(m, l + 1);
      }
    }
  };

  for (let k = 0; k < n; k += 1) {
    for (const m of matchesByJ[k] ?? []) {
      if (m.i > 0) {
        for (const l of lengths(optimal.m[m.i - 1] ?? {})) update(m, l + 1);
      } else {
        update(m, 1);
      }
    }
    bruteforceUpdate(k);
  }

  const sequence: Match[] = [];
  if (n > 0) {
    let k = n - 1;
    let l = 0;
    let best = Infinity;
    const last = optimal.g[k] ?? {};
    for (const candidate of lengths(last)) {
      const g = last[candidate] ?? Infinity;
      if (g < best) {
        l = candidate;
        best = g;
      }
    }
    while (k >= 0) {
      const m = optimal.m[k]?.[l];
      if (!m) break;
      sequence.unshift(m);
      k = m.i - 1;
      l -= 1;
    }
  }
  const guesses = n === 0 ? 1 : (optimal.g[n - 1]?.[sequence.length] ?? 1);
  return { password, guesses, guessesLog10: log10(guesses), sequence };
}

export function estimateGuesses(match: Match, password: string, ctx: StrengthContext): number {
  if (match.guesses !== undefined) return match.guesses;
  let minGuesses = 1;
  if (match.token.length < password.length) {
    minGuesses = match.token.length === 1 ? MIN_SUBMATCH_GUESSES_SINGLE_CHAR : MIN_SUBMATCH_GUESSES_MULTI_CHAR;
  }
  let guesses: number;
  switch (match.pattern) {
    case 'bruteforce':
      guesses = bruteforceGuesses(match);
      break;
    case 'dictionary':
      guesses = dictionaryGuesses(match);
      break;
    case 'spatial':
      guesses = spatialGuesses(match, ctx);
      break;
    case 'repeat':
      guesses = (match.baseGuesses ?? 0) * (match.repeatCount ?? 0);
      break;
    case 'sequence':
      guesses = sequenceGuesses(match);
      break;
    case 'regex':
      guesses = regexGuesses(match, ctx);
      break;
    case 'date':
      guesses = dateGuesses(match, ctx);
      break;
  }
  match.guesses = Math.max(guesses, minGuesses);
  return match.guesses;
}

function bruteforceGuesses(match: Match): number {
  let guesses = BRUTEFORCE_CARDINALITY ** match.token.length;
  if (guesses === Number.POSITIVE_INFINITY) guesses = Number.MAX_VALUE;
  const minGuesses =
    match.token.length === 1 ? MIN_SUBMATCH_GUESSES_SINGLE_CHAR + 1 : MIN_SUBMATCH_GUESSES_MULTI_CHAR + 1;
  return Math.max(guesses, minGuesses);
}

function sequenceGuesses(match: Match): number {
  const first = match.token.charAt(0);
  let base: number;
  if (['a', 'A', 'z', 'Z', '0', '1', '9'].includes(first)) base = 4;
  else base = /\d/.test(first) ? 10 : 26;
  if (!match.ascending) base *= 2;
  return base * match.token.length;
}

function regexGuesses(match: Match, ctx: StrengthContext): number {
  // Only `recent_year` is a pattern here.
  const yearSpace = Math.abs(parseInt(match.regexMatch ?? '', 10) - ctx.referenceYear);
  return Math.max(yearSpace, MIN_YEAR_SPACE);
}

function dateGuesses(match: Match, ctx: StrengthContext): number {
  const yearSpace = Math.max(Math.abs((match.year ?? 0) - ctx.referenceYear), MIN_YEAR_SPACE);
  let guesses = yearSpace * 365;
  if (match.separator) guesses *= 4;
  return guesses;
}

function spatialGuesses(match: Match, ctx: StrengthContext): number {
  const keyboard = match.graph === 'qwerty' || match.graph === 'dvorak';
  const s = keyboard ? ctx.keyboardStartingPositions : ctx.keypadStartingPositions;
  const d = keyboard ? ctx.keyboardAverageDegree : ctx.keypadAverageDegree;
  let guesses = 0;
  const L = match.token.length;
  const t = match.turns ?? 0;
  for (let i = 2; i <= L; i += 1) {
    const possibleTurns = Math.min(t, i - 1);
    for (let j = 1; j <= possibleTurns; j += 1) {
      guesses += nCk(i - 1, j - 1) * s * d ** j;
    }
  }
  if (match.shiftedCount) {
    const S = match.shiftedCount;
    const U = match.token.length - match.shiftedCount;
    if (S === 0 || U === 0) {
      guesses *= 2;
    } else {
      let shifted = 0;
      for (let i = 1; i <= Math.min(S, U); i += 1) shifted += nCk(S + U, i);
      guesses *= shifted;
    }
  }
  return guesses;
}

function dictionaryGuesses(match: Match): number {
  const base = match.rank ?? 0;
  match.baseGuesses = base;
  return base * uppercaseVariations(match) * l33tVariations(match) * (match.reversed ? 2 : 1);
}

const START_UPPER = /^[A-Z][^A-Z]+$/;
const END_UPPER = /^[^A-Z]+[A-Z]$/;
const ALL_UPPER = /^[^a-z]+$/;
const ALL_LOWER = /^[^A-Z]+$/;

function uppercaseVariations(match: Match): number {
  const word = match.token;
  if (ALL_LOWER.test(word) || word.toLowerCase() === word) return 1;
  for (const regex of [START_UPPER, END_UPPER, ALL_UPPER]) {
    if (regex.test(word)) return 2;
  }
  const chars = word.split('');
  const U = chars.filter((chr) => /[A-Z]/.test(chr)).length;
  const L = chars.filter((chr) => /[a-z]/.test(chr)).length;
  let variations = 0;
  for (let i = 1; i <= Math.min(U, L); i += 1) variations += nCk(U + L, i);
  return variations;
}

function l33tVariations(match: Match): number {
  if (!match.l33t) return 1;
  let variations = 1;
  for (const [subbed, unsubbed] of Object.entries(match.sub ?? {})) {
    const chars = match.token.toLowerCase().split('');
    const S = chars.filter((chr) => chr === subbed).length;
    const U = chars.filter((chr) => chr === unsubbed).length;
    if (S === 0 || U === 0) {
      variations *= 2;
    } else {
      const p = Math.min(U, S);
      let possibilities = 0;
      for (let i = 1; i <= p; i += 1) possibilities += nCk(U + S, i);
      variations *= possibilities;
    }
  }
  return variations;
}
