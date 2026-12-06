// The matchers of zxcvbn 4.4.2 (Dropbox, MIT: lib/matching.js), ported to typed TypeScript: dictionary,
// reversed dictionary, l33t, spatial, repeat, sequence, regex (recent_year) and date. Matching
// works on UTF-16 code units, as the JavaScript original does, so a string is never split by code point.
// The order of the matchers, of the dictionaries and of the matches is the original's: the guess
// search breaks ties by it. See strength/README.md for the licence.
import { mostGuessableMatchSequence } from './scoring';

export type Graph = Record<string, Array<string | null>>;

/** What the matchers and the scorer read besides the password: the loaded data and the year. */
export interface StrengthContext {
  /** Ranked dictionaries in the order zxcvbn walks them; `user_inputs` is last. */
  dictionaries: ReadonlyArray<readonly [string, ReadonlyMap<string, number>]>;
  graphs: ReadonlyArray<readonly [string, Graph]>;
  keyboardAverageDegree: number;
  keypadAverageDegree: number;
  keyboardStartingPositions: number;
  keypadStartingPositions: number;
  referenceYear: number;
}

export type Pattern = 'dictionary' | 'spatial' | 'repeat' | 'sequence' | 'regex' | 'date' | 'bruteforce';

export interface Match {
  pattern: Pattern;
  i: number;
  j: number;
  token: string;
  guesses?: number;
  // dictionary
  matchedWord?: string;
  rank?: number;
  dictionaryName?: string;
  reversed?: boolean;
  l33t?: boolean;
  sub?: Record<string, string>;
  // spatial
  graph?: string;
  turns?: number;
  shiftedCount?: number;
  // repeat
  baseToken?: string;
  baseGuesses?: number;
  repeatCount?: number;
  // sequence
  ascending?: boolean;
  // regex
  regexName?: string;
  regexMatch?: string;
  // date
  separator?: string;
  year?: number;
  month?: number;
  day?: number;
}

const L33T_TABLE: ReadonlyArray<readonly [string, readonly string[]]> = [
  ['a', ['4', '@']],
  ['b', ['8']],
  ['c', ['(', '{', '[', '<']],
  ['e', ['3']],
  ['g', ['6', '9']],
  ['i', ['1', '!', '|']],
  ['l', ['1', '|', '7']],
  ['o', ['0']],
  ['s', ['$', '5']],
  ['t', ['+', '7']],
  ['x', ['%']],
  ['z', ['2']],
];

const DATE_MAX_YEAR = 2050;
const DATE_MIN_YEAR = 1000;
const DATE_SPLITS: Record<number, ReadonlyArray<readonly [number, number]>> = {
  4: [[1, 2], [2, 3]],
  5: [[1, 3], [2, 3]],
  6: [[1, 2], [2, 4], [4, 5]],
  7: [[1, 3], [2, 3], [4, 5], [4, 6]],
  8: [[2, 4], [4, 6]],
};
const MAX_DELTA = 5;
const SHIFTED = /[~!@#$%^&*()_+QWERTYUIOP{}|ASDFGHJKL:"ZXCVBNM<>?]/;

function sorted(matches: Match[]): Match[] {
  return matches.sort((a, b) => a.i - b.i || a.j - b.j);
}

/** A dictionary of words to their rank. A word listed twice keeps its later rank, as zxcvbn does. */
export function buildRankedDictionary(words: readonly string[]): Map<string, number> {
  const out = new Map<string, number>();
  words.forEach((word, index) => out.set(word, index + 1));
  return out;
}

export function omnimatch(password: string, ctx: StrengthContext): Match[] {
  const matches: Match[] = [];
  for (const found of [
    dictionaryMatch(password, ctx.dictionaries),
    reverseDictionaryMatch(password, ctx.dictionaries),
    l33tMatch(password, ctx.dictionaries),
    spatialMatch(password, ctx.graphs),
    repeatMatch(password, ctx),
    sequenceMatch(password),
    regexMatch(password),
    dateMatch(password, ctx.referenceYear),
  ]) {
    for (const match of found) matches.push(match);
  }
  return sorted(matches);
}

export function dictionaryMatch(password: string, dictionaries: StrengthContext['dictionaries']): Match[] {
  const matches: Match[] = [];
  const length = password.length;
  const lower = password.toLowerCase();
  for (const [name, ranked] of dictionaries) {
    for (let i = 0; i < length; i += 1) {
      for (let j = i; j < length; j += 1) {
        const word = lower.slice(i, j + 1);
        const rank = ranked.get(word);
        if (rank !== undefined) {
          matches.push({
            pattern: 'dictionary',
            i,
            j,
            token: password.slice(i, j + 1),
            matchedWord: word,
            rank,
            dictionaryName: name,
            reversed: false,
            l33t: false,
          });
        }
      }
    }
  }
  return sorted(matches);
}

function reverseUnits(text: string): string {
  return text.split('').reverse().join('');
}

export function reverseDictionaryMatch(password: string, dictionaries: StrengthContext['dictionaries']): Match[] {
  const matches = dictionaryMatch(reverseUnits(password), dictionaries);
  for (const match of matches) {
    match.token = reverseUnits(match.token);
    match.reversed = true;
    const i = password.length - 1 - match.j;
    const j = password.length - 1 - match.i;
    match.i = i;
    match.j = j;
  }
  return sorted(matches);
}

type Sub = Array<[string, string]>;

function relevantL33tSubtable(password: string): Array<[string, string[]]> {
  const present = new Set(password.split(''));
  const out: Array<[string, string[]]> = [];
  for (const [letter, subs] of L33T_TABLE) {
    const relevant = subs.filter((sub) => present.has(sub));
    if (relevant.length > 0) out.push([letter, relevant]);
  }
  return out;
}

function enumerateL33tSubs(table: ReadonlyArray<readonly [string, readonly string[]]>): Array<Record<string, string>> {
  let subs: Sub[] = [[]];
  // zxcvbn's own de-duplication, label and all: it sorts and labels by the text of each pair and its position.
  const dedup = (list: Sub[]): Sub[] => {
    const seen = new Set<string>();
    const out: Sub[] = [];
    for (const sub of list) {
      const items = sub.map((pair, index) => `${pair[0]},${pair[1]},${index}`).sort();
      const label = items.map((item, index) => `${item},${index}`).join('-');
      if (!seen.has(label)) {
        seen.add(label);
        out.push(sub);
      }
    }
    return out;
  };
  const helper = (rest: ReadonlyArray<readonly [string, readonly string[]]>): void => {
    const first = rest[0];
    if (!first) return;
    const [firstKey, chars] = first;
    const next: Sub[] = [];
    for (const l33tChr of chars) {
      for (const sub of subs) {
        const dup = sub.findIndex((pair) => pair[0] === l33tChr);
        if (dup === -1) {
          next.push([...sub, [l33tChr, firstKey]]);
        } else {
          const alternative = sub.slice();
          alternative.splice(dup, 1);
          alternative.push([l33tChr, firstKey]);
          next.push(sub);
          next.push(alternative);
        }
      }
    }
    subs = dedup(next);
    helper(rest.slice(1));
  };
  helper(table);
  return subs.map((sub) => {
    const dict: Record<string, string> = {};
    for (const [l33tChr, chr] of sub) dict[l33tChr] = chr;
    return dict;
  });
}

function translate(text: string, map: Record<string, string>): string {
  return text
    .split('')
    .map((chr) => (Object.hasOwn(map, chr) ? (map[chr] as string) : chr))
    .join('');
}

export function l33tMatch(password: string, dictionaries: StrengthContext['dictionaries']): Match[] {
  const matches: Match[] = [];
  for (const sub of enumerateL33tSubs(relevantL33tSubtable(password))) {
    if (Object.keys(sub).length === 0) break;
    const subbed = translate(password, sub);
    for (const match of dictionaryMatch(subbed, dictionaries)) {
      const token = password.slice(match.i, match.j + 1);
      if (token.toLowerCase() === match.matchedWord) continue;
      const matchSub: Record<string, string> = {};
      for (const [subbedChr, chr] of Object.entries(sub)) {
        if (token.includes(subbedChr)) matchSub[subbedChr] = chr;
      }
      match.l33t = true;
      match.token = token;
      match.sub = matchSub;
      matches.push(match);
    }
  }
  return sorted(matches.filter((match) => match.token.length > 1));
}

export function spatialMatch(password: string, graphs: StrengthContext['graphs']): Match[] {
  const matches: Match[] = [];
  for (const [name, graph] of graphs) {
    for (const match of spatialMatchHelper(password, graph, name)) matches.push(match);
  }
  return sorted(matches);
}

function spatialMatchHelper(password: string, graph: Graph, graphName: string): Match[] {
  const matches: Match[] = [];
  let i = 0;
  while (i < password.length - 1) {
    let j = i + 1;
    let lastDirection: number | null = null;
    let turns = 0;
    let shiftedCount = (graphName === 'qwerty' || graphName === 'dvorak') && SHIFTED.test(password.charAt(i)) ? 1 : 0;
    for (;;) {
      const prev = password.charAt(j - 1);
      let found = false;
      let foundDirection = -1;
      let currentDirection = -1;
      const adjacents = Object.hasOwn(graph, prev) ? (graph[prev] ?? []) : [];
      if (j < password.length) {
        const current = password.charAt(j);
        for (const adj of adjacents) {
          currentDirection += 1;
          if (adj && adj.indexOf(current) !== -1) {
            found = true;
            foundDirection = currentDirection;
            if (adj.indexOf(current) === 1) shiftedCount += 1;
            if (lastDirection !== foundDirection) {
              turns += 1;
              lastDirection = foundDirection;
            }
            break;
          }
        }
      }
      if (found) {
        j += 1;
      } else {
        if (j - i > 2) {
          matches.push({ pattern: 'spatial', i, j: j - 1, token: password.slice(i, j), graph: graphName, turns, shiftedCount });
        }
        i = j;
        break;
      }
    }
  }
  return matches;
}

export function repeatMatch(password: string, ctx: StrengthContext): Match[] {
  const matches: Match[] = [];
  const greedy = /(.+)\1+/g;
  const lazy = /(.+?)\1+/g;
  const lazyAnchored = /^(.+?)\1+$/;
  let lastIndex = 0;
  while (lastIndex < password.length) {
    greedy.lastIndex = lastIndex;
    lazy.lastIndex = lastIndex;
    const greedyMatch = greedy.exec(password);
    const lazyMatch = lazy.exec(password);
    if (greedyMatch === null || lazyMatch === null) break;
    let match: RegExpExecArray;
    let baseToken: string;
    if (greedyMatch[0].length > lazyMatch[0].length) {
      match = greedyMatch;
      baseToken = lazyAnchored.exec(match[0])?.[1] ?? match[1] ?? '';
    } else {
      match = lazyMatch;
      baseToken = match[1] ?? '';
    }
    const i = match.index;
    const j = match.index + match[0].length - 1;
    const base = mostGuessableMatchSequence(baseToken, omnimatch(baseToken, ctx), ctx);
    matches.push({
      pattern: 'repeat',
      i,
      j,
      token: match[0],
      baseToken,
      baseGuesses: base.guesses,
      repeatCount: match[0].length / baseToken.length,
    });
    lastIndex = j + 1;
  }
  return matches;
}

export function sequenceMatch(password: string): Match[] {
  if (password.length === 1) return [];
  const result: Match[] = [];
  const update = (i: number, j: number, delta: number): void => {
    if (j - i > 1 || Math.abs(delta) === 1) {
      const size = Math.abs(delta);
      if (size > 0 && size <= MAX_DELTA) {
        const token = password.slice(i, j + 1);
        result.push({ pattern: 'sequence', i, j, token, ascending: delta > 0 });
      }
    }
  };
  let i = 0;
  let lastDelta: number | null = null;
  for (let k = 1; k < password.length; k += 1) {
    const delta = password.charCodeAt(k) - password.charCodeAt(k - 1);
    if (lastDelta === null) lastDelta = delta;
    if (delta === lastDelta) continue;
    const j = k - 1;
    update(i, j, lastDelta);
    i = j;
    lastDelta = delta;
  }
  if (lastDelta !== null) update(i, password.length - 1, lastDelta);
  return result;
}

export function regexMatch(password: string): Match[] {
  const matches: Match[] = [];
  const regex = /19\d\d|200\d|201\d/g;
  let found: RegExpExecArray | null;
  while ((found = regex.exec(password)) !== null) {
    matches.push({
      pattern: 'regex',
      token: found[0],
      i: found.index,
      j: found.index + found[0].length - 1,
      regexName: 'recent_year',
      regexMatch: found[0],
    });
  }
  return sorted(matches);
}

interface Dmy {
  year: number;
  month: number;
  day: number;
}

export function dateMatch(password: string, referenceYear: number): Match[] {
  const matches: Match[] = [];
  const noSeparator = /^\d{4,8}$/;
  const withSeparator = /^(\d{1,4})([\s/\\_.-])(\d{1,2})\2(\d{1,4})$/;
  for (let i = 0; i <= password.length - 4; i += 1) {
    for (let j = i + 3; j <= i + 7; j += 1) {
      if (j >= password.length) break;
      const token = password.slice(i, j + 1);
      if (!noSeparator.test(token)) continue;
      const candidates: Dmy[] = [];
      for (const [k, l] of DATE_SPLITS[token.length] ?? []) {
        const dmy = mapIntsToDmy([parseInt(token.slice(0, k), 10), parseInt(token.slice(k, l), 10), parseInt(token.slice(l), 10)]);
        if (dmy) candidates.push(dmy);
      }
      const first = candidates[0];
      if (!first) continue;
      let best = first;
      let minDistance = Math.abs(first.year - referenceYear);
      for (const candidate of candidates.slice(1)) {
        const distance = Math.abs(candidate.year - referenceYear);
        if (distance < minDistance) {
          best = candidate;
          minDistance = distance;
        }
      }
      matches.push({ pattern: 'date', token, i, j, separator: '', year: best.year, month: best.month, day: best.day });
    }
  }
  for (let i = 0; i <= password.length - 6; i += 1) {
    for (let j = i + 5; j <= i + 9; j += 1) {
      if (j >= password.length) break;
      const token = password.slice(i, j + 1);
      const found = withSeparator.exec(token);
      if (found === null) continue;
      const dmy = mapIntsToDmy([parseInt(found[1] ?? '', 10), parseInt(found[3] ?? '', 10), parseInt(found[4] ?? '', 10)]);
      if (!dmy) continue;
      matches.push({ pattern: 'date', token, i, j, separator: found[2] ?? '', year: dmy.year, month: dmy.month, day: dmy.day });
    }
  }
  return sorted(
    matches.filter((match) => !matches.some((other) => other !== match && other.i <= match.i && other.j >= match.j)),
  );
}

function mapIntsToDmy(ints: [number, number, number]): Dmy | undefined {
  const [a, b, c] = ints;
  if (b > 31 || b <= 0) return undefined;
  let over12 = 0;
  let over31 = 0;
  let under1 = 0;
  for (const int of ints) {
    if ((int > 99 && int < DATE_MIN_YEAR) || int > DATE_MAX_YEAR) return undefined;
    if (int > 31) over31 += 1;
    if (int > 12) over12 += 1;
    if (int <= 0) under1 += 1;
  }
  if (over31 >= 2 || over12 === 3 || under1 >= 2) return undefined;
  const splits: Array<[number, [number, number]]> = [
    [c, [a, b]],
    [a, [b, c]],
  ];
  for (const [year, rest] of splits) {
    if (year >= DATE_MIN_YEAR && year <= DATE_MAX_YEAR) {
      const dm = mapIntsToDm(rest);
      return dm ? { year, month: dm.month, day: dm.day } : undefined;
    }
  }
  for (const [year, rest] of splits) {
    const dm = mapIntsToDm(rest);
    if (dm) return { year: twoToFourDigitYear(year), month: dm.month, day: dm.day };
  }
  return undefined;
}

function mapIntsToDm(ints: [number, number]): { day: number; month: number } | undefined {
  for (const [d, m] of [ints, [ints[1], ints[0]] as [number, number]]) {
    if (d >= 1 && d <= 31 && m >= 1 && m <= 12) return { day: d, month: m };
  }
  return undefined;
}

function twoToFourDigitYear(year: number): number {
  if (year > 99) return year;
  return year > 50 ? year + 1900 : year + 2000;
}
