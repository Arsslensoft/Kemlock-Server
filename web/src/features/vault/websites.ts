// A login's websites, each with its own match rule. The item JSON holds them the way the
// Klavidor app writes them (mobile/test/fixtures/logins/sync-with-uris.json): `uris` is a list of
// `{ uri, match? }` where `match` is the rule number (absent is Default), and `websites`
// lists the hosts. The web vault's own `urls` is kept in step so older readers still see them.
// Reading tolerates any of the three.
import type { MessageId } from '@/i18n';
import { normaliseWebsite } from '@/features/reports/sites';
import { hostOfWebsite, registrableDomain } from '@/lib/psl';
import type { ItemData } from './vault';

export type MatchRule = 'default' | 'domain' | 'host' | 'exact' | 'startsWith' | 'regex' | 'never';

export const MATCH_RULES: MatchRule[] = [
  'default',
  'domain',
  'host',
  'exact',
  'never',
  'startsWith',
  'regex',
];

export interface WebsiteRule {
  uri: string;
  match: MatchRule;
  /**
   * The stored `uris` entry, when it holds more than the form shows: other members, or a rule of a
   * later version. It is written back with what the person changed.
   */
  kept?: Record<string, unknown> | undefined;
}

const NUMBERS: Record<Exclude<MatchRule, 'default'>, number> = {
  domain: 0,
  host: 1,
  startsWith: 2,
  exact: 3,
  regex: 4,
  never: 5,
};

/** The `WebsiteMatch` number a rule is stored as; null for the default, which is stored as no number. */
export function matchNumber(rule: MatchRule): number | null {
  return rule === 'default' ? null : NUMBERS[rule];
}

function ruleOfNumber(value: unknown): MatchRule {
  if (typeof value === 'number') {
    const found = (Object.keys(NUMBERS) as Array<keyof typeof NUMBERS>).find(
      (k) => NUMBERS[k] === value,
    );
    return found ?? 'default';
  }
  if (typeof value === 'string' && (MATCH_RULES as string[]).includes(value)) {
    return value as MatchRule;
  }
  return 'default';
}

/** A rule number of a later version: core keeps it and fills nowhere on it. */
function isLaterNumber(value: unknown): boolean {
  return typeof value === 'number' && !(Object.values(NUMBERS) as number[]).includes(value);
}

/** Whether the rule is one a later version wrote, left as it was (it shows as Default). */
export function isLaterRule(rule: WebsiteRule): boolean {
  return rule.match === 'default' && isLaterNumber(rule.kept?.['match']);
}

/** The `uris` entry of a rule: the stored one's other members, and a later version's rule, stay. */
function entryOf(rule: WebsiteRule): { uri: string; match?: number } {
  const entry: Record<string, unknown> = { ...rule.kept, uri: rule.uri };
  if (!isLaterRule(rule)) {
    if (rule.match === 'default') delete entry['match'];
    else entry['match'] = NUMBERS[rule.match];
  }
  return entry as { uri: string; match?: number };
}

function strings(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((v): v is string => typeof v === 'string') : [];
}

/** What tells the host of an address apart, as core's `_hostKey` does. */
function hostKey(address: string): string {
  return normaliseWebsite(address) ?? hostOfWebsite(address).toLowerCase().replace(/^www\./, '');
}

/**
 * `rules` brought in step with `websites`, the hosts the apps go by, as core's `reconcileRules`
 * does: a build of the apps may have edited that list alone. An address whose host is no longer in
 * it was removed there; a listed host no address has was added. Regular expressions, Never rules,
 * later rules and addresses with no host stay, as the list never held them. Without the list the
 * rules stand as they are.
 */
function reconciled(rules: WebsiteRule[], websites: unknown): WebsiteRule[] {
  const wanted = new Map<string, string>();
  for (const site of strings(websites)) {
    const key = hostKey(site);
    if (!wanted.has(key)) wanted.set(key, normaliseWebsite(site) ?? site);
  }
  if (wanted.size === 0) return rules;
  const held = new Set<string>();
  const kept = rules.filter((rule) => {
    if (rule.match === 'regex' || rule.match === 'never' || isLaterRule(rule)) return true;
    const key = hostKey(rule.uri);
    if (normaliseWebsite(rule.uri) !== null && !wanted.has(key)) return false;
    held.add(key);
    return true;
  });
  const added = [...wanted].filter(([key]) => !held.has(key));
  return [...kept, ...added.map(([, uri]) => ({ uri, match: 'default' as const }))];
}

/** The websites of a login, from whichever form its JSON holds. */
export function readWebsites(data: ItemData | null | undefined): WebsiteRule[] {
  if (!data) return [];
  const uris = data['uris'];
  if (Array.isArray(uris)) {
    const out: WebsiteRule[] = [];
    for (const entry of uris) {
      if (typeof entry === 'string') {
        out.push({ uri: entry, match: 'default' });
      } else if (entry && typeof entry === 'object') {
        const record = entry as Record<string, unknown>;
        const uri = record['uri'];
        if (typeof uri !== 'string') continue;
        const more =
          Object.keys(record).some((key) => key !== 'uri' && key !== 'match') || isLaterNumber(record['match']);
        out.push({ uri, match: ruleOfNumber(record['match']), ...(more ? { kept: record } : {}) });
      }
    }
    return reconciled(out, data['websites']);
  }
  const urls = strings(data['urls']);
  if (urls.length === 0) return strings(data['websites']).map((uri) => ({ uri, match: 'default' as const }));
  return reconciled(
    urls.map((uri) => ({ uri, match: 'default' as const })),
    data['websites'],
  );
}

/**
 * The fields to merge into the item: the three forms, in step. A blank website is dropped. `websites`
 * lists the hosts the rules fill on, so a regular expression and the Never rule leave it; `urls`
 * keeps the Never ones (they are the person's record) and leaves only the regular expressions out.
 *
 * The hosts are spelled as core spells them (no `www.`, Punycode): core treats `websites` as the
 * authority and drops a rule whose host it doesn't find there. An address core reads no host from
 * (a lone label, an IPv6 literal) stays in `uris` alone, as core keeps it.
 */
export function writeWebsites(rules: WebsiteRule[]): {
  uris: Array<{ uri: string; match?: number }>;
  urls: string[];
  websites: string[];
} {
  const kept = rules.map((r) => ({ ...r, uri: r.uri.trim() })).filter((r) => r.uri !== '');
  const hosts = new Set<string>();
  for (const rule of kept) {
    if (rule.match === 'regex' || rule.match === 'never' || isLaterRule(rule)) continue;
    const host = normaliseWebsite(rule.uri);
    if (host !== null) hosts.add(host);
  }
  return {
    uris: kept.map(entryOf),
    urls: kept.filter((r) => r.match !== 'regex').map((r) => r.uri),
    websites: [...hosts],
  };
}

export interface Hint {
  id: MessageId;
  values?: Record<string, string>;
}

/** What a rule does with this address, in words. */
export function hintOf(rule: WebsiteRule): Hint {
  const host = hostOfWebsite(rule.uri);
  if (host === '' && rule.match !== 'regex') return { id: 'sites.hint.empty' };
  const base = registrableDomain(host);
  switch (rule.match) {
    case 'domain':
      return { id: 'sites.hint.domain', values: { domain: base } };
    case 'host':
      return { id: 'sites.hint.host', values: { host } };
    case 'exact':
      return { id: 'sites.hint.exact', values: { host } };
    case 'startsWith':
      return { id: 'sites.hint.startsWith', values: { host } };
    case 'regex':
      return { id: 'sites.hint.regex' };
    case 'never':
      return { id: 'sites.hint.never' };
    default:
      return { id: 'sites.hint.default', values: { domain: base } };
  }
}

/** The rules that are dangerous when used carelessly. */
export function isRisky(rule: MatchRule): boolean {
  return rule === 'startsWith' || rule === 'regex';
}

/** The domains a phone's AutoFill offers this login on: it sees only a site's host. */
export function phoneDomains(rules: WebsiteRule[]): string[] {
  const out: string[] = [];
  for (const rule of rules) {
    const host = hostOfWebsite(rule.uri);
    if (host === '' || rule.match === 'never' || rule.match === 'regex') continue;
    const wide = rule.match === 'domain' || rule.match === 'default';
    const entry = wide ? registrableDomain(host) : host;
    if (!out.includes(entry)) out.push(entry);
  }
  return out;
}

const RULE_LABELS: Record<MatchRule, MessageId> = {
  default: 'sites.rule.default',
  domain: 'sites.rule.domain',
  host: 'sites.rule.host',
  exact: 'sites.rule.exact',
  never: 'sites.rule.never',
  startsWith: 'sites.rule.startsWith',
  regex: 'sites.rule.regex',
};

export function ruleLabel(rule: MatchRule): MessageId {
  return RULE_LABELS[rule];
}
