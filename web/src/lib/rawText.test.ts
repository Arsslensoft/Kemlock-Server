// A message with a placeholder shown without its values comes out as raw ICU text ("Wait
// {seconds, plural…"). Each way that has happened is refused here, over every source file.
import { describe, expect, it } from 'vitest';

const sources = import.meta.glob<string>(['/src/**/*.{ts,tsx}', '!/src/**/*.test.{ts,tsx}', '!/src/test/**'], {
  query: '?raw',
  import: 'default',
  eager: true,
});
const catalogues = import.meta.glob<Record<string, string>>('/src/i18n/en*.json', {
  import: 'default',
  eager: true,
});

/** The ids of the messages that take a value. */
const taking = Object.values(catalogues).flatMap((messages) =>
  Object.entries(messages)
    .filter(([, text]) => /\{\s*\w+\s*[,}]/.test(text))
    .map(([id]) => id),
);

describe('messages that take a value', () => {
  it('are found', () => {
    expect(taking).toContain('error.rateLimited');
    expect(Object.keys(sources).length).toBeGreaterThan(100);
  });

  it("never drop a described failure's values", () => {
    const dropped = Object.entries(sources).filter(([, source]) =>
      /describe\w*\((?:[^()]|\([^()]*\))*\)\.id\b/.test(source),
    );
    expect(dropped.map(([file]) => file)).toEqual([]);
  });

  it('are never asked for by name with no values', () => {
    const named = new Set(taking);
    const bare: string[] = [];
    for (const [file, source] of Object.entries(sources)) {
      for (const match of source.matchAll(/\bt\(\s*'([\w.-]+)'\s*\)|\{\s*id:\s*'([\w.-]+)'\s*\}(?!\s*,\s*\{)/g)) {
        const id = match[1] ?? match[2] ?? '';
        if (named.has(id)) bare.push(`${file}: ${id}`);
      }
    }
    expect(bare).toEqual([]);
  });
});
