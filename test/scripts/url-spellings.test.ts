import { readdirSync, readFileSync } from 'node:fs';
import { join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

const ROOT = fileURLToPath(new URL('../..', import.meta.url));

const RETIRED = new RegExp(
  [
    String.raw`(?<![\w-])api\.authfi\.io`,
    String.raw`scim\.authfi\.io|dev\.authfi\.|authfi\.app\b`,
    String.raw`authfi\.(io|example)\/(mcp|llm|a2a|otlp|v1|authorize|token|userinfo|login)\b`,
    String.raw`(issuer|ISSUER)[>})]+\/(mcp|llm|a2a|otlp|v1)\b`,
    String.raw`\/apis\/regional\/v1\/agents\/`,
  ].join('|'),
);

// Files that name a retired spelling on purpose: each one asserts that it is refused.
const ON_PURPOSE = new Set(['test/scripts/url-spellings.test.ts', 'test/verify/verifier.test.ts']);

const files = (dir: string): string[] =>
  readdirSync(join(ROOT, dir), { withFileTypes: true }).flatMap((entry) => {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) return entry.name === 'node_modules' ? [] : files(path);
    return /\.(ts|md|json|example)$/.test(entry.name) ? [path] : [];
  });

describe('URL spellings', () => {
  it('names no retired one in the source, the documents, the examples or the tests', () => {
    const found = ['src', 'docs', 'examples', 'test']
      .flatMap(files)
      .concat('README.md')
      .filter((path) => !ON_PURPOSE.has(relative('.', path).replaceAll('\\', '/')))
      .flatMap((path) =>
        readFileSync(join(ROOT, path), 'utf8')
          .split('\n')
          .flatMap((line, i) => (RETIRED.test(line) ? [`${path}:${i + 1}: ${line.trim()}`] : [])),
      );
    expect(found).toEqual([]);
  });
});
