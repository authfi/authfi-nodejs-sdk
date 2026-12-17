import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';

const ROOT = join(import.meta.dirname, '..', '..');
const PRIVATE = new RegExp(
  ['authfi-' + 'regional', 'authfi-' + 'global', 'authfi-' + 'team-skills', String.raw`mcp#\d`].join('|'),
);

/** Every file under `dir`, whatever its type, skipping build output and dependencies. */
function files(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    if (name === 'node_modules' || name === 'dist' || name === '.git') return [];
    const path = join(dir, name);
    return statSync(path).isDirectory() ? files(path) : [path];
  });
}

describe('the public repository', () => {
  it('names no private repository in any source, test, fixture or doc file', () => {
    const roots = ['src', 'test', 'testdata', 'docs', 'examples', 'scripts', 'conformance'].map((d) =>
      join(ROOT, d),
    );
    const top = ['README.md', 'CHANGELOG.md', 'MIGRATION.md', 'SECURITY.md'].map((f) => join(ROOT, f));
    const found: string[] = [];
    for (const path of [
      ...roots.flatMap((r) => (statSync(r, { throwIfNoEntry: false }) ? files(r) : [])),
      ...top,
    ]) {
      if (path.endsWith('public-files.test.ts')) continue;
      const hit = PRIVATE.exec(readFileSync(path, 'utf8'));
      if (hit !== null) found.push(`${path.slice(ROOT.length + 1)}: ${hit[0]}`);
    }
    expect(found).toEqual([]);
  });
});
