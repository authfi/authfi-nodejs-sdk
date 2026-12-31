import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';

const ROOT = join(__dirname, '..', '..');
// The calls and variables of a sign-in with an agent's own key.
const KEY_SIGN_IN = /agentFromEnv|AUTHFI_AGENT_KEY_FILE|AUTHFI_AGENT_PRIVATE_KEY|AUTHFI_AGENT_KID/;

function files(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    if (entry.name === 'node_modules') return [];
    const path = join(dir, entry.name);
    return entry.isDirectory() ? files(path) : [path];
  });
}

describe('what a reader copies', () => {
  it('signs no agent in with a key file', () => {
    const shipped = [join(ROOT, 'README.md'), join(ROOT, 'MIGRATION.md'), ...files(join(ROOT, 'examples'))];
    const wrong = shipped.flatMap((path) =>
      readFileSync(path, 'utf8')
        .split('\n')
        .flatMap((line, i) => (KEY_SIGN_IN.test(line) ? [`${path.slice(ROOT.length + 1)}:${i + 1}`] : [])),
    );
    expect(wrong, 'use instanceFromEnv or connect()').toEqual([]);
  });
});
