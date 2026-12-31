// The samples authfi.io shows (examples/site): each file runs as written, against the real framework.
// Only AuthFI is a stand-in. The model asks for a tool a person must approve, so each run proves the
// model, the tool, the wait for the decision and, where the adapter exports them, the steps.
//
// authfi.io shows the lines between `site:begin` and `site:end`, cut from a copy of each file that it holds
// byte for byte with its sha256, so a changed sample is changed there too.

import { readdirSync, readFileSync, rmSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { exportPKCS8, generateKeyPair } from 'jose';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { AgentKey } from '../../src/agents/agent-key.js';
import { Secret } from '../../src/core/secret.js';
import { AGENT_ID, FakeAS } from '../support/fake-as.js';
import { CONTENTS, FakeGateway } from '../support/fake-gateway.js';
import { json, type Recorded } from '../support/fake-fetch.js';

const SITE = join(import.meta.dirname, '../../examples/site');
const ARGS = { repoName: 'pallets/itsdangerous' };

interface ChatBody {
  messages: { role: string }[];
  tools?: { function: { name: string } }[];
}

let dir: string;
let person: NodeJS.Timeout | undefined;

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), 'authfi-site-'));
});

afterEach(() => {
  clearInterval(person);
  vi.unstubAllGlobals();
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
  rmSync(dir, { recursive: true, force: true });
});

/** A project the sample's `connect()` finds in its environment, and a person who approves what waits. */
async function project() {
  const pair = await generateKeyPair('ES256', { extractable: true });
  const pem = await exportPKCS8(pair.privateKey);
  const keyFile = join(dir, 'agent.pem');
  writeFileSync(keyFile, pem, { mode: 0o600 });
  const key = await AgentKey.fromPem(new Secret(pem), { kid: 'k1' });
  const as = await FakeAS.create(key);
  const gw = new FakeGateway(as);
  const spans: Recorded[] = [];
  as.t.fake.on('POST', `${as.issuer}/gateway/otlp/v1/traces`, (r) => {
    spans.push(r);
    return new Response(new Uint8Array(), { headers: { 'content-type': 'application/x-protobuf' } });
  });
  vi.stubEnv('AUTHFI_ISSUER', as.issuer);
  vi.stubEnv('AUTHFI_AGENT_ID', AGENT_ID);
  vi.stubEnv('AUTHFI_AGENT_KID', 'k1');
  vi.stubEnv('AUTHFI_AGENT_KEY_FILE', keyFile);
  vi.stubEnv('APPROVAL_SECRET', 's'.repeat(32));
  vi.stubGlobal('fetch', as.t.fake.fetch);
  const printed = vi.spyOn(console, 'log').mockImplementation(() => {});
  person = setInterval(() => {
    for (const id of gw.pending()) gw.decide(id, 'approved');
  }, 100);
  return { as, gw, spans, printed };
}

const approvedCall = [{ tool: 'deepwiki.read_wiki_contents', args: ARGS }];

describe('the samples authfi.io shows', () => {
  it('each have a case here and no line too long for a phone', () => {
    const files = readdirSync(SITE).filter((f) => f.endsWith('.ts'));
    expect(files.sort()).toEqual(['menu-writer.ts', 'size-guide.ts']);
    for (const file of files) {
      const long = readFileSync(join(SITE, file), 'utf8')
        .split('\n')
        .filter((line) => line.length > 62);
      expect(long, file).toEqual([]);
    }
  });

  it('size-guide: Vercel AI runs the model, a held tool once approved, and sends the steps', async () => {
    const t = await project();
    t.gw.modelScript = (body) => {
      const asked = JSON.stringify(body.messages).includes('tool_result');
      if (asked) return { content: [{ type: 'text', text: 'All done.' }], stop_reason: 'end_turn' };
      const name = body.tools!.find((tool) => tool.name.endsWith(CONTENTS))!.name;
      return { content: [{ type: 'tool_use', id: 'toolu_1', name, input: ARGS }], stop_reason: 'tool_use' };
    };

    await import('../../examples/site/size-guide.js');

    expect(t.printed).toHaveBeenCalledWith('All done.');
    expect(t.gw.modelRequests).toHaveLength(2);
    expect(t.gw.approvals.size).toBe(1);
    expect(t.gw.executed).toEqual(approvedCall);
    expect(t.spans.length).toBeGreaterThan(0);
  }, 60_000);

  it('menu-writer: Mastra runs the model and a held tool once approved', async () => {
    const t = await project();
    const chats: ChatBody[] = [];
    t.as.t.fake.on('POST', `${t.as.issuer}/gateway/llm/v1/chat/completions`, (r) => {
      const body = JSON.parse(r.body) as ChatBody;
      chats.push(body);
      const answered = body.messages.some((m) => m.role === 'tool');
      const name = body.tools!.find((tool) => tool.function.name.endsWith(CONTENTS))!.function.name;
      const message = answered
        ? { role: 'assistant', content: 'All done.' }
        : {
            role: 'assistant',
            content: null,
            tool_calls: [
              { id: 'call_1', type: 'function', function: { name, arguments: JSON.stringify(ARGS) } },
            ],
          };
      return json({
        id: 'chatcmpl-1',
        object: 'chat.completion',
        created: 0,
        model: 'gpt-5-mini',
        choices: [{ index: 0, message, finish_reason: answered ? 'stop' : 'tool_calls' }],
        usage: { prompt_tokens: 3, completion_tokens: 2, total_tokens: 5 },
      });
    });

    await import('../../examples/site/menu-writer.js');

    expect(t.printed).toHaveBeenCalledWith('All done.');
    expect(chats).toHaveLength(2);
    expect(t.gw.approvals.size).toBe(1);
    expect(t.gw.executed).toEqual(approvedCall);
  }, 60_000);
});
