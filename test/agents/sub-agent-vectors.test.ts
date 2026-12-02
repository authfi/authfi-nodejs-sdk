import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import doc from '../../conformance/subagents.json' with { type: 'json' };
import { ConfigurationError } from '../../src/core/errors.js';
import type { HttpResponse } from '../../src/core/transport.js';
import { parseSubAgent, parseSubAgentRenewal, subAgentBody } from '../../src/agents/sub-agent.js';

// The sub-agent conformance vectors (conformance/subagents.json), identical in every SDK: the platform's own wire
// shapes for the request body, the answer to a spawn and the answer to a renewal (which names no lineage).

const ENDPOINT = `https://x.example${doc.path}`;

interface Case {
  name: string;
  status: number;
  body: unknown;
  agent_id?: string;
  expect: { valid: boolean; code?: string } & Record<string, unknown>;
}

const response = (c: Case): HttpResponse => ({
  status: c.status,
  headers: new Headers({ 'content-type': 'application/json' }),
  body: new TextEncoder().encode(JSON.stringify(c.body)),
  url: ENDPOINT,
  requestId: 'r',
  platformRequestId: undefined,
  runId: undefined,
  droppedHeader: undefined,
});

const rest = (expect: Case['expect']): Record<string, unknown> => {
  const { valid: _valid, code: _code, ...fields } = expect;
  return fields;
};

describe('sub-agent conformance vectors', () => {
  it('are the file that was published', () => {
    const bytes = readFileSync(new URL('../../conformance/subagents.json', import.meta.url));
    const recorded = readFileSync(
      new URL('../../conformance/subagents.json.sha256', import.meta.url),
      'utf8',
    ).split(/\s+/u)[0];
    expect(createHash('sha256').update(bytes).digest('hex')).toBe(recorded);
  });

  describe('requests', () => {
    for (const c of doc.requests as {
      name: string;
      call: {
        name: string;
        profile: string;
        permissions: string[];
        audience?: string;
        framework?: string;
      };
      body?: unknown;
      refused?: boolean;
    }[]) {
      it(c.name, () => {
        if (c.refused === true) {
          expect(() => subAgentBody(c.call, undefined)).toThrow(ConfigurationError);
          return;
        }
        expect(JSON.parse(subAgentBody(c.call, undefined))).toEqual(c.body);
      });
    }
  });

  describe('answers to a spawn', () => {
    for (const c of doc.spawn_answers as Case[]) {
      it(c.name, () => {
        if (!c.expect.valid) {
          const failure = (): unknown => parseSubAgent(response(c), ENDPOINT);
          if (c.expect.code === undefined) {
            expect(failure).toThrow(expect.objectContaining({ code: 'response_invalid' }));
          } else {
            expect(failure).toThrow(expect.objectContaining({ code: c.expect.code }));
          }
          return;
        }
        const { grant, token } = parseSubAgent(response(c), ENDPOINT);
        expect({
          agent_id: grant.agentId,
          parent_agent_id: grant.parentAgentId,
          root_agent_id: grant.rootAgentId,
          depth: grant.depth,
          chain: [...grant.chain],
          capabilities: [...grant.capabilities],
          profile: grant.profile,
          profile_check: grant.profileCheck,
          cfg_ver: grant.cfgVer,
          scope: grant.scope,
          expires_in: grant.expiresIn,
        }).toEqual(rest(c.expect));
        expect(typeof grant.cfgVer).toBe('number');
        expect(token.reveal()).not.toBe('');
      });
    }
  });

  describe('answers to a renewal', () => {
    for (const c of doc.renewal_answers as Case[]) {
      it(c.name, () => {
        if (!c.expect.valid) {
          const failure = (): unknown => parseSubAgentRenewal(response(c), ENDPOINT, c.agent_id!);
          if (c.expect.code === undefined) {
            expect(failure).toThrow(expect.objectContaining({ code: 'response_invalid' }));
          } else {
            expect(failure).toThrow(expect.objectContaining({ code: c.expect.code }));
          }
          return;
        }
        const renewal = parseSubAgentRenewal(response(c), ENDPOINT, c.agent_id!);
        expect({
          capabilities: [...renewal.capabilities],
          cfg_ver: renewal.cfgVer,
          scope: renewal.scope,
          token_type: renewal.tokenType,
          expires_in: renewal.expiresIn,
        }).toEqual(rest(c.expect));
        expect(renewal.token.reveal()).not.toBe('');
      });
    }
  });
});
