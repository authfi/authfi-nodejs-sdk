import { describe, expect, it } from 'vitest';
import { AgentKey } from '../../src/agents/agent-key.js';
import { AuthFI } from '../../src/core/project.js';
import { AGENT_ID, FakeAS } from '../support/fake-as.js';
import { json } from '../support/fake-fetch.js';
import { TestClock } from '../support/issuer.js';

const SPAWN = '/apis/regional/v1/ai/agents/subagents';

async function setup() {
  const key = await AgentKey.generate();
  const as = await FakeAS.create(key);
  const clock = new TestClock();
  clock.wall = Date.now();
  const af = new AuthFI({ issuer: as.issuer, fetch: as.t.fake.fetch, clock });
  const agent = af.agent({ agentId: AGENT_ID, key });
  const held = new Map<string, string[]>([[AGENT_ID, ['mcp:crm.read', 'mcp:crm.write']]]);
  const parents = new Map<string, string>();
  const profiles = new Set(['worker', 'reviewer']);
  const bodies: Record<string, unknown>[] = [];
  let minted = 0;

  const callerOf = (authorization: string | null): string | undefined => {
    const raw = authorization?.split(' ')[1];
    if (raw === undefined) return undefined;
    try {
      const sub = JSON.parse(Buffer.from(raw.split('.')[1] ?? '', 'base64url').toString()) as {
        sub?: string;
      };
      return sub.sub;
    } catch {
      return undefined;
    }
  };
  const chainOf = (id: string): string[] => {
    const out: string[] = [];
    let at = id;
    while (parents.has(at)) {
      at = parents.get(at)!;
      out.push(at);
    }
    return out;
  };
  const answer = async (child: string, name: string, profile: string, status: number) => {
    minted += 1;
    const chain = chainOf(child);
    const token = await as.t.sign(
      { sub: child, client_id: child, parent_agent: parents.get(child), agent_chain: chain, n: minted },
      { alg: 'EdDSA' },
    );
    return json(
      {
        data: {
          agent_id: child,
          wimse_id: `spiffe://proj.example/ai/agent/${child}`,
          name,
          parent_agent_id: parents.get(child),
          root_agent_id: chain.at(-1),
          depth: chain.length,
          chain,
          profile,
          profile_check: 'approved',
          cfg_ver: 'cfg_7',
          capabilities: held.get(child),
          scope: (held.get(child) ?? []).join(' '),
          access_token: token,
          token_type: 'Bearer',
          expires_in: 900,
        },
      },
      status,
    );
  };
  as.t.fake.on('POST', `${as.issuer}${SPAWN}`, async (r) => {
    const caller = callerOf(r.headers.get('authorization'));
    if (caller === undefined || !held.has(caller)) return json({ error: 'unauthorized' }, 401);
    const body = JSON.parse(r.body) as {
      name: string;
      profile?: string;
      permissions: string[];
    };
    const unknown = Object.keys(body).filter(
      (k) => !['name', 'profile', 'permissions', 'audience', 'framework'].includes(k),
    );
    if (unknown.length > 0) return json({ error: 'bad_request' }, 400);
    if (!body.profile) return json({ error: 'ESUBAGENT008' }, 400);
    if (!profiles.has(body.profile)) return json({ error: 'ESUBAGENT009' }, 403);
    if (chainOf(caller).length >= 4) return json({ error: 'ESUBAGENT003' }, 403);
    const missing = body.permissions.filter((p) => !(held.get(caller) ?? []).includes(p));
    if (missing.length > 0) {
      return json(
        { error: 'ESUBAGENT002', error_description: `a sub-agent cannot hold ${missing.join(' ')}` },
        403,
      );
    }
    bodies.push(body);
    const child = `agt_sub${String(parents.size + 1)}`;
    parents.set(child, caller);
    held.set(child, [...body.permissions]);
    as.t.fake.on('POST', `${as.issuer}${SPAWN}/${child}/token`, async (rr) => {
      if (callerOf(rr.headers.get('authorization')) !== parents.get(child)) {
        return json({ error: 'ESUBAGENT006' }, 403);
      }
      held.set(
        child,
        (held.get(child) ?? []).filter((p) => (held.get(parents.get(child)!) ?? []).includes(p)),
      );
      return answer(child, child, body.profile!, 200);
    });
    return answer(child, body.name, body.profile, 201);
  });
  return { as, clock, agent, held, bodies, minted: () => minted, fake: as.t.fake };
}

const claims = (raw: string): Record<string, unknown> =>
  JSON.parse(Buffer.from(raw.split('.')[1] ?? '', 'base64url').toString()) as Record<string, unknown>;

describe('sub-agents', () => {
  it('has an identity of its own and sends exactly the fields the platform takes', async () => {
    const { agent, bodies } = await setup();
    const sub = await agent.subAgent({
      name: 'crm lookup',
      profile: 'worker',
      permissions: ['mcp:crm.read'],
      framework: 'langgraph',
    });
    expect(sub.agentId).toMatch(/^agt_/u);
    expect(sub.agentId).not.toBe(AGENT_ID);
    expect([sub.parentAgentId, sub.rootAgentId, sub.depth]).toEqual([AGENT_ID, AGENT_ID, 1]);
    expect(sub.permissions).toEqual(['mcp:crm.read']);
    expect(sub.grant.profile).toBe('worker');
    expect(sub.grant.profileCheck).toBe('approved');
    expect(claims(await sub.token()).sub).toBe(sub.agentId);
    expect(bodies).toEqual([
      { name: 'crm lookup', profile: 'worker', permissions: ['mcp:crm.read'], framework: 'langgraph' },
    ]);
  });

  it('is refused whole when the parent does not hold a permission', async () => {
    const { agent, bodies } = await setup();
    await expect(
      agent.subAgent({
        name: 'greedy',
        profile: 'worker',
        permissions: ['mcp:crm.read', 'mcp:billing.refund'],
      }),
    ).rejects.toMatchObject({ code: 'ESUBAGENT002' });
    expect(bodies).toEqual([]);
  });

  it('refuses a profile the root does not list, as the platform does', async () => {
    const { agent } = await setup();
    await expect(
      agent.subAgent({ name: 'x', profile: 'unlisted', permissions: ['mcp:crm.read'] }),
    ).rejects.toMatchObject({ code: 'ESUBAGENT009' });
  });

  it('refuses a bad request before sending anything', async () => {
    const { agent, fake, as } = await setup();
    const before = fake.to(`${as.issuer}${SPAWN}`).length;
    const bad = [
      { name: 'x', profile: 'worker', permissions: [] },
      { name: 'x', profile: 'worker', permissions: ['mcp:crm read'] },
      { name: 'x', profile: 'worker', permissions: 'mcp:crm.read' as unknown as string[] },
      { name: '  ', profile: 'worker', permissions: ['mcp:crm.read'] },
      { name: 'x', profile: '  ', permissions: ['mcp:crm.read'] },
      { name: 'x', permissions: ['mcp:crm.read'] } as unknown as {
        name: string;
        profile: string;
        permissions: string[];
      },
    ];
    for (const request of bad) await expect(agent.subAgent(request)).rejects.toThrow();
    expect(fake.to(`${as.issuer}${SPAWN}`).length).toBe(before);
  });

  it('nests to four generations and a fifth is the platform refusal', async () => {
    const { agent } = await setup();
    let sub = await agent.subAgent({ name: 'g1', profile: 'worker', permissions: ['mcp:crm.read'] });
    for (const n of [2, 3, 4]) {
      sub = await sub.subAgent({ name: `g${String(n)}`, profile: 'worker', permissions: ['mcp:crm.read'] });
    }
    expect(sub.depth).toBe(4);
    expect(claims(await sub.token()).agent_chain).toHaveLength(4);
    await expect(
      sub.subAgent({ name: 'g5', profile: 'worker', permissions: ['mcp:crm.read'] }),
    ).rejects.toMatchObject({ code: 'ESUBAGENT003' });
  });

  it('cannot widen at a deeper level', async () => {
    const { agent } = await setup();
    const one = await agent.subAgent({
      name: 'one',
      profile: 'worker',
      permissions: ['mcp:crm.read', 'mcp:crm.write'],
    });
    const two = await one.subAgent({ name: 'two', profile: 'worker', permissions: ['mcp:crm.read'] });
    await expect(
      two.subAgent({ name: 'wider', profile: 'worker', permissions: ['mcp:crm.write'] }),
    ).rejects.toMatchObject({ code: 'ESUBAGENT002' });
  });

  it('renews from what the parent holds now', async () => {
    const { agent, held, clock, minted } = await setup();
    const sub = await agent.subAgent({
      name: 'kid',
      profile: 'worker',
      permissions: ['mcp:crm.read', 'mcp:crm.write'],
    });
    const first = await sub.token();
    held.set(AGENT_ID, ['mcp:crm.read']);
    expect(await sub.token()).toBe(first);
    expect(minted()).toBe(1);
    clock.advance(1_000_000);
    expect(await sub.token()).not.toBe(first);
    expect(minted()).toBe(2);
    expect(sub.permissions).toEqual(['mcp:crm.read']);
  });

  it('sends its token to AuthFI only', async () => {
    const { agent, as } = await setup();
    const sub = await agent.subAgent({ name: 'kid', profile: 'worker', permissions: ['mcp:crm.read'] });
    const h = await sub.headers('POST', `${as.issuer}/mcp`);
    expect(h.authorization).toMatch(/^(Bearer|DPoP) /u);
    await expect(sub.headers('GET', 'https://elsewhere.example/api')).rejects.toThrow(/refusing to send/u);
  });

  it('forgets its credential when closed, and prints no token', async () => {
    const { agent } = await setup();
    const sub = await agent.subAgent({ name: 'kid', profile: 'worker', permissions: ['mcp:crm.read'] });
    const raw = await sub.token();
    expect(String(sub)).not.toContain(raw);
    expect(JSON.stringify(sub)).not.toContain(raw);
    await sub.run(async (s) => {
      expect(await s.token()).toBe(raw);
    });
    await expect(sub.token()).rejects.toThrow(/closed/u);
    await expect(
      sub.subAgent({ name: 'x', profile: 'worker', permissions: ['mcp:crm.read'] }),
    ).rejects.toThrow(/closed/u);
  });
});
