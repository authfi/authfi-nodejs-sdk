import { describe, expect, it } from 'vitest';
import { AgentKey } from '../../src/agents/agent-key.js';
import { AuthFI } from '../../src/core/project.js';
import { AGENT_ID, FakeAS } from '../support/fake-as.js';
import { json } from '../support/fake-fetch.js';
import { TestClock } from '../support/issuer.js';

const SPAWN = '/apis/regional/v1/ai/agents/subagents';

/** The platform's error envelope (kernel `httpx.WriteErrorWithReason`): `{ error: <code>, error_description }`. */
const refusal = (code: string, status: number, description = code) =>
  json({ error: code, error_description: description }, status);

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
  const hooks: { tamper?: (d: Record<string, unknown>) => void } = {};
  const renewBodies: Record<string, unknown>[] = [];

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
  const answer = async (child: string, name: string, profile: string, status: number, renewal = false) => {
    minted += 1;
    const chain = chainOf(child);
    const token = await as.t.sign(
      { sub: child, client_id: child, parent_agent: parents.get(child), agent_chain: chain, n: minted },
      { alg: 'EdDSA' },
    );
    const data: Record<string, unknown> = {
      agent_id: child,
      wimse_id: `spiffe://proj.example/ai/agent/${child}`,
      name,
      parent_agent_id: parents.get(child),
      root_agent_id: chain.at(-1),
      depth: chain.length,
      chain,
      profile,
      profile_check: 'approved',
      cfg_ver: 7,
      capabilities: held.get(child),
      scope: (held.get(child) ?? []).join(' '),
      access_token: token,
      token_type: 'Bearer',
      expires_in: 900,
    };
    if (renewal) {
      // What agent-identity's token route answers: the lineage left unset, no name, no profile, no cfg_ver.
      for (const field of ['wimse_id', 'name', 'profile', 'profile_check', 'cfg_ver']) delete data[field];
      Object.assign(data, { parent_agent_id: '', root_agent_id: '', depth: 0, chain: null });
    }
    hooks.tamper?.(data);
    return json({ data }, status);
  };
  as.t.fake.on('POST', `${as.issuer}${SPAWN}`, async (r) => {
    const caller = callerOf(r.headers.get('authorization'));
    if (caller === undefined || !held.has(caller)) return refusal('unauthorized', 401);
    const body = JSON.parse(r.body) as {
      name: string;
      profile?: string;
      permissions: string[];
    };
    const unknown = Object.keys(body).filter(
      (k) => !['name', 'profile', 'permissions', 'audience', 'framework'].includes(k),
    );
    if (unknown.length > 0) return refusal('bad_request', 400);
    if (!body.profile) return refusal('ESUBAGENT008', 400);
    if (!profiles.has(body.profile)) return refusal('ESUBAGENT009', 403);
    if (chainOf(caller).length >= 4) return refusal('ESUBAGENT003', 403);
    const missing = body.permissions.filter((p) => !(held.get(caller) ?? []).includes(p));
    if (missing.length > 0) {
      return refusal('ESUBAGENT002', 403, `a sub-agent cannot hold ${missing.join(' ')}`);
    }
    bodies.push(body);
    const child = `agt_sub${String(parents.size + 1)}`;
    parents.set(child, caller);
    held.set(child, [...body.permissions]);
    as.t.fake.on('POST', `${as.issuer}${SPAWN}/${child}/token`, async (rr) => {
      if (callerOf(rr.headers.get('authorization')) !== parents.get(child)) {
        return refusal('ESUBAGENT006', 403);
      }
      renewBodies.push(JSON.parse(rr.body) as Record<string, unknown>);
      held.set(
        child,
        (held.get(child) ?? []).filter((p) => (held.get(parents.get(child)!) ?? []).includes(p)),
      );
      return answer(child, child, body.profile!, 200, true);
    });
    return answer(child, body.name, body.profile, 201);
  });
  return { as, clock, agent, held, bodies, hooks, renewBodies, minted: () => minted, fake: as.t.fake };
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

  it('is not revived by force once closed', async () => {
    const { agent, minted } = await setup();
    const sub = await agent.subAgent({ name: 'kid', profile: 'worker', permissions: ['mcp:crm.read'] });
    sub.close();
    const before = minted();
    await expect(sub.token({ force: true })).rejects.toThrow(/closed/u);
    expect(minted()).toBe(before);
  });

  it.each([
    ['no parent', (d: Record<string, unknown>) => delete d.parent_agent_id],
    ['no root', (d: Record<string, unknown>) => delete d.root_agent_id],
    ['no depth', (d: Record<string, unknown>) => delete d.depth],
    ['no chain', (d: Record<string, unknown>) => delete d.chain],
    ['empty chain', (d: Record<string, unknown>) => (d.chain = [])],
    ['wrong chain', (d: Record<string, unknown>) => (d.chain = ['agt_other'])],
    ['no capabilities', (d: Record<string, unknown>) => delete d.capabilities],
    ['expires -5', (d: Record<string, unknown>) => (d.expires_in = -5)],
    ['expires 0', (d: Record<string, unknown>) => (d.expires_in = 0)],
    ['expires text', (d: Record<string, unknown>) => (d.expires_in = 'abc')],
    ['expires null', (d: Record<string, unknown>) => (d.expires_in = null)],
    ['no expires', (d: Record<string, unknown>) => delete d.expires_in],
    ['the parent identity', (d: Record<string, unknown>) => (d.agent_id = AGENT_ID)],
  ])('fails closed on an answer with %s', async (_name, tamper) => {
    const { agent, hooks } = await setup();
    hooks.tamper = tamper;
    await expect(
      agent.subAgent({ name: 'kid', profile: 'worker', permissions: ['mcp:crm.read'] }),
    ).rejects.toMatchObject({ code: 'response_invalid' });
  });

  it('renews from the answer the platform really gives: no lineage, no cfg_ver', async () => {
    const { agent, clock } = await setup();
    const sub = await agent.subAgent({ name: 'kid', profile: 'worker', permissions: ['mcp:crm.read'] });
    const first = await sub.token();
    clock.advance(1_000_000);
    const second = await sub.token();
    expect(second).not.toBe(first);
    expect([sub.parentAgentId, sub.rootAgentId, sub.depth, [...sub.chain]]).toEqual([
      AGENT_ID,
      AGENT_ID,
      1,
      [AGENT_ID],
    ]);
    expect(sub.grant.cfgVer).toBe(7);
    expect(sub.grant.profile).toBe('worker');
  });

  it('keeps cfg_ver the number it is on the wire, and refuses one that is not', async () => {
    const { agent, hooks } = await setup();
    const sub = await agent.subAgent({ name: 'kid', profile: 'worker', permissions: ['mcp:crm.read'] });
    expect(sub.grant.cfgVer).toBe(7);
    expect(typeof sub.grant.cfgVer).toBe('number');
    for (const bad of ['cfg_7', '7', -1, 1.5, true]) {
      hooks.tamper = (d) => (d.cfg_ver = bad);
      await expect(
        agent.subAgent({ name: 'x', profile: 'worker', permissions: ['mcp:crm.read'] }),
      ).rejects.toMatchObject({ code: 'response_invalid' });
    }
    hooks.tamper = (d) => delete d.cfg_ver;
    const none = await agent.subAgent({ name: 'x', profile: 'worker', permissions: ['mcp:crm.read'] });
    expect(none.grant.cfgVer).toBe(0);
  });

  it('refuses a renewal whose answer is not for it, has no token or no positive life', async () => {
    for (const tamper of [
      (d: Record<string, unknown>) => delete d.access_token,
      (d: Record<string, unknown>) => delete d.capabilities,
      (d: Record<string, unknown>) => (d.expires_in = 0),
      (d: Record<string, unknown>) => (d.cfg_ver = 'cfg_7'),
    ]) {
      const { agent, hooks, clock } = await setup();
      const sub = await agent.subAgent({ name: 'kid', profile: 'worker', permissions: ['mcp:crm.read'] });
      hooks.tamper = tamper;
      clock.advance(1_000_000);
      await expect(sub.token()).rejects.toMatchObject({ code: 'response_invalid' });
    }
  });

  it('refuses a renewal answered for another agent', async () => {
    const { agent, hooks, clock } = await setup();
    const sub = await agent.subAgent({ name: 'kid', profile: 'worker', permissions: ['mcp:crm.read'] });
    hooks.tamper = (d) => (d.agent_id = 'agt_someone_else');
    clock.wall += 1_000_000;
    await expect(sub.token()).rejects.toMatchObject({ code: 'response_invalid' });
  });

  it('sends the audience again when it renews', async () => {
    const { agent, clock, renewBodies } = await setup();
    const sub = await agent.subAgent({
      name: 'kid',
      profile: 'worker',
      permissions: ['mcp:crm.read'],
      audience: 'https://api.example/',
    });
    clock.wall += 1_000_000;
    await sub.token();
    expect(renewBodies).toEqual([{ audience: 'https://api.example/' }]);
  });

  it('takes exactly the most permissions', async () => {
    const { agent, held } = await setup();
    const exact = Array.from({ length: 64 }, (_, n) => `mcp:t${String(n)}.read`);
    held.get(AGENT_ID)!.push(...exact);
    const sub = await agent.subAgent({ name: 'kid', profile: 'worker', permissions: exact });
    expect(sub.permissions).toHaveLength(64);
  });

  it('refuses a grandchild whose root or chain does not extend its parent', async () => {
    for (const forge of [
      (d: Record<string, unknown>) => (
        (d.root_agent_id = 'agt_forged'),
        (d.chain = [d.parent_agent_id, 'agt_forged'])
      ),
      (d: Record<string, unknown>) => (d.chain = [d.parent_agent_id, 'agt_forged', AGENT_ID]),
      (d: Record<string, unknown>) => (d.chain = [d.parent_agent_id, AGENT_ID, AGENT_ID]),
      (d: Record<string, unknown>) => (d.depth = 5),
    ]) {
      const { agent, hooks } = await setup();
      const one = await agent.subAgent({ name: 'one', profile: 'worker', permissions: ['mcp:crm.read'] });
      hooks.tamper = forge;
      await expect(
        one.subAgent({ name: 'two', profile: 'worker', permissions: ['mcp:crm.read'] }),
      ).rejects.toMatchObject({ code: 'response_invalid' });
    }
  });
});
