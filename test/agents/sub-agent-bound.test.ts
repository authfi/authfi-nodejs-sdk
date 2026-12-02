import { describe, expect, it } from 'vitest';
import { createHash } from 'node:crypto';
import { calculateJwkThumbprint, decodeJwt, decodeProtectedHeader } from 'jose';
import { call, platform } from '../support/platform-setup.js';
import type { SubAgent } from '../../src/agents/sub-agent.js';

// agent-identity binds every sub-agent token to the parent's `cnf.jkt`, so the proof path is the one that always runs on
// the platform. The fake refuses a bound token sent as Bearer and a proof by any other key.

const sha = (s: string): string => createHash('sha256').update(s).digest('base64url');

async function provedBy(parentKey: string, sub: SubAgent, url: string): Promise<void> {
  const h = await sub.headers('POST', url);
  const [scheme, token] = h.authorization!.split(' ') as [string, string];
  expect(scheme, 'a bound sub-agent sent its token as Bearer').toBe('DPoP');
  const proof = h.dpop!;
  expect(decodeJwt(proof).ath).toBe(sha(token));
  const jwk = decodeProtectedHeader(proof).jwk!;
  expect(await calculateJwkThumbprint(jwk)).toBe(parentKey);
  expect(decodeJwt(token).cnf).toEqual({ jkt: parentKey });
  expect(sub.dpop?.thumbprint).toBe(parentKey);
}

describe('a sub-agent proves the key its parent proved', () => {
  it('on a call, for a child and a grandchild', async () => {
    const { agent, p } = await platform();
    const parentKey = (await agent.token(), agent.dpop!.thumbprint);
    const child = await agent.subAgent({
      name: 'one',
      profile: 'worker',
      permissions: ['mcp:crm.read', 'mcp:crm.write'],
    });
    const grandchild = await child.subAgent({
      name: 'two',
      profile: 'worker',
      permissions: ['mcp:crm.read'],
    });
    const url = `${p.issuer}/mcp`;
    for (const sub of [child, grandchild]) {
      await provedBy(parentKey, sub, url);
      const sent = await sub.headers('POST', url);
      const res = await p.fetch(url, { method: 'POST', headers: sent, body: call('docs__read') });
      expect(res.status).toBe(200);
    }
    expect(p.refusals).toEqual([]);
  });

  it('on a renewal, by the parent that holds the key, and the new token stays bound', async () => {
    const { agent, p } = await platform();
    const parentKey = (await agent.token(), agent.dpop!.thumbprint);
    const child = await agent.subAgent({ name: 'one', profile: 'worker', permissions: ['mcp:crm.read'] });
    const grandchild = await child.subAgent({
      name: 'two',
      profile: 'worker',
      permissions: ['mcp:crm.read'],
    });
    for (const sub of [child, grandchild]) {
      const before = await sub.token();
      const after = await sub.token({ force: true });
      expect(after).not.toBe(before);
      await provedBy(parentKey, sub, `${p.issuer}/mcp`);
    }
    expect(p.subAgentRenewals.map((r) => r.id)).toEqual([child.agentId, grandchild.agentId]);
    // Each renewal was a call the platform checked: its token was DPoP and its proof the parent's key.
    expect(p.refusals).toEqual([]);
    expect(
      p.t.fake.to(`${p.origin}/apis/regional/v1/ai/agents/subagents/${grandchild.agentId}/token`),
    ).toHaveLength(1);
    expect(grandchild.grant.cfgVer).toBe(7);
  });

  it('and is refused as Bearer, so the proof is what makes the call work', async () => {
    const { agent, p } = await platform();
    const sub = await agent.subAgent({ name: 'one', profile: 'worker', permissions: ['mcp:crm.read'] });
    const res = await p.fetch(`${p.issuer}/mcp`, {
      method: 'POST',
      headers: { authorization: `Bearer ${await sub.token()}` },
      body: call('docs__read'),
    });
    expect(res.status).toBe(401);
    expect(p.refusals.at(-1)).toContain('a bound token is not Bearer');
  });

  it('and a renewal answered after close does not bring the credential back', async () => {
    const { agent, p } = await platform();
    const sub = await agent.subAgent({ name: 'one', profile: 'worker', permissions: ['mcp:crm.read'] });
    let release!: () => void;
    p.renewalGate = new Promise<void>((resolve) => (release = resolve));
    const renewing = sub.token({ force: true }).catch((e: unknown) => e);
    await expect.poll(() => p.subAgentRenewals.length).toBe(1);
    sub.close();
    release();
    await renewing;
    await expect(sub.token()).rejects.toThrow(/closed/u);
    await expect(sub.headers('POST', `${p.issuer}/mcp`)).rejects.toThrow(/closed/u);
  });
});
