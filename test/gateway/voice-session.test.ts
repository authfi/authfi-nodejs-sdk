import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import {
  calculateJwkThumbprint,
  decodeJwt,
  decodeProtectedHeader,
  importJWK,
  jwtVerify,
  type JWK,
} from 'jose';
import { describe, expect, it } from 'vitest';
import { VoiceSessionError } from '../../src/core/errors.js';
import { platform } from '../support/platform-setup.js';

const CONTRACT = JSON.parse(
  readFileSync(new URL('../contracts/mcp_realtime_door.json', import.meta.url), 'utf8'),
) as {
  route: { path: string; query: string; model_max_length: number };
  token: { audience_suffix: string };
  proof: { htm: string };
};
const MODEL = 'openai/gpt-realtime-2.1';

/** The Realtime door's checks, read from the recorded contract of authfi-regional-mcp. */
class Door {
  readonly seen = new Set<string>();
  constructor(readonly issuer: string) {}

  async admit(url: string, headers: Record<string, string>): Promise<Record<string, unknown>> {
    const u = new URL(url);
    expect(u.pathname).toBe(CONTRACT.route.path);
    expect(u.searchParams.get(CONTRACT.route.query)).not.toBeNull();
    const [scheme, token] = (headers.authorization ?? '').split(' ');
    expect(scheme).toBe('DPoP');
    const claims = decodeJwt(token!);
    expect(claims.aud).toBe(this.issuer + CONTRACT.token.audience_suffix);
    expect(claims.exp).toBeGreaterThan(0);
    const proof = headers.dpop!;
    const header = decodeProtectedHeader(proof);
    const key = await importJWK(header.jwk as JWK, 'ES256');
    const { payload } = await jwtVerify(proof, key, { algorithms: ['ES256'], typ: 'dpop+jwt' });
    expect(payload.htm).toBe(CONTRACT.proof.htm);
    expect(payload.htu).toBe(this.issuer + CONTRACT.route.path);
    expect(payload.ath).toBe(createHash('sha256').update(token!).digest('base64url'));
    expect((claims.cnf as { jkt: string }).jkt).toBe(await calculateJwkThumbprint(header.jwk as JWK));
    expect(this.seen.has(payload.jti!)).toBe(false); // dpop_proof_replayed
    this.seen.add(payload.jti!);
    return claims;
  }
}

async function codeOf(p: Promise<unknown>): Promise<string | undefined> {
  try {
    await p;
  } catch (e) {
    return e instanceof VoiceSessionError ? e.code : `other:${String(e)}`;
  }
  return undefined;
}

describe('a voice session', () => {
  it('mints its own token per session and the door admits each', async () => {
    const { agent, p, fake } = await platform();
    expect(fake).toBeDefined();
    const door = new Door(p.issuer);
    const jtis = new Set<unknown>();
    const before = p.mints;
    for (let i = 0; i < 3; i += 1) {
      const session = await agent.gateway().voiceSession({ model: MODEL });
      expect(session.bound).toBe(true);
      expect(session.url.endsWith(`/gateway/llm/v1/realtime?model=${MODEL}`)).toBe(true);
      const claims = await door.admit(session.url, await session.headers());
      jtis.add(claims.n);
      session.close();
    }
    expect(jtis.size).toBe(3); // three sessions, three tokens: none shared
    expect(p.mints - before).toBe(3);
  });

  it('never takes the cached token nor leaves its own in the cache', async () => {
    const { agent, p } = await platform();
    const llm = agent.forResource(`${p.issuer}/gateway/llm`);
    const cached = await llm.token();
    const session = await agent.gateway().voiceSession({ model: MODEL });
    const held = (await session.headers()).authorization!.split(' ')[1];
    expect(held).not.toBe(cached);
    expect(await llm.token()).toBe(cached);
    session.close();
  });

  it('signs the one upgrade once; a second call is spent', async () => {
    const { agent } = await platform();
    const session = await agent.gateway().voiceSession({ model: MODEL });
    await session.headers();
    expect(await codeOf(session.headers())).toBe('voice_session_spent');
  });

  it('gives one retry for a nonce challenge, with the same token and a new proof', async () => {
    const { agent } = await platform();
    const session = await agent.gateway().voiceSession({ model: MODEL });
    const ask = {
      status: 401,
      headers: { 'www-authenticate': 'DPoP error="use_dpop_nonce"', 'dpop-nonce': 'n1' },
    };
    expect(await session.retryHeaders(ask)).toBeUndefined(); // no upgrade yet
    const first = await session.headers();
    const again = await session.retryHeaders(ask);
    expect(again).toBeDefined();
    expect(again!.dpop).not.toBe(first.dpop);
    expect(again!.authorization).toBe(first.authorization);
    expect(await session.retryHeaders(ask)).toBeUndefined(); // one retry only
  });

  it('answers no retry to an answer that asks for no nonce', async () => {
    const { agent } = await platform();
    const session = await agent.gateway().voiceSession({ model: MODEL });
    await session.headers();
    expect(await session.retryHeaders({ status: 403, headers: new Headers() })).toBeUndefined();
  });

  it('close drops the token, twice is safe, and shows no token', async () => {
    const { agent } = await platform();
    const session = await agent.gateway().voiceSession({ model: MODEL });
    session.close();
    session.close();
    expect(session.closed).toBe(true);
    expect(session.expiresAt).toBeUndefined();
    expect(await codeOf(session.headers())).toBe('voice_session_closed');
    expect(`${session.toString()} ${JSON.stringify(session)}`).not.toContain('eyJ');
  });

  it('refuses a token about to expire before a socket is opened', async () => {
    const { agent, clock, p } = await platform();
    const session = await agent.gateway().voiceSession({ model: MODEL });
    clock.wall += (p.tokenLifetime - 10) * 1000;
    expect(await codeOf(session.headers())).toBe('voice_session_expired');
  });

  it('renew is a new session with a new token and closes the old', async () => {
    const { agent } = await platform();
    const first = await agent.gateway().voiceSession({ model: MODEL });
    const token = (await first.headers()).authorization;
    const second = await first.renew();
    expect(first.closed).toBe(true);
    expect(second.closed).toBe(false);
    expect((await second.headers()).authorization).not.toBe(token);
    expect(second.model).toBe(MODEL);
  });

  it('keeps an unbound token Bearer with no proof', async () => {
    const { agent, p } = await platform();
    p.bind = false;
    const session = await agent.gateway().voiceSession({ model: MODEL });
    const headers = await session.headers();
    expect(session.bound).toBe(false);
    expect(headers.authorization).toMatch(/^Bearer /);
    expect(headers.dpop).toBeUndefined();
  });

  it.each(['', '   ', 'x'.repeat(201), 'bad\nname', 'é'.repeat(101)])(
    'refuses model %j before any mint',
    async (model) => {
      const { agent, p } = await platform();
      const before = p.mints;
      await expect(agent.gateway().voiceSession({ model })).rejects.toMatchObject({
        code: 'configuration_invalid',
      });
      expect(p.mints).toBe(before);
    },
  );

  it('encodes the model in the query', async () => {
    const { agent } = await platform();
    const session = await agent.gateway().voiceSession({ model: 'm#1?x+yé' });
    expect(session.url.endsWith('?model=m%231%3Fx%2By%C3%A9')).toBe(true);
    const spaced = await agent.gateway().voiceSession({ model: 'a b&c=d' });
    expect(spaced.url.endsWith('?model=a%20b%26c%3Dd')).toBe(true);
  });

  it('has no voice session for a credential that cannot mint its own token', async () => {
    const { agent, p } = await platform();
    const held = {
      sendTo: [p.issuer],
      token: () => Promise.resolve('held'),
      headers: () => Promise.resolve({}),
      fetch: globalThis.fetch,
    };
    const gateway = agent.gateway().withLlmSource(held);
    await expect(gateway.voiceSession({ model: MODEL })).rejects.toMatchObject({ code: 'not_supported' });
  });
});
