import { createHash } from 'node:crypto';
import { inspect } from 'node:util';
import { calculateJwkThumbprint, decodeJwt, decodeProtectedHeader } from 'jose';
import { describe, expect, it } from 'vitest';
import { AgentKey } from '../../src/agents/agent-key.js';
import { isAuthFIError } from '../../src/core/errors.js';
import type { AgentAuth as Agent } from '../../src/agents/agent.js';
import { AuthFI } from '../../src/core/project.js';
import { Secret } from '../../src/core/secret.js';
import { json, networkError } from '../support/fake-fetch.js';
import { AGENT_ID, CIBA, FakeAS } from '../support/fake-as.js';
import { TestClock } from '../support/issuer.js';

async function setup() {
  const key = await AgentKey.generate();
  const as = await FakeAS.create(key);
  const clock = new TestClock();
  clock.wall = Date.now();
  const warns: string[] = [];
  const af = new AuthFI({
    issuer: as.issuer,
    fetch: as.t.fake.fetch,
    clock,
    logger: { debug() {}, info() {}, warn: (m) => warns.push(m), error() {} },
  });
  const agent = af.agent({ agentId: AGENT_ID, key });
  return { key, as, clock, af, agent, warns, fake: as.t.fake };
}

describe("the agent's own token", () => {
  it('mints with a fresh assertion at <issuer>/oauth/token, caches, and renews before expiry', async () => {
    const { as, agent, clock, fake } = await setup();
    const [a, b] = await Promise.all([agent.token(), agent.token()]);
    expect(a).toBe(b);
    expect(as.minted).toBe(1);
    expect(fake.requests.some((r) => r.url.includes('/ai/auth/token'))).toBe(false);
    clock.advance(830_000);
    expect(await agent.token()).toBe(a);
    clock.advance(20_000);
    expect(await agent.token()).not.toBe(a);
    expect(as.minted).toBe(2);
    expect(new Set(as.assertions.map((x) => x.jti)).size).toBe(2);
  });

  it('signs a new assertion on a retried mint', async () => {
    const { as, agent, fake } = await setup();
    let n = 0;
    const original = as;
    fake.on('POST', `${as.issuer}/oauth/token`, async (r) => {
      n += 1;
      if (n === 1) throw new TypeError('fetch failed');
      const form = new URLSearchParams(r.body);
      expect(await original.checkAssertion(form)).toBeUndefined();
      return json({ access_token: await original.agentToken(), expires_in: 60 });
    });
    await agent.token();
    const assertions = fake
      .to(`${as.issuer}/oauth/token`)
      .map((r) => new URLSearchParams(r.body).get('client_assertion'));
    expect(assertions).toHaveLength(2);
    expect(assertions[0]).not.toBe(assertions[1]);
  });

  it("one caller's abort fails that caller only: the others get the one mint", async () => {
    const { as, agent } = await setup();
    const a = new AbortController();
    const first = agent.token({ signal: a.signal });
    const second = agent.token();
    a.abort(new Error('caller A gave up'));
    await expect(first).rejects.toThrow('caller A gave up');
    expect(await second).toMatch(/^eyJ/);
    expect(as.minted).toBe(1);
  });

  it.each([
    [
      'a request approval',
      '/apis/regional/v1/ai/auth/request-approval',
      (a: Agent) => a.requestApproval('refund'),
    ],
    [
      'a CIBA start',
      '/apis/regional/v1/ai/auth/backchannel-authorize',
      (a: Agent) => a.requestUserToken({ loginHint: 'a', bindingMessage: 'b' }),
    ],
  ])(
    'sends %s once, whether the connection resets or the platform answers 503',
    async (_name, path, call) => {
      for (const failure of ['reset', '503'] as const) {
        const { agent, as, fake } = await setup();
        await agent.token(); // the agent's own mint is not what is under test
        fake.on('POST', `${as.issuer}${path}`, () => {
          if (failure === 'reset') return networkError();
          return json({ error: 'temporarily_unavailable' }, 503);
        });
        await expect(call(agent)).rejects.toBeDefined();
        expect(fake.to(`${as.issuer}${path}`)).toHaveLength(1);
      }
    },
  );

  it('lists its capabilities, and mints per resource', async () => {
    const { agent, as } = await setup();
    expect([...(await agent.capabilities())]).toEqual(['mcp:docs.read', 'mcp:docs.write']);
    const forApi = agent.forResource('api_orders', { sendTo: ['https://api.example.com'] });
    await forApi.token();
    expect(as.minted).toBe(2);
    await expect(forApi.headers('GET', 'https://evil.example.com')).rejects.toThrow('refusing to send');
    expect(await forApi.headers('GET', 'https://api.example.com/x')).toHaveProperty('authorization');
    expect((forApi as { toString(): string }).toString()).toBe(`AgentAuth(${AGENT_ID} for api_orders)`);
  });

  it('sends its own token only to AuthFI', async () => {
    const { agent, as, fake } = await setup();
    fake.on('POST', `${as.issuer}/gateway/mcp`, (r) =>
      json({ auth: r.headers.get('authorization')?.slice(0, 10) }),
    );
    expect(
      await (await agent.fetch(`${as.issuer}/gateway/mcp`, { method: 'POST', body: '{}' })).json(),
    ).toEqual({
      auth: 'Bearer eyJ',
    });
    await expect(agent.fetch('https://api.example.com/')).rejects.toThrow('refusing to send');
    expect(agent.sendTo).toEqual([as.issuer]);
  });

  it('refuses a customer resource without sendTo, and a bad key', async () => {
    const { af, agent, key } = await setup();
    expect(() => agent.forResource('api_orders')).toThrow('sendTo is required');
    expect(() => agent.forResource('')).toThrow('resource is required');
    expect(() => af.agent({ agentId: AGENT_ID, key, resource: 'api_orders' })).toThrow('forResource');
    expect(() => af.agent({ agentId: '', key })).toThrow('agentId');
    expect(() => af.agent({ agentId: AGENT_ID, key: 's3cret' as unknown as AgentKey })).toThrow(
      'never a secret',
    );
    expect(() => af.agent({ agentId: AGENT_ID, key, refreshSkewMs: -1 })).toThrow('refreshSkewMs');
    expect(af.agent({ agentId: AGENT_ID, key, resource: `${af.issuer}/gateway/mcp` }).agentId).toBe(AGENT_ID);
  });

  it('reports a project that does not accept its key', async () => {
    const { as, agent } = await setup();
    as.t.metadataExtra = { token_endpoint_auth_signing_alg_values_supported: ['ES256'] };
    await expect(agent.token()).rejects.toMatchObject({ name: 'NotSupportedError', feature: 'EdDSA' });
    as.t.metadataExtra = { token_endpoint_auth_methods_supported: ['client_secret_basic'] };
    const fresh = new AuthFI({ issuer: as.issuer, fetch: as.t.fake.fetch }).agent({
      agentId: AGENT_ID,
      key: as.key,
    });
    await expect(fresh.token()).rejects.toMatchObject({ feature: 'private_key_jwt' });
  });

  it('prints its id and key id, never a token', async () => {
    const { agent } = await setup();
    const token = await agent.token();
    for (const text of [
      inspect(agent, { showHidden: true }),
      String(agent),
      JSON.stringify(agent),
      JSON.stringify(Object.entries(agent)),
    ]) {
      expect(text).not.toContain(token.split('.')[2]);
    }
  });
});

describe('CIBA', () => {
  it('asks the person with a binding message, polls after the interval, honours slow_down, and returns the delegated token', async () => {
    const { agent, as, clock, fake } = await setup();
    as.ciba.answers = ['pending', 'slow_down', 'approve'];
    const request = await agent.requestUserToken({
      loginHint: 'ada@example.com',
      bindingMessage: 'Refund order 4411',
      scope: ['mcp:refunds.create'],
      expiresInSeconds: 120,
    });
    const form = new URLSearchParams(fake.to(`${as.issuer}${CIBA}`)[0]!.body);
    expect([
      form.get('login_hint'),
      form.get('binding_message'),
      form.get('scope'),
      form.get('requested_expiry'),
    ]).toEqual(['ada@example.com', 'Refund order 4411', 'mcp:refunds.create', '120']);
    expect(String(request.authReqId)).toBe('Secret(***)');
    const token = await agent.awaitUserToken(request);
    expect(clock.sleeps).toEqual([2000, 2000, 7000]);
    expect(token.via).toBe('ciba');
    expect(token.subject?.toString()).toBe('user:usr_9');
    expect(token.actor?.toString()).toBe(`agent:${AGENT_ID}`);
    expect([...token.scopes]).toEqual(['mcp:refunds.create']);
    expect(JSON.stringify(token)).not.toContain('eyJ');
    expect(inspect(token)).toBe(`DelegatedToken(user:usr_9 by agent:${AGENT_ID} via ciba)`);
  });

  it('polls at the pollIntervalMs the caller gives instead of the platform one, and still honours slow_down', async () => {
    const { agent, as, clock } = await setup();
    as.ciba.answers = ['pending', 'slow_down', 'approve'];
    const request = await agent.requestUserToken({ loginHint: 'a', bindingMessage: 'b' });
    await agent.awaitUserToken(request, { pollIntervalMs: 3000 });
    expect(clock.sleeps).toEqual([3000, 3000, 8000]);
    as.ciba = { answers: ['approve'], redeemed: false };
    clock.sleeps.length = 0;
    await agent.tokenAsUser({ loginHint: 'a', bindingMessage: 'b', pollIntervalMs: 2500 });
    expect(clock.sleeps).toEqual([2500]);
  });

  it.each([0, -1, Number.NaN, Number.POSITIVE_INFINITY])(
    'refuses a pollIntervalMs of %s before it can poll in a tight loop',
    async (bad) => {
      const { agent, as, fake } = await setup();
      as.ciba.answers = ['approve'];
      const request = await agent.requestUserToken({ loginHint: 'a', bindingMessage: 'b' });
      const polls = () => fake.to(`${as.issuer}/oauth/token`).length;
      const before = polls();
      await expect(agent.awaitUserToken(request, { pollIntervalMs: bad })).rejects.toMatchObject({
        name: 'ConfigurationError',
      });
      await expect(agent.waitForApproval('apr-1', { pollIntervalMs: bad })).rejects.toMatchObject({
        name: 'ConfigurationError',
      });
      expect(polls()).toBe(before);
    },
  );

  it("never polls faster than the platform's interval: a smaller pollIntervalMs is raised to it", async () => {
    const { agent, as, clock } = await setup();
    as.ciba.answers = ['pending', 'approve'];
    const request = await agent.requestUserToken({ loginHint: 'a', bindingMessage: 'b' });
    await agent.awaitUserToken(request, { pollIntervalMs: 1 });
    expect(clock.sleeps).toEqual([request.intervalMs, request.intervalMs]);
  });

  it('a refusal is ConsentDenied, a lapsed request ConsentExpired', async () => {
    const { agent, as } = await setup();
    as.ciba.answers = ['deny'];
    await expect(agent.tokenAsUser({ loginHint: 'a', bindingMessage: 'b' })).rejects.toMatchObject({
      name: 'ConsentDenied',
    });
    as.ciba = { answers: ['expire'], redeemed: false };
    await expect(agent.tokenAsUser({ loginHint: 'a', bindingMessage: 'b' })).rejects.toMatchObject({
      name: 'ConsentExpired',
    });
    as.ciba = { answers: [], redeemed: true };
    await expect(agent.tokenAsUser({ loginHint: 'a', bindingMessage: 'b' })).rejects.toMatchObject({
      name: 'OAuthError',
      code: 'invalid_grant',
    });
  });

  it('stops at its deadline and when cancelled', async () => {
    const { agent, as } = await setup();
    as.ciba.answers = Array(100).fill('pending');
    await expect(
      agent.tokenAsUser({ loginHint: 'a', bindingMessage: 'b', timeoutMs: 9000 }),
    ).rejects.toMatchObject({ name: 'WaitTimeout', code: 'wait_timeout' });
    const controller = new AbortController();
    controller.abort(new Error('caller stopped'));
    const request = await agent.requestUserToken({ loginHint: 'a', bindingMessage: 'b' });
    await expect(agent.awaitUserToken(request, { signal: controller.signal })).rejects.toThrow(
      'caller stopped',
    );
  });

  it('says a request that lapsed is ConsentExpired, not a timeout, and that a wait that ran out is not the server', async () => {
    const { agent, as } = await setup();
    as.ciba.answers = Array(1000).fill('pending');
    const request = await agent.requestUserToken({ loginHint: 'a', bindingMessage: 'b' }); // lives 300 s
    const lapsed = agent.awaitUserToken(request, { timeoutMs: 100_000_000 });
    await expect(lapsed).rejects.toMatchObject({ name: 'ConsentExpired', code: 'expired_token' });
    const fresh = await agent.requestUserToken({ loginHint: 'a', bindingMessage: 'b' });
    const timeout = await agent.awaitUserToken(fresh, { timeoutMs: 1000 }).catch((e: unknown) => e);
    expect(timeout).toMatchObject({ name: 'WaitTimeout', code: 'wait_timeout', pendingId: undefined });
    expect(isAuthFIError(timeout, 'OAuthError')).toBe(false);
    expect(isAuthFIError(timeout, 'WaitTimeout')).toBe(true);
  });

  it('requires a binding message and a login hint, sends the request once, and refuses a project without CIBA', async () => {
    const { agent, as, fake } = await setup();
    await expect(agent.requestUserToken({ loginHint: 'a', bindingMessage: ' ' })).rejects.toThrow(
      'bindingMessage is required',
    );
    await expect(agent.requestUserToken({ loginHint: '', bindingMessage: 'b' })).rejects.toThrow(
      'loginHint is required',
    );
    fake.on('POST', `${as.issuer}${CIBA}`, () => {
      throw new TypeError('fetch failed');
    });
    await expect(agent.requestUserToken({ loginHint: 'a', bindingMessage: 'b' })).rejects.toMatchObject({
      code: 'network_error',
    });
    expect(fake.to(`${as.issuer}${CIBA}`)).toHaveLength(1);
    as.t.metadataExtra = { grant_types_supported: ['client_credentials'] };
    const fresh = new AuthFI({ issuer: as.issuer, fetch: fake.fetch }).agent({
      agentId: AGENT_ID,
      key: as.key,
    });
    await expect(fresh.requestUserToken({ loginHint: 'a', bindingMessage: 'b' })).rejects.toMatchObject({
      name: 'NotSupportedError',
      feature: 'ciba',
    });
  });

  it('a CIBA token never renews: it ends in ConsentExpired', async () => {
    const { agent, clock } = await setup();
    const token = await agent.tokenAsUser({ loginHint: 'a', bindingMessage: 'b' });
    await token.token();
    clock.advance(850_000);
    await expect(token.token()).rejects.toMatchObject({ name: 'ConsentExpired' });
  });
});

describe('token exchange', () => {
  it('sends no client authentication, the agent as actor, and renews by exchanging again', async () => {
    const { agent, as, clock, fake } = await setup();
    const personToken = await as.t.sign({ sub: 'usr_9', exp: Math.floor(clock.now() / 1000) + 3600 });
    const delegated = await agent.exchange(new Secret(personToken), { scope: ['mcp:docs.read'] });
    const form = new URLSearchParams(fake.to(`${as.issuer}/oauth/token`).at(-1)!.body);
    expect(form.has('client_id')).toBe(false);
    expect(form.has('client_assertion')).toBe(false);
    expect(form.get('subject_token')).toBe(personToken);
    expect(form.get('actor_token')?.startsWith('eyJ')).toBe(true);
    expect([delegated.via, delegated.subject?.toString(), delegated.actor?.toString()]).toEqual([
      'exchange',
      'user:usr_9',
      `agent:${AGENT_ID}`,
    ]);
    const first = await delegated.token();
    clock.advance(850_000);
    const second = await delegated.token();
    expect(second).not.toBe(first);
    expect(fake.to(`${as.issuer}/oauth/token`).filter((r) => r.body.includes('token-exchange'))).toHaveLength(
      2,
    );
  });

  it('a renewal outlives the caller that started it: aborting that caller does not lose the rotated token', async () => {
    const { agent, as, clock, fake } = await setup();
    const personToken = await as.t.sign({ sub: 'usr_9', exp: Math.floor(clock.now() / 1000) + 3600 });
    const delegated = await agent.exchange(new Secret(personToken));
    clock.advance(850_000);
    const a = new AbortController();
    const first = delegated.token({ signal: a.signal });
    const second = delegated.token();
    a.abort(new Error('caller A gave up'));
    await expect(first).rejects.toThrow('caller A gave up');
    expect(await second).toMatch(/^eyJ/);
    expect(fake.to(`${as.issuer}/oauth/token`).filter((r) => r.body.includes('token-exchange'))).toHaveLength(
      2, // the first exchange and one renewal
    );
  });

  it('stops renewing once the person token has expired', async () => {
    const { agent, as, clock } = await setup();
    const personToken = await as.t.sign({ sub: 'usr_9', exp: Math.floor(clock.now() / 1000) + 600 });
    const delegated = await agent.exchange(new Secret(personToken));
    clock.advance(910_000);
    await expect(delegated.token()).rejects.toMatchObject({ name: 'ConsentExpired' });
  });

  it('takes a TokenSource for the person, and refuses a raw string', async () => {
    const { agent, as, fake } = await setup();
    const person = {
      sendTo: [],
      token: async () => as.t.sign({ sub: 'usr_9' }),
      headers: async () => ({}),
      fetch,
    };
    const delegated = await agent.exchange(person, {
      resource: 'api_orders',
      sendTo: ['https://api.example.com'],
    });
    expect(delegated.sendTo).toEqual(['https://api.example.com']);
    expect(new URLSearchParams(fake.to(`${as.issuer}/oauth/token`).at(-1)!.body).get('resource')).toBe(
      'api_orders',
    );
    await expect(agent.exchange('raw' as unknown as Secret)).rejects.toThrow('TokenSource or a Secret');
    await expect(agent.exchange(new Secret('x'), { resource: 'api_orders' })).rejects.toThrow(
      'sendTo is required',
    );
  });

  async function held(lifetime: number | undefined) {
    const s = await setup();
    const personToken = await s.as.t.sign({ sub: 'usr_9', exp: Math.floor(s.clock.now() / 1000) + 3600 });
    const mine = await s.as.t.sign({ sub: 'usr_9', exp: Math.floor(s.clock.now() / 1000) + 40 });
    const asked: string[] = [];
    const answer = {
      refusal: undefined as undefined | { error: string; error_description: string },
      lifetime,
    };
    const url = `${s.as.issuer}/oauth/token`;
    const agentToken = await s.agent.token();
    s.fake.on('POST', url, (r) => {
      if (!r.body.includes('token-exchange')) return json({ access_token: agentToken, expires_in: 900 });
      asked.push(r.body);
      if (answer.refusal !== undefined) return json(answer.refusal, 400);
      return json({
        access_token: mine,
        ...(answer.lifetime === undefined ? {} : { expires_in: answer.lifetime }),
      });
    });
    return { ...s, answer, asked, mine, exchange: () => s.agent.exchange(new Secret(personToken)) };
  }

  const stopped = {
    error: 'invalid_grant',
    error_description:
      'EIDENTITY018: the sign-in behind subject_token has ended; the person must sign in again',
  };

  it("a token that ends with the person's own is used until it expires, with no exchange per call", async () => {
    const { exchange, asked, clock } = await held(40);
    const delegated = await exchange();
    const first = await delegated.token();
    clock.advance(39_000);
    expect(await delegated.token()).toBe(first);
    expect(asked).toHaveLength(1);
    clock.advance(2_000);
    await delegated.token();
    expect(asked).toHaveLength(2);
  });

  it('uses the held token when the person has been stopped, then says so without asking again', async () => {
    const { exchange, answer, asked, clock } = await held(300);
    const delegated = await exchange();
    const first = await delegated.token();
    answer.refusal = stopped;
    clock.advance(250_000);
    expect([await delegated.token(), await delegated.token()]).toEqual([first, first]);
    expect(asked).toHaveLength(2);
    clock.advance(60_000);
    for (const force of [false, false, true]) {
      await expect(delegated.token({ force })).rejects.toMatchObject({
        name: 'ConsentExpired',
        code: 'invalid_grant',
        message: expect.stringContaining('call exchange() with their new token') as string,
      });
    }
    expect(asked).toHaveLength(2);
  });

  it('a stopped person is refused with a typed error at the first exchange', async () => {
    const { exchange, answer } = await held(300);
    answer.refusal = stopped;
    await expect(exchange()).rejects.toMatchObject({ name: 'ConsentExpired' });
  });

  it.each([
    'subject_token verification failed',
    'subject_token is about to expire; ask with a newer one',
    'consent to this application was withdrawn',
    'actor_token verification failed',
  ])('any other refusal is sent again after a wait, and a success then serves: %s', async (said) => {
    const { exchange, answer, asked, clock } = await held(300);
    const delegated = await exchange();
    answer.refusal = { error: 'invalid_grant', error_description: said };
    clock.advance(245_000);
    await delegated.token();
    clock.advance(29_000);
    await delegated.token();
    expect(asked).toHaveLength(2);
    answer.refusal = undefined;
    clock.advance(1_000);
    await delegated.token();
    expect(asked).toHaveLength(3);
  });

  it('a failed exchange is not asked again on every call', async () => {
    const { exchange, answer, asked, clock } = await held(300);
    const delegated = await exchange();
    answer.refusal = { error: 'access_denied', error_description: 'no' };
    clock.advance(301_000);
    for (let i = 0; i < 3; i++)
      await expect(delegated.token()).rejects.toMatchObject({ code: 'access_denied' });
    expect(asked).toHaveLength(2);
    answer.refusal = undefined;
    clock.advance(30_000);
    await delegated.token();
    expect(asked).toHaveLength(3);
  });

  it('an answer of expires_in 0 is expired, whatever the token says', async () => {
    const { exchange, clock } = await held(0);
    const delegated = await exchange();
    expect(delegated.expiresAt.getTime()).toBe(clock.now());
    await expect(delegated.token()).rejects.toMatchObject({ name: 'ConsentExpired' });
  });

  it('a refused exchange keeps its code', async () => {
    const { agent, as } = await setup();
    as.exchangeAllowed = false;
    await expect(agent.exchange(new Secret(await as.t.sign()))).rejects.toMatchObject({
      name: 'OAuthError',
      code: 'access_denied',
    });
  });
});

describe('the action gate', () => {
  it('freezes an action and asks the gate about it', async () => {
    const { agent } = await setup();
    const txn = await agent.transactionToken('refund.small', {
      resource: 'order:4411',
      context: { amount: 12 },
    });
    expect([txn.txn, txn.action, String(txn.token)]).toEqual(['txn-1', 'refund.small', 'Secret(***)']);
    expect(await agent.authorizeAction(txn)).toEqual({
      decision: 'allow',
      approvalId: undefined,
      reason: undefined,
    });
    const large = await agent.transactionToken('refund.large');
    expect(await agent.authorizeAction(large)).toEqual({
      decision: 'approval_required',
      approvalId: 'apr-9',
      reason: undefined,
    });
    await expect(agent.transactionToken('')).rejects.toThrow('action is required');
  });

  it('asks the gate with a proof of the key the frozen action is bound to', async () => {
    const { agent, as, fake } = await setup();
    let jkt: string | undefined;
    fake.on('POST', `${as.issuer}/oauth/token`, async (r) => {
      jkt = await calculateJwkThumbprint(decodeProtectedHeader(r.headers.get('dpop') ?? '').jwk ?? {});
      return json({
        access_token: await as.agentToken({ cnf: { jkt } }),
        token_type: 'DPoP',
        expires_in: 900,
      });
    });
    fake.on('POST', `${as.issuer}/apis/regional/v1/ai/auth/transaction-token`, () =>
      json({ data: { transaction_token: 'txn-bound', txn: 'txn-1', token_type: 'N_A', expires_in: 60 } }),
    );
    // The frozen action carries the token's key binding, so the gate asks for a proof of that key.
    fake.on('POST', `${as.issuer}/apis/regional/v1/ai/auth/authorize`, async (r) => {
      const proof = r.headers.get('dpop');
      if (proof === null) return json({ error: 'token_dpop_proof_required' }, 401);
      const claims = decodeJwt(proof);
      const ath = createHash('sha256').update('txn-bound').digest('base64url');
      const key = await calculateJwkThumbprint(decodeProtectedHeader(proof).jwk ?? {});
      if (key !== jkt || claims.ath !== ath || claims.htm !== 'POST' || claims.htu !== r.url)
        return json({ error: 'invalid_dpop_proof' }, 401);
      expect(r.headers.get('authorization')).toBeNull();
      return json({ data: { decision: 'allow' } });
    });
    const txn = await agent.transactionToken('refund.small');
    expect((await agent.authorizeAction(txn)).decision).toBe('allow');
  });

  it('maps refusals and malformed answers', async () => {
    const { agent, as, fake } = await setup();
    fake.on('POST', `${as.issuer}/apis/regional/v1/ai/auth/transaction-token`, () =>
      json({ error: 'constraint_violation' }, 403),
    );
    await expect(agent.transactionToken('x')).rejects.toMatchObject({
      name: 'APIError',
      code: 'constraint_violation',
    });
    fake.on('POST', `${as.issuer}/apis/regional/v1/ai/auth/authorize`, () =>
      json({ data: { decision: 'maybe' } }),
    );
    await expect(
      agent.authorizeAction({
        token: new Secret('t'),
        txn: 'x',
        action: 'a',
        resource: undefined,
        context: undefined,
        expiresAt: new Date(),
      }),
    ).rejects.toMatchObject({
      code: 'response_invalid',
    });
  });
});

describe('approvals', () => {
  it('opens an approval with a signed assertion, once', async () => {
    const { agent, as, fake } = await setup();
    const approval = await agent.requestApproval('refund', {
      context: { order: '4411' },
      expiresInSeconds: 120,
    });
    expect(approval).toMatchObject({
      id: 'apr-1',
      status: 'pending',
      action: 'refund',
      context: { order: '4411' },
    });
    const body = JSON.parse(
      fake.to(`${as.issuer}/apis/regional/v1/ai/auth/request-approval`)[0]!.body,
    ) as Record<string, unknown>;
    expect(body).toMatchObject({ agent_id: AGENT_ID, requesting_action: 'refund', timeout_seconds: 120 });
  });

  it("maps the platform's 403 on approval status to NotSupportedError, and never polls it", async () => {
    const { agent, as } = await setup();
    await expect(agent.approval('apr-1')).rejects.toMatchObject({
      name: 'NotSupportedError',
      feature: 'agent_approval_status',
    });
    await expect(agent.waitForApproval('apr-1')).rejects.toMatchObject({ feature: 'agent_approval_status' });
    expect(as.approvalPolls).toBe(2);
  });

  it('waits for the decision once the project opens approval status to agents', async () => {
    const { agent, as, clock } = await setup();
    as.approvalStatus = 'approved';
    const done = await agent.waitForApproval('apr-1', { pollIntervalMs: 1000 });
    expect(done.status).toBe('approved');
    expect(clock.sleeps).toContain(1000);
    as.approvalStatus = 'pending';
    await expect(
      agent.waitForApproval('apr-1', { timeoutMs: 2500, pollIntervalMs: 1000 }),
    ).rejects.toMatchObject({
      name: 'WaitTimeout',
      code: 'wait_timeout',
      pendingId: 'apr-1',
    });
  });

  it('refuses an agent-configuration that points elsewhere', async () => {
    const { agent, as, fake } = await setup();
    fake.on('GET', `${as.issuer}/.well-known/agent-configuration`, () =>
      json({
        issuer: as.issuer,
        endpoints: { request_approval: 'https://evil.example/ra', approval: `${as.issuer}/a/{id}` },
      }),
    );
    await expect(agent.requestApproval('x')).rejects.toMatchObject({ name: 'DiscoveryError' });
    await expect(agent.requestApproval('')).rejects.toThrow('action is required');
  });
});
