import { describe, expect, it } from 'vitest';
import { APIError, ConfigurationError, TransportError, type OAuthError } from '../../src/core/errors.js';
import { Secret } from '../../src/core/secret.js';
import { registerAuthFITelemetry } from '../../src/otel/index.js';
import { InstanceAuth, type Evidence } from '../../src/agents/instance.js';
import { AuthFI } from '../../src/core/project.js';
import { AGENT, CONFIG, FakePlatform } from '../support/fake-platform.js';
import { json, networkError, type Recorded } from '../support/fake-fetch.js';
import { quiet } from '../support/platform-setup.js';
import { API, ISSUER, TestClock, TestIssuer, unsignedJwt } from '../support/issuer.js';
import type { AttestBackoff } from '../../src/agents/attest-backoff.js';

const NO_JITTER: AttestBackoff = { random: () => 1 };

let serial = 0;
type Answer = (r: Recorded) => Response | Promise<Response>;

/** Evidence that is a new, unspent service-account token on every use. */
function freshEvidence(audience: string): Evidence {
  return {
    kind: 'k8s',
    token: () =>
      Promise.resolve(
        unsignedJwt(
          { alg: 'RS256' },
          { aud: audience, jti: `sa-${String(++serial)}`, sub: 'system:serviceaccount:a:b' },
        ),
      ),
  };
}

async function setup(backoff: AttestBackoff = NO_JITTER, observe = false) {
  const clock = new TestClock();
  clock.wall = Date.UTC(2026, 9, 30, 12, 0, 0);
  const p = await FakePlatform.create(clock);
  const attestUrl = `${p.origin}/apis/regional/v1/ai/agents/attest`;
  const real = (p as unknown as { attest(r: Recorded): Promise<Response> }).attest.bind(p);
  let answer: Answer | undefined;
  p.t.fake.on('POST', attestUrl, (r) => (answer === undefined ? real(r) : answer(r)));
  const af = new AuthFI({ issuer: p.issuer, fetch: p.fetch, clock, retries: 0, logger: quiet });
  const agent = new InstanceAuth(af, {
    agentId: AGENT,
    evidence: freshEvidence(p.origin),
    ...(observe ? { observe: true } : { config: CONFIG }),
    attestBackoff: backoff,
  });
  return {
    clock,
    p,
    agent,
    attempts: () => p.t.fake.to(attestUrl).length,
    answer: (next: Answer | undefined) => {
      answer = next;
    },
  };
}

const refuse =
  (code = 'config_not_approved', status = 403, headers: Record<string, string> = {}): Answer =>
  () =>
    json({ error: code, error_description: 'no approved configuration' }, status, headers);

async function rejected(promise: Promise<unknown>): Promise<APIError> {
  const error = await promise.then(
    () => undefined,
    (e: unknown) => e,
  );
  expect(error).toBeInstanceOf(APIError);
  return error as APIError;
}

async function askMany(agent: InstanceAuth, times = 50): Promise<APIError[]> {
  const out: APIError[] = [];
  for (let i = 0; i < times; i += 1) out.push(await rejected(agent.token({ force: true })));
  return out;
}

describe('an instance whose attestation is refused holds the refusal', () => {
  it('asks once, not on every call', async () => {
    const { agent, answer, attempts } = await setup();
    answer(refuse());
    await askMany(agent);
    expect(attempts()).toBe(1);
  });

  it('raises the same error type, saying it is held and when the next attempt is allowed', async () => {
    const { agent, answer } = await setup();
    answer(refuse());
    const first = await rejected(agent.token());
    const held = (await askMany(agent, 1))[0]!;
    expect(held).toBeInstanceOf(APIError);
    expect(held.code).toBe('config_not_approved');
    expect(held.status).toBe(403);
    expect(held.message).toMatch(
      /held refusal: no request was sent; the next attempt is allowed in 5s, at 2026-10-30T12:00:05\.000Z/,
    );
    expect(first.message).not.toMatch(/held refusal/);
    expect((held as unknown as { held: boolean }).held).toBe(true);
  });

  it('doubles the wait, and sends exactly one more request when it ends', async () => {
    const { agent, answer, attempts, clock } = await setup();
    answer(refuse());
    await rejected(agent.token());
    for (const [wait, total] of [
      [5_000, 2],
      [10_000, 3],
      [20_000, 4],
    ] as const) {
      clock.advance(wait - 100);
      await askMany(agent, 20);
      expect(attempts()).toBe(total - 1);
      clock.advance(200);
      await rejected(agent.token());
      expect(attempts()).toBe(total);
      await askMany(agent, 20);
      expect(attempts()).toBe(total);
    }
  });

  it('stops growing at the cap', async () => {
    const { agent, answer, attempts, clock } = await setup();
    answer(refuse());
    for (let i = 0; i < 12; i += 1) {
      clock.advance(400_000);
      await rejected(agent.token());
    }
    const count = attempts();
    clock.advance(299_500);
    await askMany(agent, 5);
    expect(attempts()).toBe(count);
    clock.advance(1_000);
    await rejected(agent.token());
    expect(attempts()).toBe(count + 1);
  });

  it('jitters the wait below its ceiling', async () => {
    const { agent, answer, attempts, clock } = await setup({ random: () => 0 });
    answer(refuse());
    await rejected(agent.token());
    clock.advance(2_400);
    await askMany(agent, 3);
    expect(attempts()).toBe(1);
    clock.advance(200);
    await rejected(agent.token());
    expect(attempts()).toBe(2);
  });

  it('clears the wait on a success', async () => {
    const { agent, answer, attempts, clock } = await setup();
    answer(refuse());
    for (const wait of [5_100, 10_100, 20_100, 40_100]) {
      await rejected(agent.token());
      clock.advance(wait);
    }
    answer(undefined);
    await agent.token();
    expect(agent.instanceId).toBeDefined();
    clock.advance(900_000);
    answer(refuse());
    await rejected(agent.token({ force: true }));
    const before = attempts();
    clock.advance(5_100);
    await rejected(agent.token({ force: true }));
    expect(attempts()).toBe(before + 1);
  });

  it('asks again sooner after a 503, and after a network failure', async () => {
    const { agent, answer, attempts, clock } = await setup();
    answer(() => json({ error: 'temporarily_unavailable' }, 503));
    for (let i = 0; i < 10; i += 1) {
      clock.advance(400_000);
      await rejected(agent.token());
    }
    const count = attempts();
    clock.advance(29_000);
    await askMany(agent, 5);
    expect(attempts()).toBe(count);
    clock.advance(1_100);
    await rejected(agent.token());
    expect(attempts()).toBe(count + 1);

    answer(networkError);
    clock.advance(400_000);
    const failed = await agent.token().then(
      () => undefined,
      (e: unknown) => e,
    );
    expect(failed).toBeInstanceOf(TransportError);
    const seen = attempts();
    for (let i = 0; i < 20; i += 1) {
      await expect(agent.token({ force: true })).rejects.toBeInstanceOf(TransportError);
    }
    expect(attempts()).toBe(seen);
  });

  it('holds a 429 for its Retry-After, capped at the maximum wait', async () => {
    const { agent, answer, attempts, clock } = await setup();
    answer(refuse('rate_limited', 429, { 'retry-after': '90' }));
    await rejected(agent.token());
    clock.advance(89_000);
    await askMany(agent, 10);
    expect(attempts()).toBe(1);
    clock.advance(1_500);
    answer(refuse('rate_limited', 429, { 'retry-after': '86400' }));
    await rejected(agent.token());
    expect(attempts()).toBe(2);
    clock.advance(299_000);
    await askMany(agent, 3);
    expect(attempts()).toBe(2);
    clock.advance(2_000);
    await rejected(agent.token());
    expect(attempts()).toBe(3);
  });

  it('holds the opaque 401 of an instance that asked to be observed', async () => {
    const { agent, attempts } = await setup(NO_JITTER, true);
    await askMany(agent, 20);
    expect(attempts()).toBe(1);
  });

  it('makes one request for callers that arrive together, each asking for a different resource', async () => {
    const { agent, answer, attempts } = await setup();
    answer(async () => {
      await new Promise((resolve) => setTimeout(resolve, 20));
      return refuse()({} as Recorded);
    });
    const results = await Promise.allSettled(
      Array.from({ length: 16 }, (_, i) => agent.token({ resource: `api_${String(i)}` })),
    );
    expect(results.every((r) => r.status === 'rejected' && r.reason instanceof APIError)).toBe(true);
    expect(attempts()).toBe(1);
  });

  it('lets a caller cancel without failing the callers that joined the same attempt', async () => {
    const { agent, p, answer, attempts } = await setup();
    p.attestLifetime = 61;
    const request = await agent.requestUserToken({ loginHint: 'a@b.c', bindingMessage: 'Refund' });
    let release: (() => void) | undefined;
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    const real = (p as unknown as { attest(r: Recorded): Promise<Response> }).attest.bind(p);
    answer(async (r) => {
      await gate;
      return real(r);
    });
    const controller = new AbortController();
    const poll = agent.awaitUserToken(request, { signal: controller.signal });
    await new Promise((resolve) => setTimeout(resolve, 20));
    const joined = agent.token({ resource: 'api_b' });
    await new Promise((resolve) => setTimeout(resolve, 20));
    expect(attempts()).toBe(2);
    controller.abort(new Error('cancelled by the poller'));
    await expect(poll).rejects.toThrow('cancelled by the poller');
    release?.();
    await expect(joined).resolves.toMatch(/^eyJ/);
    await agent.token({ resource: 'api_c' });
    expect(attempts()).toBe(2);
  });

  it('holds a network failure with the short cap, not the terminal one', async () => {
    const { agent, answer, attempts, clock } = await setup();
    answer(networkError);
    for (let i = 0; i < 10; i += 1) {
      clock.advance(400_000);
      await expect(agent.token({ force: true })).rejects.toBeInstanceOf(TransportError);
    }
    const count = attempts();
    clock.advance(29_000);
    await expect(agent.token({ force: true })).rejects.toBeInstanceOf(TransportError);
    expect(attempts()).toBe(count);
    clock.advance(1_100);
    await expect(agent.token({ force: true })).rejects.toBeInstanceOf(TransportError);
    expect(attempts()).toBe(count + 1);
  });

  it('holds the opaque 401 of an observing instance with the terminal cap', async () => {
    const { agent, attempts, clock } = await setup(NO_JITTER, true);
    for (let i = 0; i < 10; i += 1) {
      clock.advance(400_000);
      await rejected(agent.token());
    }
    const count = attempts();
    clock.advance(250_000);
    await askMany(agent, 3);
    expect(attempts()).toBe(count);
    clock.advance(50_000);
    await rejected(agent.token());
    expect(attempts()).toBe(count + 1);
  });

  it('holds a 429 with Retry-After 0 for at least a second', async () => {
    const { agent, answer, attempts, clock } = await setup();
    answer(refuse('rate_limited', 429, { 'retry-after': '0' }));
    await rejected(agent.token());
    await askMany(agent, 20);
    expect(attempts()).toBe(1);
    clock.advance(1_100);
    await rejected(agent.token());
    expect(attempts()).toBe(2);
  });

  it('does not hold a local error', async () => {
    const { clock, p } = await setup();
    const af = new AuthFI({ issuer: p.issuer, fetch: p.fetch, clock, retries: 0, logger: quiet });
    let broken = true;
    const agent = new InstanceAuth(af, {
      agentId: AGENT,
      config: CONFIG,
      evidence: {
        kind: 'k8s',
        token: (request) =>
          broken
            ? Promise.reject(new ConfigurationError('cannot read the evidence file'))
            : freshEvidence(p.origin).token(request),
      },
    });
    for (let i = 0; i < 3; i += 1) await expect(agent.token()).rejects.toBeInstanceOf(ConfigurationError);
    broken = false;
    await agent.token();
    expect(agent.instanceId).toBeDefined();
  });

  it('refuses a backoff that cannot work', async () => {
    const { p, clock } = await setup();
    const af = new AuthFI({ issuer: p.issuer, fetch: p.fetch, clock, logger: quiet });
    const make = (attestBackoff: AttestBackoff) =>
      new InstanceAuth(af, {
        agentId: AGENT,
        config: CONFIG,
        evidence: freshEvidence(p.origin),
        attestBackoff,
      });
    expect(() => make({ baseMs: 0 })).toThrow(ConfigurationError);
    expect(() => make({ baseMs: 10, maxMs: 5 })).toThrow(ConfigurationError);
    expect(() => make({ baseMs: 10, unavailableMaxMs: 5 })).toThrow(ConfigurationError);
  });
});

describe('a refused token request is held', () => {
  async function client(answer: () => Response) {
    const t = await TestIssuer.create();
    const clock = new TestClock();
    let asked = 0;
    t.fake.on('POST', `${ISSUER}/oauth/token`, () => {
      asked += 1;
      return answer();
    });
    const af = new AuthFI({ issuer: t.issuer, fetch: t.fake.fetch, clock, retries: 0, logger: quiet });
    const m2m = af.clientCredentials({
      clientId: 'app_m',
      clientSecret: new Secret('s3cret'),
      resource: API,
      sendTo: ['https://api.example.com'],
    });
    const call = () =>
      m2m.token().then(
        () => undefined,
        (e: unknown) => e as OAuthError,
      );
    return { af, clock, m2m, call, asked: () => asked };
  }

  it.each([
    [401, 'invalid_client'],
    [403, 'access_denied'],
    [400, 'unauthorized_client'],
  ])('asks only slowly after a %i %s, and says a person has to act', async (status, code) => {
    const c = await client(() => json({ error: code }, status));
    await c.call();
    const held = await c.call();
    expect(held).toMatchObject({ code, status });
    expect(held!.message).toContain('a person has to act');
    expect(c.asked()).toBe(1);
    for (let i = 0; i < 100; i += 1) {
      c.clock.advance(864_000);
      await c.call();
      await c.call();
    }
    expect(c.asked()).toBe(101);
  });

  it.each([
    [429, '120', 120_000],
    [503, '120', 120_000],
    [429, '0', 1_000],
  ])('obeys Retry-After on a %i (%s)', async (status, header, waitMs) => {
    const c = await client(() => json({ error: 'slow_down' }, status, { 'retry-after': header }));
    await c.call();
    c.clock.advance(waitMs - 100);
    await c.call();
    expect(c.asked()).toBe(1);
    c.clock.advance(200);
    await c.call();
    expect(c.asked()).toBe(2);
  });

  it('is not asked again by a trace export', async () => {
    const c = await client(() => json({ error: 'invalid_client' }, 401));
    const telemetry = registerAuthFITelemetry({ source: c.m2m, global: false, logger: quiet });
    const gateway = c.m2m.gateway();
    await gateway.fetch(gateway.otlpTracesUrl, { method: 'POST' }).catch(() => undefined);
    for (let i = 0; i < 10; i += 1) {
      c.clock.advance(3_600_000);
      telemetry.tracer.startSpan('step').end();
      await telemetry.forceFlush().catch(() => undefined);
    }
    expect(c.asked()).toBe(1);
    await telemetry.shutdown().catch(() => undefined);
  });

  /** Refuses the token of the resources in `refused`, and counts the requests for each. */
  async function exporting() {
    const t = await TestIssuer.create();
    const clock = new TestClock();
    const refused = new Set<string>();
    const asked: string[] = [];
    t.fake.on('POST', `${ISSUER}/oauth/token`, (r) => {
      const resource = new URLSearchParams(r.body).get('resource') ?? '';
      asked.push(resource);
      return refused.has(resource)
        ? json({ error: 'access_denied' }, 403)
        : json({ access_token: `at-${String(asked.length)}`, token_type: 'Bearer', expires_in: 36_000 });
    });
    let exported = 0;
    t.fake.on('POST', `${ISSUER}/gateway/otlp/v1/traces`, () => {
      exported += 1;
      return new Response(new Uint8Array(), { headers: { 'content-type': 'application/x-protobuf' } });
    });
    const af = new AuthFI({ issuer: t.issuer, fetch: t.fake.fetch, clock, retries: 0, logger: quiet });
    const m2m = af.clientCredentials({
      clientId: 'app_m',
      clientSecret: new Secret('s3cret'),
      resource: API,
      sendTo: ['https://api.example.com'],
    });
    const telemetry = registerAuthFITelemetry({ source: m2m, global: false, logger: quiet });
    const step = async () => {
      telemetry.tracer.startSpan('step').end();
      await telemetry.forceFlush().catch(() => undefined);
    };
    return { clock, refused, asked, m2m, step, exported: () => exported };
  }

  it('leaves an export its held token when another resource is refused', async () => {
    const c = await exporting();
    await c.step();
    c.refused.add(API);
    await expect(c.m2m.token()).rejects.toMatchObject({ code: 'access_denied' });
    const before = c.asked.length;
    await c.step();
    expect(c.exported()).toBe(2);
    expect(c.asked).toHaveLength(before);
  });

  it('does not let an export sign in for its refused resource because another succeeded', async () => {
    const c = await exporting();
    const door = `${ISSUER}/gateway/mcp`;
    c.refused.add(door);
    await c.step();
    await c.m2m.token();
    c.clock.advance(3_600_000);
    const before = c.asked.length;
    await c.step();
    expect(c.asked).toHaveLength(before);
    expect(c.exported()).toBe(0);
  });
});
