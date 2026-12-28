import { describe, expect, it } from 'vitest';
import { APIError, ConfigurationError, TransportError } from '../../src/core/errors.js';
import { InstanceAuth, type Evidence } from '../../src/agents/instance.js';
import { AttestHold } from '../../src/agents/attest-backoff.js';
import { AuthFI } from '../../src/core/project.js';
import { AGENT, CONFIG, FakePlatform } from '../support/fake-platform.js';
import { json, networkError, type Recorded } from '../support/fake-fetch.js';
import { quiet } from '../support/platform-setup.js';
import { TestClock, unsignedJwt } from '../support/issuer.js';
import type { AttestBackoff } from '../../src/agents/attest-backoff.js';

const NO_JITTER: AttestBackoff = { random: () => 1 };

let serial = 0;
type Answer = (r: Recorded) => Response | Promise<Response>;

/** Evidence that is a new, unspent service-account token on every use. */
function freshEvidence(audience: string): Evidence {
  return {
    kind: 'k8s',
    source: '/var/run/token',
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
  const make = (project: AuthFI): InstanceAuth =>
    new InstanceAuth(project, {
      agentId: AGENT,
      evidence: freshEvidence(p.origin),
      ...(observe ? { observe: true } : { config: CONFIG }),
      attestBackoff: backoff,
    });
  const agent = make(af);
  return {
    clock,
    p,
    agent,
    /** Another credential of the same agent, as a program that connects again makes. */
    connect: (retries = 0) =>
      make(new AuthFI({ issuer: p.issuer, fetch: p.fetch, clock, retries, logger: quiet })),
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

  it('sends a 429 once, and a short Retry-After does not shorten the growing wait', async () => {
    const { connect, answer, attempts, clock } = await setup();
    const agent = connect(2);
    answer(refuse('slow_down', 429, { 'retry-after': '0' }));
    for (const [wait, total] of [
      [5_000, 1],
      [10_000, 2],
      [20_000, 3],
      [40_000, 4],
    ] as const) {
      await rejected(agent.token());
      expect(attempts()).toBe(total);
      clock.advance(wait - 100);
      await askMany(agent, 5);
      expect(attempts()).toBe(total);
      clock.advance(200);
    }
  });

  it('holds the opaque 401 with the long cap', async () => {
    const { agent, answer, attempts, clock } = await setup();
    answer(refuse('unauthorized', 401));
    for (let i = 0; i < 8; i += 1) {
      clock.advance(400_000);
      await rejected(agent.token());
    }
    const count = attempts();
    clock.advance(299_000);
    await askMany(agent, 5);
    expect(attempts()).toBe(count);
    clock.advance(1_100);
    await rejected(agent.token());
    expect(attempts()).toBe(count + 1);
  });

  it('keeps the wait when the program connects again', async () => {
    const { connect, answer, attempts, clock } = await setup();
    answer(refuse('unauthorized', 401));
    for (let elapsed = 0; elapsed < 3_600_000; elapsed += 20_000) {
      await rejected(connect().token());
      clock.advance(20_000);
    }
    // 5, 10, 20, ... 300 s, each rounded up to the program's own 20 s.
    expect(attempts()).toBeLessThanOrEqual(18);
  });

  it('sends one request for all credentials of an agent when the wait ends', async () => {
    const { connect, answer, attempts, clock } = await setup();
    answer(refuse('unauthorized', 401));
    const agents = Array.from({ length: 20 }, () => connect());
    for (const agent of agents) await rejected(agent.token());
    expect(attempts()).toBe(1);
    clock.advance(5_100);
    await Promise.all(agents.map((agent) => rejected(agent.token())));
    expect(attempts()).toBe(2);
    answer(undefined);
    clock.advance(10_100);
    await agents[0]!.token();
    await agents[1]!.token();
  });

  it('follows a longer Retry-After on a 503', async () => {
    const { agent, answer, attempts, clock } = await setup();
    answer(refuse('temporarily_unavailable', 503, { 'retry-after': '120' }));
    await rejected(agent.token());
    clock.advance(119_000);
    await askMany(agent, 5);
    expect(attempts()).toBe(1);
    clock.advance(1_100);
    await rejected(agent.token());
    expect(attempts()).toBe(2);
  });

  it('shares no wait between evidences that name no source', async () => {
    const { p, clock, answer, attempts } = await setup();
    const credential = (evidence: Evidence): InstanceAuth =>
      new InstanceAuth(new AuthFI({ issuer: p.issuer, fetch: p.fetch, clock, retries: 0, logger: quiet }), {
        agentId: AGENT,
        evidence,
        config: CONFIG,
        attestBackoff: NO_JITTER,
      });
    const unnamed = (): Evidence => ({ ...freshEvidence(p.origin), source: undefined });
    const one = unnamed();
    answer(refuse('unauthorized', 401));
    await rejected(credential(one).token());
    await rejected(credential(one).token());
    expect(attempts()).toBe(1);
    await rejected(credential(unnamed()).token());
    expect(attempts()).toBe(2);
  });

  it('starts no wait when a caller gives up, and a success it did not see clears the wait', async () => {
    const { connect, answer, attempts, clock } = await setup();
    const [first, second] = [connect(), connect()];
    answer(refuse('unauthorized', 401));
    await rejected(first.token());
    clock.advance(5_100);
    answer(undefined);
    const stop = new AbortController();
    const asked = first.token({ signal: stop.signal });
    stop.abort(new Error('the caller gave up'));
    await expect(asked).rejects.toThrow('the caller gave up');
    await first.token();
    await second.token();
    expect(attempts()).toBe(3);
  });

  it.each([
    ['temporarily_unavailable', 503, true],
    ['unauthorized', 401, false],
  ] as const)(
    'does not hide a valid token behind a %s given to another credential, unless it is a refusal',
    async (code, status, served) => {
      const { connect, answer, attempts, clock } = await setup();
      const [has, other] = [connect(), connect()];
      const token = await has.token();
      clock.advance(900_000 - 30_000);
      answer(refuse(code, status, { 'retry-after': '120' }));
      await rejected(other.token());
      if (served) {
        expect(await has.token()).toBe(token);
        await rejected(has.token({ force: true }));
      } else {
        await rejected(has.token());
      }
      expect(attempts()).toBe(2);
      clock.advance(31_000);
      await rejected(has.token());
    },
  );

  it('lets the next caller ask at once after an attempt that sent nothing', () => {
    const clock = new TestClock();
    const hold = new AttestHold(NO_JITTER);
    const refusal = new APIError('unauthorized', 'refused', { status: 401 });
    hold.failed(refusal, clock);
    clock.advance(5_000);
    const ticket = hold.check(clock);
    expect(() => hold.check(clock)).toThrow(APIError);
    hold.failed(new Error('no key'), clock, ticket);
    const next = hold.check(clock);
    hold.failed(refusal, clock, next, true);
    hold.failed(new Error('late'), clock, ticket); // an attempt that is over says nothing about a later one
    clock.advance(9_900);
    expect(() => hold.check(clock)).toThrow(APIError);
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
