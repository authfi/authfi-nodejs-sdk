import { SingleFlight } from '../core/cache.js';
import { ConfigurationError, TransportError } from '../core/errors.js';
import type { DPoPSigner } from '../core/dpop.js';
import { apiErrorOf, dataOf } from '../core/oauth.js';
import type { Core } from '../core/project.js';
import { Secret } from '../core/secret.js';
import { BaseTokenSource, type TokenOptions } from '../core/token-source.js';
import { contextOf, type HttpResponse } from '../core/transport.js';

/** Where the platform keeps sub-agents, below the plane and version prefix. */
export const SUB_AGENT_PATH = '/apis/regional/v1/ai/agents/subagents';

/** The most permissions one sub-agent holds; the platform refuses more. */
export const MAX_SUB_AGENT_PERMISSIONS = 64;

const RENEW_SKEW_MS = 30_000;

/** What the platform recorded for a sub-agent, and its first token. */
export interface SubAgentGrant {
  readonly agentId: string;
  readonly wimseId: string;
  readonly name: string;
  readonly parentAgentId: string;
  readonly rootAgentId: string;
  /** Generations below the registered agent: 1 for a sub-agent of the registered agent. */
  readonly depth: number;
  /** The agents above it, its parent first and the registered agent last. */
  readonly chain: readonly string[];
  readonly capabilities: readonly string[];
  /** The profile it runs. */
  readonly profile: string;
  /** What the platform's check of the profile came to: `approved`, `observed` or `skipped_no_approved_version`. */
  readonly profileCheck: string;
  /** The root's approved configuration version the token names: a number on the wire, 0 when there is none. */
  readonly cfgVer: number;
  readonly scope: string;
  readonly tokenType: string;
  readonly expiresIn: number;
}

/** What a caller says about the sub-agent it wants. */
export interface SubAgentRequest {
  /** What people read for this sub-agent in the console. */
  readonly name: string;
  /** A profile in the registered agent's approved configuration. */
  readonly profile: string;
  /** What it needs; never more than its parent holds (a wider request is refused whole, `ESUBAGENT002`). */
  readonly permissions: readonly string[];
  readonly audience?: string | undefined;
  readonly framework?: string | undefined;
  readonly signal?: AbortSignal | undefined;
}

/**
 * How a request reaches the platform with the maker's own credential (an agent's or a sub-agent's). It answers the
 * signer of the credential the request was sent with, so a sub-agent is bound to the key the platform saw proved.
 */
export type PostAsParent = (
  url: string,
  body: string,
  signal?: AbortSignal,
) => Promise<{ readonly res: HttpResponse; readonly signer: DPoPSigner | undefined }>;

/** What a parent hands a sub-agent it makes; internal to the SDK. */
export interface SubAgentInit {
  readonly core: Core;
  readonly post: PostAsParent;
  readonly bound: DPoPSigner | undefined;
  readonly sendTo: () => readonly string[];
  readonly framework: string | undefined;
  readonly grant: SubAgentGrant;
  readonly token: Secret;
  /** The audience the sub-agent was made for, sent again on every renewal. */
  readonly audience?: string | undefined;
}

function permissionsOf(values: readonly string[]): string[] {
  if (typeof values === 'string' || !Array.isArray(values)) {
    throw new ConfigurationError(
      'permissions is a list of the permissions the sub-agent needs, not a string',
    );
  }
  const out: string[] = [];
  for (const raw of values as unknown[]) {
    if (typeof raw !== 'string' || raw.trim() === '' || /\s/u.test(raw.trim())) {
      throw new ConfigurationError('a permission is a name with no spaces, such as mcp:crm.read');
    }
    if (!out.includes(raw.trim())) out.push(raw.trim());
  }
  if (out.length === 0) {
    throw new ConfigurationError('a sub-agent needs at least one permission, and only ones its parent holds');
  }
  if (out.length > MAX_SUB_AGENT_PERMISSIONS) {
    throw new ConfigurationError(
      `a sub-agent holds at most ${String(MAX_SUB_AGENT_PERMISSIONS)} permissions`,
    );
  }
  return out;
}

/** The request body for a new sub-agent; refuses a bad request before anything is sent. */
export function subAgentBody(request: SubAgentRequest, inheritedFramework: string | undefined): string {
  if (typeof request.name !== 'string' || request.name.trim() === '') {
    throw new ConfigurationError('name is required: it is what people read for this sub-agent');
  }
  if (typeof request.profile !== 'string' || request.profile.trim() === '') {
    throw new ConfigurationError(
      "profile is required: the name of a profile in the registered agent's approved configuration",
    );
  }
  const body: Record<string, unknown> = {
    name: request.name.trim(),
    profile: request.profile.trim(),
    permissions: permissionsOf(request.permissions),
  };
  if (request.audience) body.audience = request.audience;
  const framework = request.framework ?? inheritedFramework;
  if (framework) body.framework = framework;
  return JSON.stringify(body);
}

function text(data: Record<string, unknown>, key: string, url: string, res: HttpResponse): string {
  const value = data[key];
  if (typeof value !== 'string' || value === '') {
    throw new TransportError('response_invalid', `${url} answered no ${key}`, {
      ...contextOf(res),
      retryable: false,
    });
  }
  return value;
}

/** What a renewal answers: the same agent, what it holds now and a token. The platform sends no lineage. */
export interface SubAgentRenewal {
  readonly agentId: string;
  readonly capabilities: readonly string[];
  /** 0 when the answer carries none: the spawn's stands. */
  readonly cfgVer: number;
  readonly scope: string;
  readonly tokenType: string;
  readonly expiresIn: number;
  readonly token: Secret;
}

interface Answer {
  readonly found: Record<string, unknown>;
  readonly fail: (what: string) => never;
  readonly list: (key: string) => string[];
  readonly cfgVer: number;
  readonly expires: number;
}

function answerOf(res: HttpResponse, url: string): Answer {
  if (res.status !== 200 && res.status !== 201) throw apiErrorOf(res);
  const data = dataOf(res);
  if (typeof data !== 'object' || data === null) {
    throw new TransportError('response_invalid', `${url} answered no data`, {
      ...contextOf(res),
      retryable: false,
    });
  }
  const found = data as Record<string, unknown>;
  const fail = (what: string): never => {
    throw new TransportError('response_invalid', `${url} answered ${what}`, {
      ...contextOf(res),
      retryable: false,
    });
  };
  const list = (key: string): string[] => {
    const v = found[key];
    if (!Array.isArray(v) || !v.every((x) => typeof x === 'string')) return fail(`no ${key}`);
    return v;
  };
  const cfg = found.cfg_ver;
  if (cfg !== undefined && cfg !== null && (typeof cfg !== 'number' || !Number.isInteger(cfg) || cfg < 0)) {
    fail('a cfg_ver that is not a number');
  }
  const expires = found.expires_in;
  if (typeof expires !== 'number' || !Number.isInteger(expires) || expires <= 0) {
    fail('no positive expires_in');
  }
  return { found, fail, list, cfgVer: typeof cfg === 'number' ? cfg : 0, expires: expires as number };
}

/** Reads a renewal: the agent it is for, what it holds now and the token. Any lineage in the answer is ignored. */
export function parseSubAgentRenewal(res: HttpResponse, url: string, agentId: string): SubAgentRenewal {
  const { found, fail, list, cfgVer, expires } = answerOf(res, url);
  if (text(found, 'agent_id', url, res) !== agentId) fail('a renewal for another agent');
  return {
    agentId,
    capabilities: Object.freeze(list('capabilities')),
    cfgVer,
    scope: typeof found.scope === 'string' ? found.scope : '',
    tokenType: typeof found.token_type === 'string' ? found.token_type : 'Bearer',
    expiresIn: expires,
    token: new Secret(text(found, 'access_token', url, res)),
  };
}

/** Reads the platform's answer to a spawn: the sub-agent and its token, or its refusal. */
export function parseSubAgent(res: HttpResponse, url: string): { grant: SubAgentGrant; token: Secret } {
  const { found, fail, list, cfgVer, expires } = answerOf(res, url);
  const agentId = text(found, 'agent_id', url, res);
  const parentAgentId = text(found, 'parent_agent_id', url, res);
  const rootAgentId = text(found, 'root_agent_id', url, res);
  if (agentId === parentAgentId || agentId === rootAgentId) fail("an identity that is its parent's");
  const depth = found.depth;
  if (typeof depth !== 'number' || !Number.isInteger(depth) || depth < 1) fail('no depth');
  const chain = list('chain');
  if (chain[0] !== parentAgentId || chain[chain.length - 1] !== rootAgentId) {
    fail('a chain that does not run from its parent to its root');
  }
  const capabilities = list('capabilities');
  return {
    token: new Secret(text(found, 'access_token', url, res)),
    grant: {
      agentId,
      wimseId: typeof found.wimse_id === 'string' ? found.wimse_id : '',
      name: typeof found.name === 'string' ? found.name : '',
      parentAgentId,
      rootAgentId,
      depth: depth as number,
      chain: Object.freeze(chain),
      capabilities: Object.freeze(capabilities),
      profile: typeof found.profile === 'string' ? found.profile : '',
      profileCheck: typeof found.profile_check === 'string' ? found.profile_check : '',
      cfgVer,
      scope: typeof found.scope === 'string' ? found.scope : '',
      tokenType: typeof found.token_type === 'string' ? found.token_type : 'Bearer',
      expiresIn: expires,
    },
  };
}

/** Makes a sub-agent with the maker's own credential. Never retried: a second request would make a second one. */
export async function spawnSubAgent(
  core: Core,
  post: PostAsParent,
  sendTo: () => readonly string[],
  parent: { readonly agentId: string; readonly rootAgentId: string; readonly chain: readonly string[] },
  inheritedFramework: string | undefined,
  request: SubAgentRequest,
): Promise<SubAgent> {
  const body = subAgentBody(request, inheritedFramework);
  const url = `${await core.apiOrigin(request.signal)}${SUB_AGENT_PATH}`;
  const { res, signer } = await post(url, body, request.signal);
  const { grant, token } = parseSubAgent(res, url);
  const expected = [parent.agentId, ...parent.chain];
  if (
    grant.agentId === parent.agentId ||
    grant.parentAgentId !== parent.agentId ||
    grant.rootAgentId !== parent.rootAgentId ||
    grant.depth !== expected.length ||
    grant.chain.length !== expected.length ||
    grant.chain.some((id, n) => id !== expected[n])
  ) {
    throw new TransportError(
      'response_invalid',
      `${url} answered a sub-agent that does not extend its parent's chain`,
      { retryable: false },
    );
  }
  return new SubAgent({
    audience: request.audience,
    core,
    post,
    bound: signer,
    sendTo,
    framework: request.framework ?? inheritedFramework,
    grant,
    token,
  });
}

/**
 * An agent of its own, made by a running agent for one part of its work. A {@link TokenSource}: give it to an adapter
 * in the agent's place and its calls are its own, held to what it holds. It holds no key, so only the agent that made
 * it can get a token for it, and it holds no more than that agent holds (a request for more is `ESUBAGENT002` and
 * nothing is made). Up to four generations below the registered agent; the platform refuses a fifth (`ESUBAGENT003`). {@link SubAgent.close} forgets the credential;
 * the platform's record of the sub-agent stays, as evidence.
 */
export class SubAgent extends BaseTokenSource {
  readonly #core: Core;
  readonly #post: PostAsParent;
  readonly #bound: DPoPSigner | undefined;
  readonly #sendTo: () => readonly string[];
  readonly #framework: string | undefined;
  readonly #flight = new SingleFlight<0, void>();
  #grant: SubAgentGrant;
  #token: Secret | undefined;
  #expiresAt: number;
  readonly #audience: string | undefined;

  constructor(init: SubAgentInit) {
    super(init.core.fetch);
    this.#core = init.core;
    this.#post = init.post;
    this.#bound = init.bound;
    this.#sendTo = init.sendTo;
    this.#framework = init.framework;
    this.#grant = init.grant;
    this.#token = init.token;
    this.#audience = init.audience;
    this.#expiresAt = init.core.clock.now() + init.grant.expiresIn * 1000;
  }

  get agentId(): string {
    return this.#grant.agentId;
  }
  get wimseId(): string {
    return this.#grant.wimseId;
  }
  get name(): string {
    return this.#grant.name;
  }
  get parentAgentId(): string {
    return this.#grant.parentAgentId;
  }
  get rootAgentId(): string {
    return this.#grant.rootAgentId;
  }
  get depth(): number {
    return this.#grant.depth;
  }
  get chain(): readonly string[] {
    return this.#grant.chain;
  }
  /** What it holds now: no more than its parent holds. */
  get permissions(): readonly string[] {
    return this.#grant.capabilities;
  }
  /** What the platform recorded, with the profile and its check. */
  get grant(): SubAgentGrant {
    return this.#grant;
  }
  get sendTo(): readonly string[] {
    return this.#sendTo();
  }
  override get dpop(): DPoPSigner | undefined {
    return this.#bound;
  }

  /** The sub-agent's token, renewed from its parent's grants as they are now when it is about to end. */
  async token(options: TokenOptions = {}): Promise<string> {
    this.#live();
    if (options.force === true || this.#core.clock.now() >= this.#expiresAt - RENEW_SKEW_MS) {
      await this.#flight.run(0, () => this.#renew(options.signal), options.signal);
    }
    return this.#live().reveal();
  }

  #live(): Secret {
    if (this.#token === undefined) {
      throw new ConfigurationError('this sub-agent is closed: its credential was forgotten');
    }
    return this.#token;
  }

  async #renew(signal?: AbortSignal): Promise<void> {
    const url = `${await this.#core.apiOrigin(signal)}${SUB_AGENT_PATH}/${encodeURIComponent(this.#grant.agentId)}/token`;
    const { res } = await this.#post(
      url,
      this.#audience ? JSON.stringify({ audience: this.#audience }) : '{}',
      signal,
    );
    const grant = parseSubAgentRenewal(res, url, this.#grant.agentId);
    // A renewal answered after close() must not bring the credential back.
    if (this.#token === undefined) return;
    this.#grant = {
      ...this.#grant,
      // What it holds is what the platform says now: a grant its parent lost is not in the new token.
      capabilities: grant.capabilities,
      cfgVer: grant.cfgVer || this.#grant.cfgVer,
      scope: grant.scope,
      tokenType: grant.tokenType,
      expiresIn: grant.expiresIn,
    };
    this.#token = grant.token;
    this.#expiresAt = this.#core.clock.now() + grant.expiresIn * 1000;
  }

  /** A sub-agent of this one: see `Agent.subAgent`. */
  async subAgent(request: SubAgentRequest): Promise<SubAgent> {
    if (this.#token === undefined) {
      throw new ConfigurationError('this sub-agent is closed: it cannot make another');
    }
    return spawnSubAgent(
      this.#core,
      (url, body, signal) => this.#postAsSelf(url, body, signal),
      this.#sendTo,
      { agentId: this.#grant.agentId, rootAgentId: this.#grant.rootAgentId, chain: this.#grant.chain },
      this.#framework,
      request,
    );
  }

  async #postAsSelf(
    url: string,
    body: string,
    signal?: AbortSignal,
  ): Promise<{ res: HttpResponse; signer: DPoPSigner | undefined }> {
    const token = new Secret(await this.token(signal === undefined ? {} : { signal }));
    const res = await this.#core.transport.send({
      method: 'POST',
      url,
      retry: 'unsafe',
      signal,
      ...(this.#bound === undefined ? {} : { dpop: { signer: this.#bound, accessToken: token } }),
      headers: {
        authorization: `${this.#bound === undefined ? 'Bearer' : 'DPoP'} ${token.reveal()}`,
        'content-type': 'application/json',
      },
      body,
    });
    return { res, signer: this.#bound };
  }

  /** Forgets the credential. A closed sub-agent is not renewed: asking it for a token is an error. */
  close(): void {
    this.#token = undefined;
  }

  /** Runs `use` with the sub-agent and forgets its credential after, whatever happens. */
  async run<T>(use: (sub: SubAgent) => Promise<T>): Promise<T> {
    try {
      return await use(this);
    } finally {
      this.close();
    }
  }

  override toString(): string {
    return `SubAgent(${this.#grant.agentId}, parent ${this.#grant.parentAgentId}, depth ${String(this.#grant.depth)})`;
  }

  toJSON(): { kind: 'sub_agent'; agent_id: string; parent_agent_id: string; depth: number } {
    return {
      kind: 'sub_agent',
      agent_id: this.#grant.agentId,
      parent_agent_id: this.#grant.parentAgentId,
      depth: this.#grant.depth,
    };
  }

  [Symbol.for('nodejs.util.inspect.custom')](): string {
    return this.toString();
  }
}
