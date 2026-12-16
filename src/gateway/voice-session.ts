import { asksForNonce } from '../core/dpop.js';
import { VoiceSessionError } from '../core/errors.js';
import type { Clock } from '../core/clock.js';
import type { Logger } from '../core/logger.js';
import { credentialHeaders, type FreshToken } from '../core/token-source.js';

/** The longest model name the Realtime door reads, in bytes (`maxModelParam` in authfi-regional-mcp). */
export const MAX_MODEL_BYTES = 200;
/** A token with fewer milliseconds than this left is not used to open a session: the door ends it at expiry. */
export const MIN_REMAINING_MS = 30_000;

/** What a failed upgrade tells the session: the HTTP status and headers of the door's answer. */
export interface UpgradeAnswer {
  readonly status: number;
  readonly headers: Headers | Readonly<Record<string, string>>;
}

/**
 * One Realtime session's own token. Made by `gateway.voiceSession({ model })`.
 *
 * The token is minted when the session is made, bound to the agent's key, never read from the cache and never given to
 * another session. {@link VoiceSession.headers} signs the one upgrade; a second call fails with `voice_session_spent`. When the
 * door closes the socket with `EREALTIME010` (the token ran out), or the socket drops, {@link VoiceSession.renew} opens a new session.
 */
export class VoiceSession {
  /** The Realtime door's WebSocket URL for this session's model. */
  readonly url: string;
  /** The model this session asked for. */
  readonly model: string;
  #fresh: FreshToken | undefined;
  #proofs = 0;
  #retried = false;
  readonly #door: string;
  readonly #clock: Clock;
  readonly #log: Logger;
  readonly #renew: () => Promise<VoiceSession>;

  /** Use `gateway.voiceSession({ model })`. */
  constructor(init: {
    url: string;
    door: string;
    model: string;
    fresh: FreshToken;
    clock: Clock;
    logger: Logger;
    renew: () => Promise<VoiceSession>;
  }) {
    this.url = init.url;
    this.#door = init.door;
    this.model = init.model;
    this.#fresh = init.fresh;
    this.#clock = init.clock;
    this.#log = init.logger;
    this.#renew = init.renew;
    this.#log.info('voice session opened', {
      model: init.model,
      expiresInSeconds: Math.round((init.fresh.expiresAt - init.clock.now()) / 1000),
    });
  }

  /** When the session's token expires (the door ends the session then); undefined once closed. */
  get expiresAt(): Date | undefined {
    return this.#fresh === undefined ? undefined : new Date(this.#fresh.expiresAt);
  }

  /** True once {@link VoiceSession.close} ran: the token is dropped and nothing can be signed with it. */
  get closed(): boolean {
    return this.#fresh === undefined;
  }

  /** True when the token is sender-constrained (DPoP); false for a Bearer token. */
  get bound(): boolean {
    return this.#fresh?.dpop !== undefined;
  }

  /** The headers for this session's one WebSocket upgrade: `Authorization` and, when bound, a `DPoP` proof. */
  async headers(): Promise<Record<string, string>> {
    const fresh = this.#live();
    if (this.#proofs > 0) {
      throw new VoiceSessionError(
        'voice_session_spent',
        'this voice session already opened its socket; a reconnect is a new session',
      );
    }
    this.#proofs = 1;
    return this.#sign(fresh);
  }

  /**
   * The one retry a `use_dpop_nonce` refusal of the upgrade asks for (same token, new proof), or undefined when the answer
   * asks for none or the retry was used.
   */
  async retryHeaders(answer: UpgradeAnswer, body = ''): Promise<Record<string, string> | undefined> {
    const fresh = this.#live();
    const key = fresh.dpop;
    if (key === undefined || this.#proofs === 0 || this.#retried) return undefined;
    const headers = answer.headers instanceof Headers ? answer.headers : new Headers(answer.headers);
    if (!asksForNonce(answer.status, headers, body) || !key.rememberNonce(this.#door, headers))
      return undefined;
    this.#retried = true;
    return this.#sign(fresh);
  }

  /** Ends the session on the client side: drops the token. Safe to call again. */
  close(): void {
    if (this.#fresh === undefined) return;
    this.#fresh = undefined;
    this.#log.info('voice session closed', { model: this.model });
  }

  /** Closes this session and opens a new one for the same model, with a token of its own. */
  async renew(): Promise<VoiceSession> {
    this.close();
    return this.#renew();
  }

  /** Lets `using session = await gateway.voiceSession(...)` close it. */
  [Symbol.dispose](): void {
    this.close();
  }

  #live(): FreshToken {
    const fresh = this.#fresh;
    if (fresh === undefined)
      throw new VoiceSessionError('voice_session_closed', 'this voice session is closed; open a new one');
    if (fresh.expiresAt - this.#clock.now() < MIN_REMAINING_MS) {
      throw new VoiceSessionError(
        'voice_session_expired',
        "this voice session's token is about to expire; call renew() for a new session",
      );
    }
    return fresh;
  }

  #sign(fresh: FreshToken): Promise<Record<string, string>> {
    return credentialHeaders(fresh.token.reveal(), fresh.dpop, 'GET', this.#door);
  }

  /** The model and state only, never the token. */
  toString(): string {
    return `VoiceSession(${this.model}, ${this.closed ? 'closed' : 'open'})`;
  }

  toJSON(): { model: string; closed: boolean } {
    return { model: this.model, closed: this.closed };
  }
}

/** The `?model=` query the door reads, or an empty string for a name it would refuse. */
export function modelQuery(model: string): string {
  const name = model.trim();
  for (let i = 0; i < name.length; i += 1) {
    const code = name.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) return '';
  }
  if (name === '' || new TextEncoder().encode(name).length > MAX_MODEL_BYTES) return '';
  return `?model=${encodeURIComponent(name).replace(/%2F/gi, '/').replace(/%3A/gi, ':')}`;
}
