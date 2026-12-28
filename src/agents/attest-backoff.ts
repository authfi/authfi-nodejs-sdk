import { AuthFIError, ConfigurationError, DiscoveryError, TransportError } from '../core/errors.js';
import type { Clock } from '../core/clock.js';

/** The wait between attestation attempts after a failure: exponential, jittered, capped. */
export interface AttestBackoff {
  /** Milliseconds before the second attempt; each further failure doubles it (default 5 000). */
  readonly baseMs?: number | undefined;
  /** The cap after a 401, a 429 or a refusal that needs a person, and on a `Retry-After` (default 300 000). */
  readonly maxMs?: number | undefined;
  /** The cap after a 5xx, a network failure or another refusal (default 30 000). */
  readonly unavailableMaxMs?: number | undefined;
  /** A random number in [0, 1); the wait is its ceiling times `0.5 + 0.5 * random()` (default `Math.random`). */
  readonly random?: (() => number) | undefined;
}

/** The refusal codes that stay until a person approves a configuration. */
const TERMINAL_CODES: ReadonlySet<string> = new Set([
  'config_not_approved',
  'observe_only_instance',
  'unauthorized_client',
]);
const MAX_DOUBLINGS = 30;
/** How many agents' waits a process keeps; the oldest goes first. */
const MAX_HOLDS = 1024;

type Kind = 'terminal' | 'rate_limited' | 'transient';

const advised = new WeakMap<AuthFIError, number>();

/** Remembers on `error` the `Retry-After` (milliseconds) the platform answered with. */
export function noteRetryAfter<E extends AuthFIError>(error: E, ms: number | undefined): E {
  if (ms !== undefined) advised.set(error, ms);
  return error;
}

/** What kind of failure `error` is, or `undefined` when nothing answered and it is not worth holding (a local error). */
export function classify(error: unknown): Kind | undefined {
  if (!(error instanceof AuthFIError) || error instanceof ConfigurationError) return undefined;
  const { status, code } = error;
  if (status === 429) return 'rate_limited';
  if (status !== undefined && status >= 400 && status < 500) {
    // A 401 is the one answer for every refused sign-in, an agent that is not active included.
    return TERMINAL_CODES.has(code) || status === 401 ? 'terminal' : 'transient';
  }
  if (status !== undefined && status >= 500) return 'transient';
  return error instanceof TransportError || error instanceof DiscoveryError ? 'transient' : undefined;
}

/** `error` again, as the same class, saying it is the held refusal and when the next attempt is allowed. */
function heldCopy(error: AuthFIError, remainingMs: number, nextAtMs: number): AuthFIError {
  const again = Object.create(Object.getPrototypeOf(error) as object) as AuthFIError;
  Object.defineProperties(again, Object.getOwnPropertyDescriptors(error));
  const seconds = Math.ceil(remainingMs / 1000);
  Object.defineProperty(again, 'message', {
    value: `${error.message} [held refusal: no request was sent; the next attempt is allowed in ${String(seconds)}s, at ${new Date(nextAtMs).toISOString()}]`,
    configurable: true,
    writable: true,
  });
  Object.defineProperty(again, 'held', { value: true, enumerable: true });
  Object.defineProperty(again, 'retryInMs', { value: remainingMs, enumerable: true });
  return again;
}

/** The refusal an agent's credentials hold, and until when. Every credential of the agent shares it: {@link sharedHold}. */
export class AttestHold {
  readonly #base: number;
  readonly #max: number;
  readonly #unavailableMax: number;
  readonly #random: () => number;
  #failures = 0;
  #until = 0;
  #error: AuthFIError | undefined;
  #asking = false;

  constructor(options: AttestBackoff = {}) {
    this.#base = options.baseMs ?? 5_000;
    this.#max = options.maxMs ?? 300_000;
    this.#unavailableMax = options.unavailableMaxMs ?? 30_000;
    this.#random = options.random ?? Math.random;
    if (!(this.#base > 0) || !(this.#max >= this.#base) || !(this.#unavailableMax >= this.#base)) {
      throw new ConfigurationError(
        `attest backoff: baseMs is above 0, and maxMs and unavailableMaxMs are at least baseMs; got ${String(this.#base)}, ${String(this.#max)} and ${String(this.#unavailableMax)}`,
      );
    }
  }

  /**
   * Throws the held refusal while the wait lasts; returns when an attempt is allowed. After a refusal one caller is
   * let through, and the others hold until its answer, `unavailableMaxMs` at most.
   */
  check(clock: Clock): void {
    const error = this.#error;
    if (error === undefined) return;
    const remaining = this.#until - clock.monotonic();
    if (remaining <= 0) {
      this.#until = clock.monotonic() + this.#unavailableMax;
      this.#asking = true;
      return;
    }
    throw heldCopy(error, remaining, clock.now() + remaining);
  }

  /**
   * Starts or extends the wait after `error`; one already held changes nothing. An error nothing answered starts no
   * wait. When it ends the one attempt let through after a refusal, the next attempt waits `baseMs`.
   */
  failed(error: unknown, clock: Clock): void {
    if ((error as { held?: unknown } | undefined)?.held === true) return;
    const now = clock.monotonic();
    const kind = classify(error);
    const asked = this.#asking;
    this.#asking = false;
    if (kind === undefined) {
      if (asked) this.#until = now + this.#delay(1, this.#base);
      return;
    }
    // Sent before another caller's refusal, which already started the wait.
    if (this.#error !== undefined && !asked && now < this.#until) return;
    this.#failures += 1;
    let wait = this.#delay(this.#failures, kind === 'transient' ? this.#unavailableMax : this.#max);
    const told = advised.get(error as AuthFIError);
    if (kind === 'rate_limited' && told !== undefined) wait = Math.max(wait, Math.min(told, this.#max));
    this.#until = now + wait;
    this.#error = error as AuthFIError;
  }

  #delay(failures: number, cap: number): number {
    const ceiling = Math.min(cap, this.#base * 2 ** Math.min(failures - 1, MAX_DOUBLINGS));
    return ceiling * (0.5 + 0.5 * this.#random());
  }

  /** Forgets every failure. */
  succeeded(): void {
    this.#failures = 0;
    this.#until = 0;
    this.#error = undefined;
    this.#asking = false;
  }
}

const holds = new WeakMap<Clock, Map<string, AttestHold>>();

/**
 * This process's hold for `who` (the agent, its evidence and its configuration): a program that drops a refused
 * credential and connects again still waits.
 */
export function sharedHold(clock: Clock, who: readonly unknown[], options: AttestBackoff = {}): AttestHold {
  let known = holds.get(clock);
  if (known === undefined) holds.set(clock, (known = new Map<string, AttestHold>()));
  const key = JSON.stringify([...who, options.baseMs, options.maxMs, options.unavailableMaxMs]);
  let hold = known.get(key);
  if (hold === undefined) {
    hold = new AttestHold(options);
    const oldest = known.keys().next();
    if (known.size >= MAX_HOLDS && oldest.done !== true) known.delete(oldest.value);
    known.set(key, hold);
  }
  return hold;
}
