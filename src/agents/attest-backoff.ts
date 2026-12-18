import { AuthFIError, ConfigurationError, DiscoveryError, TransportError } from '../core/errors.js';
import type { Clock } from '../core/clock.js';

/** The wait between attestation attempts after a failure: exponential, jittered, capped. */
export interface AttestBackoff {
  /** Milliseconds before the second attempt; each further failure doubles it (default 5 000). */
  readonly baseMs?: number | undefined;
  /** The cap after a refusal that needs a person, and on a `Retry-After` (default 300 000). */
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
/** The least a `Retry-After` holds for, so a `0` cannot make the client hammer. */
const MIN_RETRY_AFTER_MS = 1_000;

type Kind = 'terminal' | 'rate_limited' | 'transient';

const advised = new WeakMap<AuthFIError, number>();

/** Remembers on `error` the `Retry-After` (milliseconds) the platform answered with. */
export function noteRetryAfter<E extends AuthFIError>(error: E, ms: number | undefined): E {
  if (ms !== undefined) advised.set(error, ms);
  return error;
}

/** What kind of failure `error` is, or `undefined` when nothing answered and it is not worth holding (a local error). */
export function classify(error: unknown, observing: boolean): Kind | undefined {
  if (!(error instanceof AuthFIError) || error instanceof ConfigurationError) return undefined;
  const { status, code } = error;
  if (status === 429) return 'rate_limited';
  if (status !== undefined && status >= 400 && status < 500) {
    return TERMINAL_CODES.has(code) || (observing && status === 401) ? 'terminal' : 'transient';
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

/** The refusal an instance holds, and until when. One per instance; every caller of it shares the state. */
export class AttestHold {
  readonly #base: number;
  readonly #max: number;
  readonly #unavailableMax: number;
  readonly #random: () => number;
  #failures = 0;
  #until = 0;
  #error: AuthFIError | undefined;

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

  /** Throws the held refusal while the wait lasts; returns when an attempt is allowed. */
  check(clock: Clock): void {
    const error = this.#error;
    if (error === undefined) return;
    const remaining = this.#until - clock.monotonic();
    if (remaining <= 0) return;
    throw heldCopy(error, remaining, clock.now() + remaining);
  }

  /** Starts or extends the wait after `error`; an error nothing answered, or one already held, changes nothing. */
  failed(error: unknown, clock: Clock, observing: boolean): void {
    const kind = classify(error, observing);
    if (kind === undefined || (error as { held?: unknown }).held === true) return;
    this.#failures += 1;
    const cap = kind === 'terminal' ? this.#max : this.#unavailableMax;
    const ceiling = Math.min(cap, this.#base * 2 ** Math.min(this.#failures - 1, MAX_DOUBLINGS));
    let wait = ceiling * (0.5 + 0.5 * this.#random());
    const told = advised.get(error as AuthFIError);
    if (kind === 'rate_limited' && told !== undefined)
      wait = Math.max(MIN_RETRY_AFTER_MS, Math.min(told, this.#max));
    this.#until = clock.monotonic() + wait;
    this.#error = error as AuthFIError;
  }

  /** Forgets every failure. */
  succeeded(): void {
    this.#failures = 0;
    this.#until = 0;
    this.#error = undefined;
  }
}
