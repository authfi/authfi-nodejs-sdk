import { CachedDocument, maxAgeOf, type Loaded } from './cache.js';
import type { Clock } from './clock.js';
import { DiscoveryError, InvalidToken } from './errors.js';
import type { Logger } from './logger.js';
import { parsePqJwk, type PqKey } from './pq.js';
import { contextOf, jsonOf, MAX_DOCUMENT_BYTES, type Transport } from './transport.js';
import { FAILED_FETCH_BACKOFF_MS, STALE_KEYS_MS, UNKNOWN_KID_REFETCH_MS } from './jwks.js';

const MAX_KEYS = 100;

/**
 * The issuer's PQ key set, read from the `authfi_pq_jwks_uri` of its metadata: AKP keys only (ML-DSA-44
 * and the composite; ML-DSA-87 only when `acceptMlDsa87`), never mixed with the classical set. Cached like the classical set, with one
 * refetch at most every 30 seconds for an unknown kid. A set that cannot be read is a refusal.
 */
export class PqKeySet {
  readonly #doc: CachedDocument<ReadonlyMap<string, PqKey>>;
  readonly #clock: Clock;
  #lastUnknownRefetch = Number.NEGATIVE_INFINITY;

  constructor(
    transport: Transport,
    pqJwksUri: () => Promise<string | undefined>,
    clock: Clock,
    logger: Logger,
    acceptMlDsa87 = false,
  ) {
    this.#clock = clock;
    this.#doc = new CachedDocument(
      async () => {
        const uri = await pqJwksUri();
        if (uri === undefined)
          throw new InvalidToken('token_key_unknown', 'the issuer publishes no post-quantum key set');
        return loadPqKeys(transport, uri, logger, acceptMlDsa87);
      },
      clock,
      { staleGraceMs: STALE_KEYS_MS, failureBackoffMs: FAILED_FETCH_BACKOFF_MS },
    );
  }

  /** The published PQ key for `kid`, or undefined. */
  async lookup(kid: string, signal?: AbortSignal): Promise<PqKey | undefined> {
    let keys = await this.#doc.get({ signal });
    let found = keys.get(kid);
    if (found === undefined && this.#clock.monotonic() - this.#lastUnknownRefetch >= UNKNOWN_KID_REFETCH_MS) {
      this.#lastUnknownRefetch = this.#clock.monotonic();
      keys = await this.#doc.get({ refresh: true, signal });
      found = keys.get(kid);
    }
    return found;
  }
}

async function loadPqKeys(
  transport: Transport,
  url: string,
  logger: Logger,
  acceptMlDsa87: boolean,
): Promise<Loaded<ReadonlyMap<string, PqKey>>> {
  const res = await transport.send({ method: 'GET', url, retry: 'safe', maxBytes: MAX_DOCUMENT_BYTES });
  if (res.status !== 200) {
    throw new DiscoveryError(
      'discovery_failed',
      `the PQ key set at ${url} answered HTTP ${String(res.status)}`,
      contextOf(res),
    );
  }
  const doc = jsonOf(res) as { keys?: unknown } | undefined;
  if (typeof doc !== 'object' || !Array.isArray(doc.keys)) {
    throw new DiscoveryError(
      'discovery_failed',
      `the PQ key set at ${url} has no keys array`,
      contextOf(res),
    );
  }
  const keys = new Map<string, PqKey>();
  for (const raw of (doc.keys as unknown[]).slice(0, MAX_KEYS)) {
    const key = parsePqJwk(raw, acceptMlDsa87);
    if (key === undefined) {
      logger.warn('ignored a published PQ key', { jwks_uri: url });
      continue;
    }
    if (!keys.has(key.kid)) keys.set(key.kid, key); // the first key of a kid wins
  }
  if (keys.size === 0)
    throw new DiscoveryError(
      'discovery_failed',
      `the PQ key set at ${url} holds no usable key`,
      contextOf(res),
    );
  return { value: keys, maxAgeMs: maxAgeOf(res.headers.get('cache-control')) };
}
