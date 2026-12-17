import { ml_dsa44, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { fromBase64urlStrict, utf8 } from './bytes.js';

/** The post-quantum algorithms the SDK verifies. */
export type PqAlgorithm = 'ML-DSA-44' | 'ML-DSA-44-Ed25519' | 'ML-DSA-87';

/** Whether `alg` is verified with a key of the issuer's PQ key set. */
export function isPqAlgorithm(alg: unknown): alg is PqAlgorithm {
  return alg === 'ML-DSA-44' || alg === 'ML-DSA-44-Ed25519' || alg === 'ML-DSA-87';
}

const MLDSA44_PUBLIC = 1312;
const MLDSA44_SIGNATURE = 2420;
const MLDSA87_PUBLIC = 2592;
const MLDSA87_SIGNATURE = 4627;
const ED25519_PUBLIC = 32;
const ED25519_SIGNATURE = 64;
const COMPOSITE_LABEL = 'COMPSIG-MLDSA44-Ed25519-SHA512';
const COMPOSITE_PREFIX = 'CompositeAlgorithmSignatures2025';

/** A published PQ key: its type decides its algorithm. `raw` is ML-DSA-44 key, then (composite) the Ed25519 key. */
export interface PqKey {
  readonly kid: string;
  readonly alg: PqAlgorithm;
  readonly raw: Uint8Array;
}

/**
 * Reads one AKP JWK (RFC 9964; the composite form of draft-ietf-jose-pq-composite-sigs-07). Returns
 * undefined, never throws, for anything else (`ML-DSA-87` is read only when `acceptMlDsa87` is true): wrong `kty`, an algorithm off the list, a private part,
 * a use other than `sig`, bad base64url or a wrong key length.
 */
export function parsePqJwk(jwk: unknown, acceptMlDsa87 = false): PqKey | undefined {
  if (typeof jwk !== 'object' || jwk === null) return undefined;
  const j = jwk as Record<string, unknown>;
  if (j.kty !== 'AKP' || typeof j.kid !== 'string' || j.kid === '' || !isPqAlgorithm(j.alg)) return undefined;
  if (j.alg === 'ML-DSA-87' && !acceptMlDsa87) return undefined;
  if (j.priv !== undefined || (j.use !== undefined && j.use !== 'sig') || typeof j.pub !== 'string')
    return undefined;
  const raw = fromBase64urlStrict(j.pub);
  const want =
    j.alg === 'ML-DSA-87'
      ? MLDSA87_PUBLIC
      : j.alg === 'ML-DSA-44'
        ? MLDSA44_PUBLIC
        : MLDSA44_PUBLIC + ED25519_PUBLIC;
  if (raw?.length !== want) return undefined;
  return { kid: j.kid, alg: j.alg, raw };
}

async function sha512(data: Uint8Array<ArrayBuffer>): Promise<Uint8Array<ArrayBuffer>> {
  return new Uint8Array(await crypto.subtle.digest('SHA-512', data));
}

/** M' = Prefix || Label || len(ctx) || ctx || SHA-512(M) with an empty ctx (RFC 10073 section 4). */
async function compositeMessage(message: Uint8Array<ArrayBuffer>): Promise<Uint8Array<ArrayBuffer>> {
  const head = utf8(COMPOSITE_PREFIX + COMPOSITE_LABEL);
  const hash = await sha512(message);
  const out = new Uint8Array(head.length + 1 + hash.length);
  out.set(head, 0);
  out[head.length] = 0;
  out.set(hash, head.length + 1);
  return out;
}

async function ed25519Verify(
  pub: Uint8Array<ArrayBuffer>,
  message: Uint8Array<ArrayBuffer>,
  sig: Uint8Array<ArrayBuffer>,
): Promise<boolean> {
  try {
    const key = await crypto.subtle.importKey('raw', pub, 'Ed25519', false, ['verify']);
    return await crypto.subtle.verify('Ed25519', key, sig, message);
  } catch {
    return false;
  }
}

/**
 * Verifies a JWS signature with a PQ key. The context is empty, as RFC 9964 requires for JWS. A
 * composite signature is the ML-DSA-44 signature then the Ed25519 signature, and verifies only when
 * both do. There is no function that checks one half. A failure of any kind is false, never a throw.
 */
export async function verifyPq(
  alg: PqAlgorithm,
  key: PqKey,
  signingInput: Uint8Array<ArrayBuffer>,
  signature: Uint8Array<ArrayBuffer>,
): Promise<boolean> {
  if (key.alg !== alg) return false;
  try {
    if (alg === 'ML-DSA-87') {
      return signature.length === MLDSA87_SIGNATURE && ml_dsa87.verify(signature, signingInput, key.raw);
    }
    if (alg === 'ML-DSA-44') {
      return signature.length === MLDSA44_SIGNATURE && ml_dsa44.verify(signature, signingInput, key.raw);
    }
    if (signature.length !== MLDSA44_SIGNATURE + ED25519_SIGNATURE) return false;
    const m = await compositeMessage(signingInput);
    const pq = ml_dsa44.verify(signature.slice(0, MLDSA44_SIGNATURE), m, key.raw.slice(0, MLDSA44_PUBLIC), {
      context: utf8(COMPOSITE_LABEL),
    });
    const ed = await ed25519Verify(
      new Uint8Array(key.raw.slice(MLDSA44_PUBLIC)),
      m,
      signature.slice(MLDSA44_SIGNATURE),
    );
    return pq && ed;
  } catch {
    return false;
  }
}
