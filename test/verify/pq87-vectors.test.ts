// ML-DSA-87 verification, opt-in (acceptMlDsa87AgentTokens), with the kernel's shared ML-DSA-87 vectors
// (testdata/pq/tokens-87.json, jwks-pq-87.json from kernel middleware/testdata/pqvectors).

import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { utf8 } from '../../src/core/bytes.js';
import { parsePqJwk, verifyPq, type PqKey } from '../../src/core/pq.js';
import { AuthFI } from '../../src/core/project.js';
import { FakeFetch, json } from '../support/fake-fetch.js';
import { TestClock } from '../support/issuer.js';
import type { Algorithm } from '../../src/verify/verifier.js';

const ISSUER = 'https://vectors.authfi.test';
const silent = { debug() {}, info() {}, warn() {}, error() {} };

// eslint-disable-next-line @typescript-eslint/no-unnecessary-type-parameters
function vec<T>(name: string): T {
  return JSON.parse(readFileSync(new URL(`../../testdata/pq/${name}`, import.meta.url), 'utf8')) as T;
}
interface Jwks {
  keys: Record<string, unknown>[];
}
interface Tok {
  name: string;
  token: string;
  valid: boolean;
  jwks: 'classical+pq' | 'classical';
}

function issuer(classical: Jwks, pq: Jwks | undefined): FakeFetch {
  const f = new FakeFetch();
  f.on('GET', `${ISSUER}/.well-known/openid-configuration`, () =>
    json({
      issuer: ISSUER,
      token_endpoint: `${ISSUER}/oauth/token`,
      jwks_uri: `${ISSUER}/.well-known/jwks.json`,
      authfi_pq_jwks_uri: `${ISSUER}/.well-known/jwks-pq.json`,
    }),
  );
  f.on('GET', `${ISSUER}/.well-known/jwks.json`, () => json(classical));
  if (pq !== undefined) f.on('GET', `${ISSUER}/.well-known/jwks-pq.json`, () => json(pq));
  return f;
}

function verifierFor(f: FakeFetch, accept: boolean | undefined, algorithms?: readonly Algorithm[]) {
  const af = new AuthFI({ issuer: ISSUER, fetch: f.fetch, logger: silent, clock: new TestClock() });
  return af.verifier({ audience: ['vectors-api'], algorithms, acceptMlDsa87AgentTokens: accept });
}

async function code(p: Promise<unknown>): Promise<string | undefined> {
  try {
    await p;
  } catch (e) {
    return (e as { code: string }).code;
  }
  return undefined;
}

const b64u = (o: unknown): string => Buffer.from(JSON.stringify(o)).toString('base64url');
function reHeader(token: string, change: Record<string, unknown>): string {
  const [h, p, s] = token.split('.') as [string, string, string];
  const header = { ...(JSON.parse(Buffer.from(h, 'base64url').toString('utf8')) as object), ...change };
  return `${b64u(header)}.${p}.${s}`;
}

const SPECIFIC: Record<string, string> = {
  mldsa87_tampered_payload: 'token_signature_invalid',
  mldsa87_tampered_signature: 'token_signature_invalid',
  mldsa87_truncated_signature: 'token_signature_invalid',
  mldsa87_extended_signature: 'token_signature_invalid',
  mldsa87_empty_signature: 'token_malformed',
  mldsa87_expired: 'token_expired',
  mldsa87_wrong_key: 'token_signature_invalid',
  mldsa87_kid_not_in_pq_jwks: 'token_key_unknown',
  mldsa87_alg_names_mldsa44_key: 'token_key_unknown',
  mldsa87_header_with_mldsa44_signature: 'token_signature_invalid',
  mldsa87_only_in_classical_jwks: 'discovery_failed',
  mldsa44_not_on_the_allow_list: 'token_signature_invalid',
  mldsa87_wrong_audience: 'token_audience_mismatch',
  mldsa87_no_kid: 'token_key_unknown',
  alg_mldsa87_lowercase: 'token_signature_invalid',
  alg_mldsa87_ed25519_not_a_thing: 'token_signature_invalid',
  alg_mldsa87_trailing_space: 'token_signature_invalid',
  alg_none_signed_with_87: 'token_signature_invalid',
  alg_hs256_signed_with_87: 'token_signature_invalid',
  mldsa87_unknown_crit: 'token_claims_invalid',
};

const classical = vec<Jwks>('jwks-classical.json');
const pq87 = vec<Jwks>('jwks-pq-87.json');
const { tokens } = vec<{ tokens: Tok[] }>('tokens-87.json');
const valid87 = tokens.find((t) => t.name === 'mldsa87_valid')!.token;
// The same pin the kernel vectors use: ES256 and ML-DSA-87 (the option adds the latter).
const PIN: readonly Algorithm[] = ['ES256'];

describe('the shared ML-DSA-87 vectors, option on', () => {
  it('are all there', () => {
    expect(tokens.length).toBeGreaterThanOrEqual(20);
    for (const t of tokens.filter((x) => !x.valid)) expect(SPECIFIC[t.name], t.name).toBeDefined();
  });
  for (const t of tokens) {
    it(`${t.name}: ${t.valid ? 'verifies' : 'is refused'}`, async () => {
      const f = issuer(classical, t.jwks === 'classical' ? undefined : pq87);
      const v = verifierFor(f, true, PIN);
      if (t.valid) {
        const token = await v.verify(t.token);
        expect(token.principal.id).toBe('user-1');
        return;
      }
      expect(await code(v.verify(t.token))).toBe(SPECIFIC[t.name]);
    });
  }
});

describe('the option off is today', () => {
  it.each([undefined, false])(
    'refuses a valid ML-DSA-87 token (option %s) before any key is fetched',
    async (o) => {
      const f = issuer(classical, pq87);
      expect(await code(verifierFor(f, o, PIN).verify(valid87))).toBe('token_signature_invalid');
      expect(f.requests.filter((r) => r.url.includes('jwks'))).toHaveLength(0);
    },
  );
  it('does not accept ML-DSA-87 in `algorithms` either', () => {
    expect(() => verifierFor(issuer(classical, pq87), undefined, ['ML-DSA-87' as Algorithm])).toThrow(
      /algorithms/,
    );
  });
  it('does not read ML-DSA-87 keys, so a set of only those holds no usable key', async () => {
    const only87 = { keys: pq87.keys.filter((k) => k.alg === 'ML-DSA-87') };
    const v = verifierFor(issuer(classical, only87), false, ['ES256', 'ML-DSA-44']);
    const token44 = reHeader(valid87, { alg: 'ML-DSA-44', kid: 'pq-87' });
    expect(await code(v.verify(token44))).toBe('discovery_failed');
  });
  it('parsePqJwk skips an ML-DSA-87 key unless asked', () => {
    const k = pq87.keys.find((x) => x.alg === 'ML-DSA-87')!;
    expect(parsePqJwk(k)).toBeUndefined();
    expect(parsePqJwk(k, true)?.alg).toBe('ML-DSA-87');
  });
  it('a verifier that opted in does not change one that did not, on the same project', async () => {
    const f = issuer(classical, pq87);
    const af = new AuthFI({ issuer: ISSUER, fetch: f.fetch, logger: silent, clock: new TestClock() });
    const on = af.verifier({ audience: ['vectors-api'], algorithms: PIN, acceptMlDsa87AgentTokens: true });
    const off = af.verifier({ audience: ['vectors-api'], algorithms: PIN });
    await expect(on.verify(valid87)).resolves.toBeDefined();
    expect(await code(off.verify(valid87))).toBe('token_signature_invalid');
  });
});

describe('option on: the key decides', () => {
  const k44 = pq87.keys.find((x) => x.alg === 'ML-DSA-44')!;
  it('an ML-DSA-87 key never verifies a token whose header says ML-DSA-44 or the composite', async () => {
    for (const alg of ['ML-DSA-44', 'ML-DSA-44-Ed25519']) {
      const f = issuer(classical, pq87);
      const v = verifierFor(f, true, ['ES256', 'ML-DSA-44', 'ML-DSA-44-Ed25519']);
      expect(await code(v.verify(reHeader(valid87, { alg }))), alg).toBe('token_key_unknown');
    }
  });
  it('an ML-DSA-44 key never verifies a token whose header says ML-DSA-87', async () => {
    const t = reHeader(valid87, { kid: k44.kid });
    expect(await code(verifierFor(issuer(classical, pq87), true, PIN).verify(t))).toBe('token_key_unknown');
  });
  it('a classical key under the same kid is not an ML-DSA-87 key', async () => {
    const es = { ...classical.keys[0]!, kid: 'pq-87' };
    const f = issuer({ keys: [es] }, { keys: [k44] });
    expect(await code(verifierFor(f, true, PIN).verify(valid87))).toBe('token_key_unknown');
  });
  it('a missing kid is refused', async () => {
    const [h, p, s] = valid87.split('.') as [string, string, string];
    const header = JSON.parse(Buffer.from(h, 'base64url').toString('utf8')) as Record<string, unknown>;
    delete header.kid;
    const t = `${b64u(header)}.${p}.${s}`;
    expect(await code(verifierFor(issuer(classical, pq87), true, PIN).verify(t))).toBe('token_key_unknown');
  });
  it('a wrong-length key in the set is ignored, so its kid is unknown', async () => {
    const k = pq87.keys.find((x) => x.alg === 'ML-DSA-87')!;
    const short = { ...k, pub: (k.pub as string).slice(0, -4) };
    expect(parsePqJwk(short, true)).toBeUndefined();
    const f = issuer(classical, { keys: [short, k44] });
    expect(await code(verifierFor(f, true, PIN).verify(valid87))).toBe('token_key_unknown');
  });
  it('a key with a private part is refused', () => {
    const k = pq87.keys.find((x) => x.alg === 'ML-DSA-87')!;
    expect(parsePqJwk({ ...k, priv: 'AAAA' }, true)).toBeUndefined();
  });
  it('the first key of a kid wins: a later ML-DSA-44 key under the same kid does not replace it', async () => {
    const k = pq87.keys.find((x) => x.alg === 'ML-DSA-87')!;
    const f = issuer(classical, { keys: [k, { ...k44, kid: 'pq-87' }] });
    await expect(verifierFor(f, true, PIN).verify(valid87)).resolves.toBeDefined();
  });
  it('a token over 16 KiB is refused', async () => {
    const big = `${valid87}${'A'.repeat(17 * 1024)}`;
    expect(await code(verifierFor(issuer(classical, pq87), true, PIN).verify(big))).toBeDefined();
  });
});

describe('verifyPq with ML-DSA-87', () => {
  const k = pq87.keys.find((x) => x.alg === 'ML-DSA-87')!;
  const key = parsePqJwk(k, true)!;
  const [h, p, s] = valid87.split('.') as [string, string, string];
  const input = utf8(`${h}.${p}`);
  const sig = Uint8Array.from(Buffer.from(s, 'base64url'));
  it('has the published sizes', () => {
    expect(key.raw).toHaveLength(2592);
    expect(sig).toHaveLength(4627);
    expect(s).toHaveLength(6170);
  });
  it('verifies the pure signature and nothing else', async () => {
    expect(await verifyPq('ML-DSA-87', key, input, sig)).toBe(true);
    expect(await verifyPq('ML-DSA-87', key, utf8(`${h}.${p}x`), sig)).toBe(false);
    expect(await verifyPq('ML-DSA-87', key, input, sig.slice(1))).toBe(false);
    const bad = sig.slice();
    bad[100] = (bad[100] ?? 0) ^ 1;
    expect(await verifyPq('ML-DSA-87', key, input, bad)).toBe(false);
  });
  it('refuses a key of another algorithm', async () => {
    const other: PqKey = { ...key, alg: 'ML-DSA-44' };
    expect(await verifyPq('ML-DSA-87', other, input, sig)).toBe(false);
    expect(await verifyPq('ML-DSA-44', key, input, sig)).toBe(false);
  });
});
