// The vectors shared by every AuthFI SDK (testdata/pq, exported from kernel pqsig): known answers for
// ML-DSA-44 and the RFC 10073 composite, signed tokens, and the per-app pinning and downgrade cases.

import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { fromBase64url } from '../../src/core/bytes.js';
import { parsePqJwk, verifyPq, type PqKey } from '../../src/core/pq.js';
import { AuthFI } from '../../src/core/project.js';
import { FakeFetch, json } from '../support/fake-fetch.js';
import { TestClock } from '../support/issuer.js';
import type { Algorithm } from '../../src/verify/verifier.js';

const ISSUER = 'https://vectors.authfi.test';
const silent = { debug() {}, info() {}, warn() {}, error() {} };

// The type parameter names the shape of a fixture file the caller knows.
// eslint-disable-next-line @typescript-eslint/no-unnecessary-type-parameters
function vec<T>(name: string): T {
  const text = readFileSync(new URL(`../../testdata/pq/${name}`, import.meta.url), 'utf8');
  return JSON.parse(text) as T;
}
const hex = (s: string): Uint8Array<ArrayBuffer> => Uint8Array.from(Buffer.from(s, 'hex'));
const std = (s: string): Uint8Array<ArrayBuffer> => Uint8Array.from(Buffer.from(s, 'base64'));

interface Jwks {
  keys: Record<string, unknown>[];
}
interface Tok {
  name: string;
  token: string;
  valid: boolean;
  jwks: 'classical+pq' | 'classical';
}

function issuer(classical: Jwks, pq: Jwks, pqServed: boolean): FakeFetch {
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
  if (pqServed) f.on('GET', `${ISSUER}/.well-known/jwks-pq.json`, () => json(pq));
  return f;
}

function verifierFor(f: FakeFetch, algorithms?: readonly Algorithm[]) {
  const af = new AuthFI({ issuer: ISSUER, fetch: f.fetch, logger: silent, clock: new TestClock() });
  return af.verifier({ audience: ['vectors-api'], algorithms });
}

async function code(p: Promise<unknown>): Promise<string | undefined> {
  try {
    await p;
  } catch (e) {
    return (e as { code: string }).code;
  }
  return undefined;
}

const PIN: readonly Algorithm[] = ['ES256', 'ML-DSA-44', 'ML-DSA-44-Ed25519'];

const SPECIFIC: Record<string, string> = {
  mldsa44_tampered_payload: 'token_signature_invalid',
  mldsa44_tampered_signature: 'token_signature_invalid',
  mldsa44_truncated_signature: 'token_signature_invalid',
  mldsa44_expired: 'token_expired',
  mldsa44_wrong_key: 'token_signature_invalid',
  mldsa44_kid_not_in_pq_jwks: 'token_key_unknown',
  mldsa44_alg_names_composite_key: 'token_key_unknown',
  mldsa44_only_in_classical_jwks: 'discovery_failed',
  composite_tampered_payload: 'token_signature_invalid',
  composite_bad_mldsa_half: 'token_signature_invalid',
  composite_bad_ed25519_half: 'token_signature_invalid',
  composite_mldsa_half_only: 'token_signature_invalid',
  composite_ed25519_half_only: 'token_signature_invalid',
  composite_halves_swapped: 'token_signature_invalid',
  composite_expired: 'token_expired',
  composite_unknown_kid: 'token_key_unknown',
  composite_against_classical_only_key: 'token_key_unknown',
  composite_pq_jwks_unavailable: 'discovery_failed',
  composite_alg_names_mldsa_key: 'token_key_unknown',
  composite_header_with_pure_signature: 'token_signature_invalid',
  mldsa44_header_with_composite_signature: 'token_signature_invalid',
  alg_none: 'token_malformed',
  alg_mldsa65_not_allowed: 'token_signature_invalid',
  alg_hs256: 'token_signature_invalid',
  alg_lowercase: 'token_signature_invalid',
  alg_composite_es256_not_allowed: 'token_signature_invalid',
  composite_unknown_crit: 'token_claims_invalid',
};

describe('the shared token vectors', () => {
  const classical = vec<Jwks>('jwks-classical.json');
  const pq = vec<Jwks>('jwks-pq.json');
  const { tokens } = vec<{ tokens: Tok[] }>('tokens.json');
  it('are all there', () => {
    expect(tokens.length).toBeGreaterThanOrEqual(30);
    for (const t of tokens.filter((x) => !x.valid)) expect(SPECIFIC[t.name], t.name).toBeDefined();
  });
  for (const t of tokens) {
    it(`${t.name}: ${t.valid ? 'verifies' : 'is refused'}`, async () => {
      const v = verifierFor(issuer(classical, pq, t.jwks !== 'classical'), PIN);
      if (t.valid) {
        const token = await v.verify(t.token);
        expect(token.principal.id).toBe('user-1');
        expect(token.tenantId).toBe('tenant-vectors-1');
        return;
      }
      expect(await code(v.verify(t.token))).toBe(SPECIFIC[t.name]);
    });
  }

  it('never takes a PQ key from the classical key set', async () => {
    for (const name of ['composite_valid', 'mldsa44_valid']) {
      const token = tokens.find((x) => x.name === name)!.token;
      const f = issuer(pq, pq, false); // PQ keys served at the classical URL only
      expect(await code(verifierFor(f, PIN).verify(token))).toBeDefined();
    }
  });
});

describe('per-app pinning and downgrade (pinning.json)', () => {
  interface Case {
    name: string;
    token: string;
    pin: Algorithm[] | null;
    valid: boolean;
  }
  const doc = vec<{
    extra_classical_keys: Record<string, unknown>[];
    cases: Case[];
    invalid_pins: { name: string; pin: string[] }[];
  }>('pinning.json');
  const classical = vec<Jwks>('jwks-classical.json');
  const merged = { keys: [...classical.keys, ...doc.extra_classical_keys] };
  const pq = vec<Jwks>('jwks-pq.json');
  it('has the full set', () => {
    expect(doc.cases.length).toBeGreaterThanOrEqual(13);
    expect(doc.invalid_pins).toHaveLength(3);
  });
  for (const c of doc.cases) {
    it(`${c.name}: ${c.valid ? 'verifies' : 'is refused'}`, async () => {
      const v = verifierFor(issuer(merged, pq, true), c.pin ?? undefined);
      if (c.valid) await expect(v.verify(c.token)).resolves.toBeDefined();
      else expect(await code(v.verify(c.token))).toBe('token_signature_invalid');
    });
  }
  for (const bad of doc.invalid_pins) {
    it(`${bad.name}: is a configuration error`, () => {
      expect(() => verifierFor(issuer(merged, pq, true), bad.pin as Algorithm[])).toThrow(/algorithms/);
    });
  }
  it('refuses the downgrade before any key is fetched', async () => {
    const c = doc.cases.find((x) => x.name === 'rs256_at_composite_pin')!;
    const f = issuer(merged, pq, true);
    expect(await code(verifierFor(f, c.pin ?? undefined).verify(c.token))).toBe('token_signature_invalid');
    expect(f.requests.filter((r) => r.url.includes('jwks'))).toHaveLength(0);
  });
});

describe('known answers', () => {
  it('the RFC 10073 composite verifies only with both halves', async () => {
    const k = vec<{ m: string; pk: string; s: string; sk: string; sWithContext: string }>(
      'kat-rfc10073-mldsa44-ed25519.json',
    );
    const key: PqKey = { kid: 'k', alg: 'ML-DSA-44-Ed25519', raw: std(k.pk) };
    const m = std(k.m);
    const s = std(k.s);
    expect(await verifyPq('ML-DSA-44-Ed25519', key, m, s)).toBe(true);
    expect(await verifyPq('ML-DSA-44-Ed25519', key, m, std(k.sWithContext))).toBe(false);
    for (const i of [0, 1000, 2419, 2420, s.length - 1]) {
      const bad = s.slice();
      bad[i] = (bad[i] ?? 0) ^ 1;
      expect(await verifyPq('ML-DSA-44-Ed25519', key, m, bad), `byte ${String(i)}`).toBe(false);
    }
    expect(await verifyPq('ML-DSA-44', { ...key, alg: 'ML-DSA-44' }, m, s)).toBe(false);
  });

  it('kernel keys derive from their seeds and kernel signatures verify', async () => {
    const k = vec<Record<string, Record<string, string>>>('kat-kernel-generated.json');
    const pure = k.mldsa44!;
    const keys = ml_dsa44.keygen(hex(pure.seed!));
    expect(Buffer.from(keys.publicKey).toString('hex')).toBe(pure.public_key);
    const key: PqKey = { kid: 'k', alg: 'ML-DSA-44', raw: hex(pure.public_key!) };
    expect(await verifyPq('ML-DSA-44', key, hex(pure.message!), hex(pure.signature!))).toBe(true);
    expect(await verifyPq('ML-DSA-44', key, hex(pure.message!), hex(pure.ctx_signature!))).toBe(false);
    expect(
      ml_dsa44.verify(hex(pure.ctx_signature!), hex(pure.message!), key.raw, { context: hex(pure.ctx!) }),
    ).toBe(true);
    const c = k.composite!;
    const ck: PqKey = { kid: 'k', alg: 'ML-DSA-44-Ed25519', raw: hex(c.public_key!) };
    expect(await verifyPq('ML-DSA-44-Ed25519', ck, hex(c.message!), hex(c.signature!))).toBe(true);
    const seed = hex(c.seed!);
    expect(Buffer.from(ml_dsa44.keygen(seed.slice(0, 32)).publicKey).toString('hex')).toBe(
      c.public_key!.slice(0, 2624),
    );
  });

  it('ACVP ML-DSA-44 seeds derive their public keys', () => {
    const { vectors } = vec<{ vectors: { alg: string; seed: string; pk: string }[] }>(
      'kat-acvp-mldsa-keygen.json',
    );
    const mine = vectors.filter((v) => v.alg === 'ML-DSA-44');
    expect(mine.length).toBeGreaterThan(0);
    for (const v of mine) {
      expect(
        Buffer.from(ml_dsa44.keygen(hex(v.seed)).publicKey)
          .toString('hex')
          .toUpperCase(),
      ).toBe(v.pk.toUpperCase());
    }
  });

  it('Wycheproof ML-DSA-44 verify cases agree', () => {
    const doc = vec<{
      groups: {
        publicKey: string;
        tests: { tcId: number; result: string; msg: string; ctx: string; sig: string }[];
      }[];
    }>('kat-wycheproof-mldsa44-verify.json');
    let n = 0;
    for (const g of doc.groups) {
      for (const t of g.tests) {
        let ok: boolean;
        try {
          ok = ml_dsa44.verify(hex(t.sig), hex(t.msg), hex(g.publicKey), { context: hex(t.ctx) });
        } catch {
          ok = false;
        }
        expect(ok, `tcId ${String(t.tcId)}`).toBe(t.result === 'valid');
        n++;
      }
    }
    expect(n).toBeGreaterThan(0);
  });
});

describe('PQ key parsing', () => {
  const good = vec<Jwks>('jwks-pq.json').keys;
  const first = good[0]!;
  it('keeps the two published keys', () => {
    expect(good.map((k) => parsePqJwk(k)?.alg)).toEqual(['ML-DSA-44', 'ML-DSA-44-Ed25519']);
  });
  const cases: [string, Record<string, unknown>][] = [
    ['a private part', { ...first, priv: 'AAAA' }],
    ['kty OKP', { ...first, kty: 'OKP' }],
    ['alg ML-DSA-65', { ...first, alg: 'ML-DSA-65' }],
    ['a short key', { ...first, pub: (first.pub as string).slice(0, 100) }],
    ['the composite alg on a pure key', { ...first, alg: 'ML-DSA-44-Ed25519' }],
    ['no kid', { ...first, kid: undefined }],
    ['use enc', { ...first, use: 'enc' }],
    ['padded base64', { ...first, pub: `${first.pub as string}=` }],
  ];
  for (const [name, jwk] of cases) {
    it(`refuses ${name}`, () => {
      expect(parsePqJwk(jwk)).toBeUndefined();
    });
  }
  it('is fromBase64url-compatible', () => {
    expect(fromBase64url(first.pub as string)).toHaveLength(1312);
  });
});
