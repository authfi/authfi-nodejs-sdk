import { createHash } from 'node:crypto';
import { createServer, request, type IncomingHttpHeaders, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { decodeJwt, decodeProtectedHeader, importJWK, jwtVerify, type JWK } from 'jose';
import { afterEach, describe, expect, it } from 'vitest';
import { AgentKey } from '../../src/agents/agent-key.js';
import { AuthFI } from '../../src/core/project.js';
import { AGENT_ID, FakeAS } from '../support/fake-as.js';
import { platform } from '../support/platform-setup.js';

let server: Server | undefined;
afterEach(() => {
  server?.close();
  server = undefined;
});

/** A fake Realtime door: records the headers of each WebSocket upgrade GET, and accepts it. */
async function fakeDoor(): Promise<{ port: number; upgrades: IncomingHttpHeaders[] }> {
  const upgrades: IncomingHttpHeaders[] = [];
  server = createServer().on('upgrade', (req, socket) => {
    upgrades.push(req.headers);
    socket.end('HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n');
  });
  await new Promise<void>((r) => server!.listen(0, '127.0.0.1', r));
  return { port: (server.address() as AddressInfo).port, upgrades };
}

/** Opens the upgrade GET the way a WebSocket client does, with the headers the SDK gave. */
function connect(port: number, headers: Record<string, string>): Promise<void> {
  return new Promise((resolve, reject) => {
    const req = request({
      host: '127.0.0.1',
      port,
      path: '/gateway/llm/v1/realtime',
      method: 'GET',
      headers: { ...headers, connection: 'Upgrade', upgrade: 'websocket' },
    });
    req.on('upgrade', (_res, socket) => {
      socket.destroy();
      resolve();
    });
    req.on('error', reject);
    req.end();
  });
}

describe('the Realtime door', () => {
  it('names the door, as wss for an https issuer', async () => {
    const { agent, p } = await platform();
    const gateway = agent.gateway();
    expect(gateway.realtimeUrl).toBe(`${p.issuer}/gateway/llm/v1/realtime`.replace(/^http/, 'ws'));
    expect(gateway.realtimeUrl.startsWith('wss://') || gateway.realtimeUrl.startsWith('ws://')).toBe(true);
  });

  it('sends a DPoP proof on each connect for a bound token: htm, htu, ath, and a fresh jti', async () => {
    const { agent, p, clock } = await platform();
    const gateway = agent.gateway();
    const door = await fakeDoor();
    await connect(door.port, await gateway.realtimeHeaders());
    await connect(door.port, await gateway.realtimeHeaders());
    expect(door.upgrades).toHaveLength(2);

    await agent.token();
    const boundKey = agent.dpop!.thumbprint;
    const jtis = new Set<string>();
    for (const h of door.upgrades) {
      const [scheme, token] = (h.authorization ?? '').split(' ');
      expect(scheme).toBe('DPoP');
      expect(decodeJwt(token!).aud).toBe(`${p.issuer}/gateway/llm`);
      const proof = h.dpop as string;
      const header = decodeProtectedHeader(proof);
      expect(header.typ).toBe('dpop+jwt');
      const key = await importJWK(header.jwk as JWK, 'ES256');
      const { payload } = await jwtVerify(proof, key, { algorithms: ['ES256'], typ: 'dpop+jwt' });
      expect(payload.htm).toBe('GET');
      expect(payload.htu).toBe(`${p.issuer}/gateway/llm/v1/realtime`);
      expect(payload.ath).toBe(createHash('sha256').update(token!).digest('base64url'));
      expect(payload.iat).toBe(Math.floor(clock.now() / 1000));
      // the token is bound to the key that signed the proof
      expect(decodeJwt(token!).cnf).toEqual({ jkt: boundKey });
      jtis.add(payload.jti!);
    }
    expect(jtis.size).toBe(2);
  });

  it('keeps a Bearer token as Bearer, with no proof', async () => {
    const key = await AgentKey.generate();
    const as = await FakeAS.create(key);
    const af = new AuthFI({ issuer: as.issuer, fetch: as.t.fake.fetch, retries: 0 });
    const gateway = af.agent({ agentId: AGENT_ID, key }).gateway();
    const door = await fakeDoor();
    await connect(door.port, await gateway.realtimeHeaders());
    expect(door.upgrades[0]!.authorization).toMatch(/^Bearer eyJ/);
    expect(door.upgrades[0]!.dpop).toBeUndefined();
  });
});
