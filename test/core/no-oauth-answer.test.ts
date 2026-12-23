import { describe, expect, it } from 'vitest';
import { answerLine } from '../../src/core/answer-line.js';
import { oauthErrorOf } from '../../src/core/oauth.js';
import type { HttpResponse } from '../../src/core/transport.js';

const bytes = (s: string): Uint8Array => new TextEncoder().encode(s);
const secret = 'sk+client/secret=0123456789';
const form = new URLSearchParams({ grant_type: 'client_credentials', client_secret: secret });

describe('an answer with no OAuth error', () => {
  it('says its status, first line and ids', () => {
    const res: HttpResponse = {
      status: 403,
      headers: new Headers({ 'cf-ray': 'abc' }),
      body: bytes('error code: 1020\nmore'),
      url: 'https://acme.authfi.io/oauth/token',
      requestId: 'afr-1',
      platformRequestId: undefined,
      runId: undefined,
      droppedHeader: undefined,
      line: 'error code: 1020',
    };
    expect(oauthErrorOf(res).message).toBe(
      'response_invalid: the endpoint answered HTTP 403 with no OAuth error: error code: 1020 (request id afr-1, cf-ray abc)',
    );
  });

  it('never repeats what was sent, in any spelling or across the cut', () => {
    for (const echoed of [secret, encodeURIComponent(secret), form.toString()]) {
      const line = answerLine(403, bytes(`blocked: ${echoed}`), new Headers(), form);
      expect(line).not.toContain('0123456789');
    }
    const across = answerLine(403, bytes(`${'x'.repeat(190)}${secret}`), new Headers(), form);
    expect(across).not.toContain('sk+client');
    const held = answerLine(
      401,
      bytes('no: tok_abcdefgh'),
      new Headers({ authorization: 'Bearer tok_abcdefgh' }),
      undefined,
    );
    expect(held).not.toContain('tok_abcdefgh');
  });

  it('prints nothing of a success, only names JSON, and drops control characters', () => {
    expect(answerLine(201, bytes('{"refresh_token":"rt_1234567890"}'), new Headers(), form)).toBe('');
    expect(answerLine(400, bytes('{"detail":"rt_1234567890"}'), new Headers(), form)).toBe('a JSON answer');
    expect(answerLine(403, bytes('a\u001b[31mred'), new Headers(), undefined)).toBe('a [31mred');
  });
});
