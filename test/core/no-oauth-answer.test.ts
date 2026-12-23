import { describe, expect, it } from 'vitest';
import { oauthErrorOf } from '../../src/core/oauth.js';
import type { HttpResponse } from '../../src/core/transport.js';

describe('an answer with no OAuth error', () => {
  it('says its status, first line and ids', () => {
    const res: HttpResponse = {
      status: 403,
      headers: new Headers({ 'cf-ray': 'abc' }),
      body: new TextEncoder().encode('error code: 1020\nmore'),
      url: 'https://acme.authfi.io/oauth/token',
      requestId: 'afr-1',
      platformRequestId: undefined,
      runId: undefined,
      droppedHeader: undefined,
    };
    expect(oauthErrorOf(res).message).toBe(
      'response_invalid: the endpoint answered HTTP 403 with no OAuth error: error code: 1020 (request id afr-1, cf-ray abc)',
    );
  });
});
