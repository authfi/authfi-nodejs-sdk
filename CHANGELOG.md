# Changelog

All notable changes to this package. It follows [Semantic Versioning](https://semver.org): before
1.0 a minor version may break, with an entry here. From 1.0 a break also gets one minor version of deprecation.

## 0.3.0 - 2026-12-24

### Fixed

- The examples and the README sign an agent in from where it runs, with `instanceFromEnv()` or `connect()`.
- `authorizeAction` proves the key the frozen action is bound to, so an agent with a key-bound token gets its decision.

### Changed

- `gateway.fetch` sends a token to its own gateway door only, and refuses any other URL before anything is sent.
- **Breaking: the gateway's doors are under `/gateway`.** Tools are `<issuer>/gateway/mcp`, models `<issuer>/gateway/llm` (and `/gateway/llm/v1`),
  the cloud secret redeem `<issuer>/gateway/mcp/cloud/credentials/{id}/secret` and the trace export `<issuer origin>/gateway/otlp/v1/traces`.
  A token names the door's resource at that spelling (`resource=<issuer>/gateway/mcp`). A base URL you wrote by hand must follow.

### Changed

- **An instance refused at sign-in waits longer each time**, up to 5 minutes, also after a 401 and a 429. A
  longer `Retry-After` is followed, up to the same limit. Every credential the process makes for the same agent and
  evidence shares the wait, so connecting again keeps it. Your own `Evidence` names where it comes from in `source`;
  without one, only credentials given the same object share the wait.
- While AuthFI cannot be reached, or answers that it cannot decide, or the agent's service-account token has not rotated
  yet, an agent uses the token it holds until it expires.
- **The admin client's machine setup uses the project's API audience**: allow `<issuer>/apis` on the app and request the
  token with ``resource: `${af.issuer}/apis` ``. A machine app reads roles, permissions and bindings and creates roles and
  permissions; it does not set a role's permissions, or assign or revoke bindings.

### Added

- **`gateway.realtimeUrl` and `gateway.realtimeHeaders()`** for the Realtime door's WebSocket: a key-bound token goes as `Authorization: DPoP` with a fresh proof (RFC 9449) for each connect, a Bearer token as Bearer.
- **An instance starts a mandate**: `agent.mandate()`, `requestMandate()` and `withMandate()` work for an agent that signed
  in as an instance, with its own token as the actor.
- A request stopped by the network in front of AuthFi says so, with the reference to quote.
- A token answer with no OAuth error is reported with its status, the request id and, for an error page, its first
  line with everything the request sent taken out.
- `GatewayTokenRefused` gives the reason the gateway sent with the refusal.
- A delegated token from token exchange is used until it expires: when an exchange within `refreshSkewMs` of its
  expiry fails, or answers a token that ends as soon, the held token serves and no second exchange is made for it.
- When AuthFI says the person's sign-in has ended, `exchange()` and the delegated token throw `ConsentExpired` and
  the token is not sent again. Any other refused exchange is tried again after 30 s.
- A token answered with `expires_in` 0 is expired.
- Each attempt is timed in whole milliseconds: the lesser of `attemptMs` and the time left of `totalMs`, rounded up.

- **A refused attestation is held, not asked again on every call**: after `config_not_approved` (or an observe-only
  refusal) an `InstanceAuth` raises the same error at once, with no request, until a wait ends: 5 s, doubling with
  jitter, to 300 s. A 5xx, a network failure or another refusal waits up to 30 s; a 429 waits its `Retry-After`
  (at most 300 s). A success clears the wait, and callers that arrive together share one attempt. The held error is
  the same class and code as the original and says when the next attempt is allowed. The waits are set with
  `attestBackoff` (`baseMs`, `maxMs`, `unavailableMaxMs`) on `InstanceAuth`, `connect()` and `instanceFromEnv()`.
- **`gateway.voiceSession({ model })`**: one fresh, DPoP-bound token per Realtime voice session. It is minted for the LLM door when
  the session is made, never taken from or put in the token cache, signs the one upgrade, and is dropped at close;
  `renew()` opens a new session after the door ends one at the token's expiry. `VoiceSessionError` carries
  `voice_session_closed`, `voice_session_spent` and `voice_session_expired`.
- **Opt-in verification of ML-DSA-87 tokens**: `acceptMlDsa87AgentTokens: true` on `af.verifier()` accepts a token signed with the
  project's ML-DSA-87 key (AKP key from the PQ key set, pure signature, empty context). Off by default; then nothing changes.
- **Verification of ML-DSA-44 and composite ML-DSA-44-Ed25519 tokens**, with `algorithms` on `af.verifier()` naming
  the algorithms of the API (default `RS256`, `ES256`, `EdDSA`). The token never chooses: a classical token cannot
  downgrade an API pinned to a PQ algorithm. PQ keys are read from the issuer's PQ key set (`authfi_pq_jwks_uri`) only.
  Uses `@noble/post-quantum` 0.7.1, pinned. Tested with the vectors shared by every AuthFI SDK (`testdata/pq`).

## 0.2.0

The first public release of `@authfi/sdk`. Install it from GitHub as the [README](README.md#install) shows. See [MIGRATION.md](MIGRATION.md) if you ran an earlier build from GitHub.

### Also in this release

#### Added

- **`event.requestId`** on a webhook event: the id of the request that caused it, when the platform sent one.
  Several events can share it.
- **Webhook vectors** carry the event id (UUIDv7) in `id` and the request id in `request_id`, with cases for
  two events sharing a request, a replayed event and an event without a request id. They are written by
  `scripts/gen-webhook-vectors.mjs` (`npm run check:webhook-vectors` checks the file).

- **`waitInTool` on the four adapters.** The tool waits for AuthFI's decision itself (bounded by
  `approvalTimeoutMs`) and the run continues with no pause for the app: Mastra and OpenAI Agents answer `needsApproval`
  with false after the wait, Vercel AI answers `not-applicable`, LangChain skips `interrupt()`. Approved, the call is
  made once with the approval; denied or expired, the model reads the refusal; undecided at the timeout, it reads
  "waiting", never a run.
- **`approvalPoll` on the four adapters.** A held call's approval is read on `GET /v1/ai/auth/approvals/{id}` with the
  agent's own token (DPoP where bound), and the gateway is asked once, when the person has decided, to release or
  refuse the call. `source` must be an `AgentAuth`; a delegated token is a `ConfigurationError`. A 401, 403 or 404
  ends the wait at once with the new `ApprovalPollRefused` (`status`, `approvalId`).
- **Restart and resume.** `pendingApprovals()` now carries each call's `input`, and `restorePending()` (OpenAI Agents,
  Mastra) remembers calls from another process so the resumed run asks about the same approval. LangChain puts
  `callId` and `input` in the interrupt value and `adoptInterrupts()` reads them back from the checkpoint, so the id
  lives only in LangGraph's state.
- **Another run's approval.** When the project binds approvals to the run, the gateway refuses a restarted process with
  "approval was raised by another run of this agent". It is now a refusal with `why: 'approval_other_run'` and a next
  step to raise the call again, and `awaitApprovals` reports it as the new decision `raise_again`.
- **`langchain.toolNode(tools)`** ends the run with `GatewayTokenRefused` (or `ApprovalPollRefused`) when AuthFI refuses
  the agent's token, as the other three adapters do; `adapter.ended` names the error for `createAgent`.

#### Fixed

- **A call that needs the person to connect an account** (the gateway's `io.authfi/auth` answer) was read as an
  allowed tool result, so `statusForOutcome` said `WORKING` and nothing told an A2A client to send the person to
  connect. It is now a `refused` outcome with `why: 'auth_required'` and `authRequired: { provider, connectUrl }`
  (https links only), and `statusForOutcome` answers `TASK_STATE_AUTH_REQUIRED` with the link.

#### Changed

- **`event.id`** is the event's own id, the same on every delivery of the event: de-duplicate on it.
- **Model calls go to the LLM door, `<issuer>/llm`.** The platform moved the AI gateway off `/mcp/v1/*`:
  Anthropic Messages, OpenAI Chat Completions and Responses are now `/llm/v1/messages`,
  `/llm/v1/chat/completions` and `/llm/v1/responses`. `gateway.modelBaseUrl('anthropic')` is `<issuer>/llm` and
  `modelBaseUrl('openai')` is `<issuer>/llm/v1`, so the adapters' `anthropic()` and `openai()` settings follow. A
  base URL you wrote by hand as `<issuer>/mcp` or `<issuer>/mcp/v1` must change. `<issuer>/mcp` is the tool gateway
  only. New: `gateway.llmUrl`.
- **A token is for one door.** `/mcp` refuses a token minted for `<issuer>/llm`, `/llm` refuses one minted for
  `<issuer>/mcp`, and a token naming both is refused at both. `agent.gateway()` and `clientCredentials.gateway()`
  therefore hold two tokens, cached apart: the `/mcp` one and a second requested with `resource=<issuer>/llm`, signed
  by the same DPoP key so the run stays one. `gateway.fetch` and every adapter send each request the token of the
  door it goes to, never the other, and neither goes to an origin that is not AuthFI's. A mandate is the one
  credential both doors accept. A delegated token holds one token: a model call through it is refused before it is
  sent until it is given one for the door, `gateway.withLlmSource(token)` (exchange again with
  `resource: gateway.llmUrl`).
- **Cloud credentials are issued by the `cloud.credentials` tool.** The HTTP door `POST /mcp/v1/cloud/credentials`
  is removed from the platform. `gateway.cloudCredentials()` now sends a JSON-RPC `tools/call` of `cloud.credentials`
  to `<issuer>/mcp` (a person's approval id goes as the `_authfi_approval_id` argument), reads the handle or the hold
  from the tool result, and is sent once, never retried. The secret is redeemed once at
  `POST <issuer>/mcp/cloud/credentials/{credential_id}/secret`. The API of `cloud.credentials`, `cloud.secret` and
  `cloud.fetchCredential` is unchanged; a refusal is still an `APIError` with its `ECLOUDCRED` code.


### Added

- **B3 checks.** Tests that hold the SDK to the DPoP rules the platform turns on in November: a token renewed after
  the server's nonce rotated is challenged once at the token endpoint and answered once; a refusal never sends the next
  request as Bearer; a nonce retry is a new proof; a proof names the URL without its query. `test/live/b3-np.test.ts`
  runs the same refusals against a probe project on np (skipped unless `AUTHFI_B3_ISSUER` names one).
- **An agent bound to a workload can ask a person.** `requestUserToken`, `awaitUserToken`,
  `tokenAsUser`, `requestApproval`, `approval` and `waitForApproval` now work for an instance, which the SDK used to
  refuse with `instance_assertion` although the platform accepts them. The CIBA start and the approval request carry
  `Authorization: DPoP <instance token>` and a proof by the key that token is bound to (method, URL and `ath`), and
  no client assertion; the CIBA redeem at the token endpoint carries the instance's attestation, its proof of
  possession and the DPoP proof, as its sign-in does. Calls under an agent key are unchanged. Starting a mandate
  still needs an agent key and is refused for an instance with the fix.
- **Observe mode, an explicit opt-in.** `AUTHFI_CONFIG_OBSERVE=1` (or `observe: true` on `InstanceAuth`) sends an
  attestation that names no version (`config: { version: 0, digest: '' }`), which the platform admits while a person
  has an observation window open for a new agent. It is never the default: with neither a configuration nor this
  opt-in an instance still refuses to start, and a configuration and the opt-in together are a configuration error.
  When the platform refuses it, the error says to ask a person to open an observation window for the agent in the
  console, or to set the version and digest. An instance admitted only to be observed is refused by the platform
  when it asks a person, and that refusal is a `NotSupportedError` (`observe_only_instance`) that says so. This is
  only useful once the platform accepts an attestation with no version.
- **Every gateway call names the step that made it.** The `traceparent` on a call to `/mcp`, a
  model route or the cloud door is now the trace id and span id of the exported span of the step running at that
  moment, one resolver (`core/step.ts`) for every place that sets the header. It is made from the active span's
  own ids, so it no longer depends on a registered propagator. `registerAuthFITelemetry` registers an
  `AsyncLocalStorage` context manager when the process has none (`contextManager: false` opts out), because the
  AI SDK runs its tool and model calls inside their spans and without one that span is never active; before this,
  Vercel AI calls carried a fresh trace that matched no stored step. A tool call the AI SDK asks `toolApproval`
  about names the model call that asked for it (the tool's span does not exist yet). The trace export's own posts
  carry a fresh value. A header you set is kept, a browser sends none, and with no step active the value is fresh
  and unsampled, as before.
- **Model calls through the AI gateway are tested to prove the key.** The gateway's `fetch` (and so every
  adapter's `openai()` / `anthropic()` settings) sends `Authorization: DPoP` with a proof on the Anthropic,
  Chat Completions and Responses routes, against a gateway stand-in that refuses an unproven model call.
  A model call that goes with a Bearer token and no proof is said once in the log, because the gateway refuses it
  once it enforces proofs on model calls, unless the workload is caged.
- **A run's first gateway call now answers the server's DPoP nonce.** The key a token is bound to is known only
  once the token is minted, and the gateway `fetch` read it before the first mint: with a nonce required, the
  first call of a run was reported as a refused token (`GatewayTokenRefused`). It mints first.
- **Agent identity, ported from the Python SDK.**
  - **DPoP on every gateway call.** An agent's tokens for AuthFI are bound to a per-process key (RFC 9449);
    `agent.fetch`, `headers()`, the gateways, the cloud door and the trace export carry a proof per request and
    answer the server's nonce once. CIBA and token exchange are bound to the same key, and a delegated token
    renews bound. `agent.dpop` is the key; `af.agent({ dpop: false })` keeps tokens Bearer.
    `TokenSource.headers` now gives `Authorization: DPoP` and a `DPoP` proof for a bound token, and the
    action gate and approval-status calls send the proof too.
  - **Mandates.** `agent.mandate()`, `requestMandate()` / `awaitMandate()` and `withMandate()` start a
    mandate by token exchange (an actor assertion naming the key, `authorization_details` of type
    `authfi_mandate`). A `Mandate` is a credential for the adapters; it is one level deep, closed after use,
    and a refused call says why (`why`, `nextStep`, `modelText`) in every adapter.
  - **Cloud credentials by handle.** `gateway.cloudCredentials()` returns a handle and no secret;
    `gateway.cloudSecret(id)` / `gateway.cloud.secret(handle)` fetches the secret once, under the same key
    (`POST /mcp/v1/cloud/credentials/{credential_id}/secret`). **Breaking:** `CloudCredentialOutcome.issued`
    carries `handle`, not `credential`.
  - **Instance sign-in in `connect()`.** `InstanceAuth`, `instanceFromEnv`, `findEvidence` and the
    `AUTHFI_SERVICE_ACCOUNT_TOKEN_FILE`, `AUTHFI_DEVICE_KEY_FILE`, `AUTHFI_CONFIG_VERSION`,
    `AUTHFI_CONFIG_DIGEST` and `AUTHFI_IMAGE_DIGEST` variables. An agent key file stays as the labelled
    legacy fallback.
  - **LangSmith mapping** in `@authfi/sdk/otel` (run type, trace name, metadata), a decision span per
    `readResult`, and redaction of secret-shaped values on every export.
  - **`@authfi/sdk/a2a`**: signed agent cards (RFC 8785, `x5c` to a root you trust), calling a remote agent,
    and the AuthFI decision to A2A task state mapping.
- **The adapters do not offer a tool the gateway says is never allowed** (`vercel-ai`, `langchain`,
  `openai-agents`, `mastra`): the outlook `io.authfi/governance` is read from the tool's `_meta`,
  falling back to the annotation for older gateways (`Gateway.governanceOf`, `Gateway.offerable`).
  Advisory only: the gateway still decides every call, and a call to a hidden tool is refused.
- **Agent tokens are proven, and withdrawn agents are refused** (ported from the 0.1 line): DPoP
  proofs (RFC 9449), the AuthFI certificate chain of the signing key, `agentTokens` modes,
  `publicUrl`, `trustForwarded`, `replayGuard`, `nonceKey`, `rootPins`/`rootCerts`, and
  `@authfi/sdk/signals` (receiver, revocation store, `registerStream`). `verify()` refuses an agent's
  token (`agent_token_needs_request`). `protect()` no longer takes `publicUrl`: set it on the verifier.
- **Webhook verification**: `verifyWebhook({ body, headers, secret })` checks
  `X-AuthFI-Signature-256` (HMAC-SHA256 over `<timestamp>.<body>`) in constant time with Web Crypto,
  enforces a timestamp window (300 seconds by default), and returns a typed event. Refusals are
  `InvalidWebhook` with a code (`webhook_signature_invalid`, `webhook_timestamp_outside_tolerance`,
  and others). `WEBHOOK_EVENTS` lists the platform's event names. Shared vectors:
  `conformance/webhooks.json`.
- **`@authfi/sdk/admin`**: `new AdminClient(af, credential)` for organizations (members,
  invitations, accepting an invitation, join requests), users, roles, permissions and role bindings,
  on `<origin>/apis/regional/v1`, with typed models, cursor pagination (`list`, `all`) and the
  platform's refusals as `APIError`.
- **One core for every area.** `new AuthFI({ issuer })` (or `AuthFI.fromEnv()`) is the project: its
  discovery, key set and one HTTP transport. The issuer is the only required setting; every endpoint
  comes from the issuer's discovery document.
- **The transport:** timeouts per attempt and per call, a retry table that never sends a
  state-creating request twice, `X-Request-Id` and `traceparent` on every call, a `User-Agent`, no
  redirects, capped answers, and a warning when the platform deprecates a URL.
- **`Secret`**, which never prints, serialises or clones its value, and `isSecret(value)`, which
  recognises one from either build (ESM or CommonJS) where `instanceof` cannot.
- **Typed errors** under `AuthFIError`, with `isAuthFIError(e, kind)`, carrying the platform's token
  refusal codes.
- **Plain `http` is refused** except to loopback: in a discovery document (`jwks_uri` and every
  `*_endpoint`) and on every request the transport sends, so a hostile or misconfigured document
  cannot make the SDK send a credential in the clear.
- **One caller's abort ends that caller's wait only.** Concurrent calls for the same token share one
  request, and `AbortSignal`s apply to each caller separately, so aborting one never fails the others
  or abandons a refresh whose rotated token the platform has already issued.
- **`TokenSource`**, the one credential interface, with an origin guard on `headers()` and `fetch`.
- **`TokenSet`, `TokenStore` and `MemoryTokenStore`** for people's tokens.
- TypeScript source, built to ESM and CommonJS with generated types.
- **People signing in to a server-rendered app**: `af.webApp({ clientId, clientSecret?, redirectUri,
  stateKey })` with `startSignIn` (PKCE S256, `state`, `nonce`), an encrypted `PendingSignIn`
  (`dump`, `loadPending`), `finishSignIn` (`iss` required, constant-time `state`, the code redeemed
  once, the ID token verified), `refresh` (single-flight), `userinfo`, `signOut` (revokes the refresh
  token, or the access token when there is none, then the end-session URL), `session(tokens, { key,
  store })`, and `StepUpRequired` for a weaker
  sign-in. `InvalidCallback` (`callback_*`), `InvalidIdToken` (`id_token_*`) and `InvalidPendingSignIn`
  (`pending_sign_in_malformed`, `_tampered`, `_expired`), the same classes and codes as the Python SDK.
- **A strict verifier**, `af.verifier({ audience, expectedTenantId })`: `typ at+jwt`, the algorithm
  pinned to the issuer's key (`RS256`, `ES256`, `EdDSA`), `iss`, a required audience that is never
  AuthFI's own, `exp`/`nbf`/`iat` with leeway, `sub`, the tenant pin, bound tokens and actor chains.
  Refusals carry the platform's codes. One `AccessToken` shape for every kind of token, with
  `principal`, `actor` and `tokenKind`. `verifyRequest` takes a Fetch `Request` or its parts.
- `MultiIssuerVerifier`, pinning each trusted issuer to its tenant; it accepts a `TokenVerifier`
  from either build (`isTokenVerifier`).
- `@authfi/sdk/express`: `protect(verifier, { permissions, anyPermission, roles, scopes, optional })`
  and `authfiErrorHandler()`, answering refusals as the platform does. A caller's `X-Request-Id` is
  echoed and logged only when it is one the platform accepts. A key or discovery outage is a 503 with
  `Retry-After`; anything else that is not a refusal, a bug or a misconfiguration, is a 500 with none,
  and the error is logged with its message, stack and cause. `publicUrl` names the origin a DPoP proof
  is checked against, so the `Host` header need not be trusted.
- `refusalAnswer()` and the requirement helpers, for other frameworks.
- `af.clientCredentials()`, a machine client's token source.
- `af.check()`, the project's decision point.
- **AI agents** on the same core: `af.agent({ agentId, key })` with `AgentKey` (Ed25519, P-256 or RSA
  3072, held as a Web Crypto key), the agent's own token (a fresh five-minute assertion per
  attempt, cached, single-flight), `forResource` with `sendTo`, `capabilities`, CIBA
  (`requestUserToken`, `awaitUserToken`, `tokenAsUser`; `bindingMessage` required), token exchange
  (`exchange`, no client authentication), `DelegatedToken` (`subject`, `actor`, `via`), the
  transaction token and gate, and approvals (`requestApproval`, `approval`, `waitForApproval`).
  A wait that runs out its own `timeoutMs` (`awaitUserToken`, `waitForApproval`) throws `WaitTimeout`
  (`code === 'wait_timeout'`, with the approval's id when it has one) and leaves the request open; a
  CIBA request that really expired is `ConsentExpired`. Both waits take `pollIntervalMs` (finite and above zero, else `ConfigurationError`; the CIBA wait never polls faster than the platform's interval, so a smaller value is raised to it). `authorization_pending` is the server's word
  and is never raised locally.
- **The gateways**: `agent.gateway()` and `delegatedToken.gateway()`, with `mcpUrl`, `modelBaseUrl`,
  an origin-pinned `fetch` (a 401 is `GatewayTokenRefused`), `readResult` returning a `ToolOutcome`
  (`allowed`, `refused`, `approval_required`), `scopeOf`, `cloudCredentials` (a credential is issued on 201; 202 asks for approval; `expiresInSeconds` is 1 to 900), and `APPROVAL_ARGUMENT`.
  The gateway's hold is read by `HOLD_PATTERN`, the same pattern as the Python SDK's, and a model
  is told `HOLD_MESSAGE`.
- **`connect()`** (`@authfi/sdk/node`): the credential from the environment in one call, an agent
  key by default or `AUTHFI_CLIENT_ID` with `AUTHFI_CLIENT_SECRET`. A client-credentials token is now a
  gateway source (`clientCredentials.gateway()`), minted for the gateway and labelled `client-credentials`.
- **Run id:** `gateway.forRun(runId?)` sends `<runId>.<n>` as `X-Request-Id` on every call;
  `gateway.serverRunId` is the run the gateway derived from the token (`AuthFI-Run-Id`).
- **`@authfi/sdk/otel`**: `registerAuthFITelemetry` exports framework steps to `/otlp/v1/traces` under the
  credential's current token, with content off by default and `authfi.agent_id` / `authfi.run_id` on every
  span. `createVercelAI().exportSteps()` wires it into the AI SDK. `@opentelemetry/*` and `@ai-sdk/otel`
  are optional peers.
- **`@authfi/sdk/vercel-ai`**: `createVercelAI({ source, approvalSecret })` for the Vercel AI SDK 7:
  the credential per request, refusals as tool results, approvals that resume only on AuthFI's
  decision (memo per tool call, bounded), the AuthFI approval id in each approval request bound to
  its tool call by an HMAC under `approvalSecret`, the hold text kept from the model, a model-written
  approval id stripped, content kept out of telemetry by default. `ai` (7.0.82 or later) and `@ai-sdk/*` are
  optional peers, tested at their lowest versions in CI.
- `@authfi/sdk/node`: `readAgentKey` (refuses a key file others can read, checked on the open file),
  `generateAgentKeyFile` (makes a key into a new 0600 file, never overwrites, and returns a key that
  cannot be written again) and `agentFromEnv`.
- `conformance/vectors.json`: tokens with the outcome every AuthFI SDK must produce, run in Node and
  in the edge runtime.

### Build and CI

- `pipeline.yml`: lint, the tests on Node 22, 24 and 26 and in the edge runtime with coverage gates,
  and a build checked by publint, attw and a browser bundle; one required check, `ci`. No secrets
  in any pull-request job, every action pinned by commit.
- `SECURITY.md`.

### Changed

- **An access token is read from `client_id` and `scope` only**, as the specification says; `azp` and `scp`
  are not stand-ins for them. A typed `agent:` or `app:` subject keeps its own kind when the token
  names an actor, and a token is expired from `exp` plus the leeway, in every SDK.
- **Verification is strict.** A missing `audience` is a `ConfigurationError`, not "accept any".
  ID tokens, transaction tokens and tokens without `kid` are refused. Agent tokens (EdDSA) verify.
- **Refusals no longer leak to the caller.** The 0.1 middleware answered `err.message`, and a 403
  listed the missing permissions; both are now the platform's opaque answers.
- **Node.js 22.12 or later is required** (Node 18 and 20 are past end of life).
- **Install from GitHub runs a build.** The package is TypeScript now, so the codeload tarball URL
  in the previous README no longer installs a usable package; install with
  `npm install github:authfi/authfi-nodejs-sdk#<tag>`, which needs git.
- The hand-written `index.js` and `index.d.ts` are replaced by the TypeScript source.

### Deprecated (removed in 1.0)

- The 0.1 factory `authfi(config)`, kept as the default export in ESM and CommonJS and rebuilt on
  the new core: `require`, `requireRole` and `authenticate` delegate to `protect` (and still set
  `req.user`), `verifyToken` uses the strict verifier, `start` reads discovery. Each warns once.

### Removed

- `registerPermission`, `syncPermissions` and `autoSync`: no permission sync exists on the platform.
  The calls throw `NotSupportedError`.
- `cloud.credentials` and `cloud.token`: their route is not open to applications. They throw
  `NotSupportedError`; agents get cloud credentials through the gateway.
