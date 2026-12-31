# Agent identity

Give an AI agent its own identity: it proves where it runs and receives a short-lived token. No shared secret.

1. **Make a device key** (for a laptop; on Kubernetes, AWS or Google Cloud there is nothing to make):

   ```bash
   node --import tsx keygen.ts ./agent-key.pem
   ```

   The private key goes to a file readable by its owner only; the SDK never uploads it. Register the agent in the
   console with the printed public JWK as its device key.

2. **Run the agent:**

   ```bash
   cp .env.example .env    # fill it in
   node --env-file=.env --import tsx agent.ts
   ```

   For the first run set `AUTHFI_CONFIG_OBSERVE=1` while a person has an observation window open; once the person
   approves, set the version and digest the console shows.

The agent's token is bound to a key the process holds in memory, cached, and renewed a minute before
it expires. Its audience is the gateway (`<issuer>/gateway/mcp`),
and `agent.fetch` sends it only to AuthFI. For your own API, use
`agent.forResource('api_orders', { sendTo: ['https://api.example.com'] })`.
