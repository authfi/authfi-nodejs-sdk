// Makes a device key for the agent, writes the private key to a 0600 file, and prints the public JWK and
// its thumbprint: register the public JWK as the agent's device key in the console.
//
//   node --import tsx keygen.ts ./agent-key.pem

import { generateAgentKeyFile } from '@authfi/sdk/node';

const file = process.argv[2] ?? './agent-key.pem';
const key = await generateAgentKeyFile(file, 'EdDSA'); // a new file, owner-only; never overwrites
console.log(
  JSON.stringify({ kid: key.kid, thumbprint: await key.thumbprint(), public_jwk: key.publicJwk() }, null, 2),
);
console.log(`private key written to ${file}; set AUTHFI_DEVICE_KEY_FILE=${file}`);
