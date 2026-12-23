import { NotSupportedError } from '../core/errors.js';

const NO_ASSERTION =
  'An instance signs in by attestation and holds no agent key, so it signs no client assertion. Use a call that ' +
  "goes with the instance's token: token exchange, a mandate, tokenAsUser or requestApproval.";

/** The refusal of a call that needs the agent's key, for an instance that has none. */
export function noAssertion(): NotSupportedError {
  return new NotSupportedError('instance_assertion', NO_ASSERTION);
}
