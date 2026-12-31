import { coreOf, type AuthFI } from '../core/project.js';
import type { Secret } from '../core/secret.js';
import type { TokenSource } from '../core/token-source.js';
import { Bindings, Permissions, Roles } from './access.js';
import { AdminHttp } from './http.js';
import { Organizations } from './organizations.js';
import { Users } from './users.js';

/**
 * The project's administration API: organizations, invitations, users, roles, permissions and role
 * bindings, on `<origin>/apis/regional/v1`.
 *
 * The credential decides what is allowed, not the SDK: the platform gates each call on a permission
 * (`read:users`, `manage:users`, `manage:orgs`, `read:policy`, `manage:roles`...) and on the project's plan,
 * and a refusal arrives as an `APIError` carrying the status (401, 402, 403) and the platform's code.
 *
 * A machine app needs two things set up in AuthFI first:
 * 1. `<issuer>/apis` is in the app's allowed audiences (the console does not set this today), and the token is
 *    requested with that `resource` (and `sendTo` the project's origin).
 * 2. `app:<client_id>` holds a role with the permissions of its calls: `read:users` to read users and
 *    organizations, `manage:users`, `manage:orgs`, `read:policy` to read roles, permissions and bindings,
 *    `manage:roles` to create a role or a permission. Setting a user's `attributes` also takes
 *    `manage:user_attributes`.
 *
 * These are made in the console: deleting a user or an organization, changing a user's status, adding or
 * inviting a member with a role other than `member`, approving a join request, setting a role's permissions,
 * and assigning or revoking a role binding. The calls about a person's own invitation, join request or
 * organization take that person's token in a `Secret`; the README lists them.
 *
 * @example
 * import { AuthFI, Secret } from '@authfi/sdk';
 * import { AdminClient } from '@authfi/sdk/admin';
 *
 * const af = new AuthFI({ issuer: 'https://acme.authfi.io' });
 * const m2m = af.clientCredentials({
 *   clientId: 'app_…', clientSecret: new Secret(process.env.AUTHFI_CLIENT_SECRET!),
 *   resource: `${af.issuer}/apis`, sendTo: [af.apiOrigin],
 * });
 * const admin = new AdminClient(af, m2m);
 * const org = await admin.organizations.create({ slug: 'initech', displayName: 'Initech' });
 * const invite = await admin.organizations.invitations.create(org.id, { email: 'ada@initech.example' });
 */
export class AdminClient {
  readonly organizations: Organizations;
  readonly users: Users;
  readonly roles: Roles;
  readonly permissions: Permissions;
  readonly bindings: Bindings;

  /**
   * @param af the project.
   * @param credential a {@link TokenSource} (a machine client, an agent), or an access token in a
   * `Secret`, such as a person's own for their invitation, join request or organization.
   */
  constructor(af: AuthFI, credential: TokenSource | Secret) {
    const http = new AdminHttp(coreOf(af), credential);
    this.organizations = new Organizations(http);
    this.users = new Users(http);
    this.roles = new Roles(http);
    this.permissions = new Permissions(http);
    this.bindings = new Bindings(http);
  }
}
