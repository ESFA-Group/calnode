# Staff sign-in with OpenID Connect

OIDC is optional. It signs in existing hosts and keeps their Calnode permissions,
teams and calendar connections. It never creates users or links accounts by email.
Keep an independent local administrator and test password recovery before a pilot.

## Configure the provider

Use a confidential client with authorization code flow and S256 PKCE. Disable
unused grants. Register these exact URLs on the admin origin, replacing
`BASE_URL` with its configured value.

| Purpose | URL |
| --- | --- |
| Login callback | `BASE_URL/v1/auth/oidc/callback` |
| After logout | `BASE_URL/admin/login` |

Include `email`, boolean `email_verified` and a `groups` array in the signed ID
token. In Keycloak, add a Group Membership mapper to the client's dedicated
scope with full paths and ID token inclusion enabled. Restrict group assignment
to administrators. Enforce any required domain and MFA policies at the provider.

Set all four environment variables and restart Calnode.

| Variable | Value |
| --- | --- |
| `OIDC_ISSUER` | Exact issuer, e.g. `https://id.example.org/realms/staff` |
| `OIDC_CLIENT_ID` | Client ID for this installation |
| `OIDC_CLIENT_SECRET` | Confidential client secret, supplied privately |
| `OIDC_REQUIRED_GROUP` | Exact group string, e.g. `/scheduling` |

Use HTTPS and secure cookies in production. HTTP discovery is for loopback tests
only. Incomplete configuration fails validation. If discovery is unavailable at
startup, existing login methods remain available. Restart after restoring the
provider. OIDC is disabled in demo mode.

## Bind a host

After migration 90010, verify the host ID, email and issuer-specific subject
independently. Use the actual `sub` for this client, which can differ from an
account's directory ID. Back up the database, then execute this parameterized
statement with the approved values in a private SQLite session.

```sql
INSERT INTO oidc_bindings (issuer, subject, user_id)
SELECT :issuer, :subject, id FROM users
WHERE id = :host_id AND archived_at IS NULL AND email = :email COLLATE NOCASE;
```

Check that exactly one row was inserted. Stop on a conflict. Each issuer allows
one subject per host and one host per subject. Every login also requires the
configured group and a verified email matching the active host. A changed
address requires reconciliation. Calendar account addresses play no part.

## Sessions and rollback

Calnode issues a local session for up to 12 hours. For providers that advertise
`end_session_endpoint`, migration 90011 lets Calnode store the verified ID token
encrypted with the session. Sign out deletes that session first, then the
browser posts the token as `id_token_hint` to the original provider. The token
stays out of URLs. Allow the logout POST through the proxy and keep request
bodies out of access logs.

With the same Keycloak session, a single click signs out of both services.
If the browser switched accounts or the Calnode session predates migration
90011, Keycloak may require confirmation. If the provider is unavailable,
check central sign-out separately. Password and other non-OIDC logins sign out
of Calnode only.

Provider-side logout, group changes and provider session expiry do not terminate
an existing Calnode session. For offboarding, revoke provider access, remove
the binding and revoke Calnode sessions. Archive the host to block other sign-in
methods. Review API keys and connected applications separately.

To disable SSO, unset all four variables, restart, and verify local login.
To end outstanding SSO sessions without disturbing local logins, run
`DELETE FROM sessions WHERE oidc = 1` on the migrated database. Public bookings
and manage links do not depend on these sessions.
