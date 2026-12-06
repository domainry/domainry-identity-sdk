# Identity browser gateway contract

The browser gateway is a Tenant-scoped session boundary over the
deployment-neutral Identity binding. Browser callers may select a Tenant with
`tenant_id` or `X-Tenant-ID`. They cannot use the customer business object
`workspace` as that boundary: `workspace_id` JSON fields, query values, and
`X-Workspace-ID` headers return HTTP 400. The SDK uses `TenantID` as its sole
isolation boundary.

## Request boundary

All JSON is decoded strictly. Unknown fields return HTTP 400. The session and
federated authentication bodies accept only these fields:

- `POST /auth/login`: `tenant_id`, `login`, `password`
- `POST /auth/refresh`: `tenant_id`
- `POST /auth/logout`: `tenant_id`
- `POST /auth/session/role`: `tenant_id`, `role_key`
- `POST /auth/session/tenant`: `tenant_id`, optional `role_key`
- `POST /auth/providers/{provider}/start`: `tenant_id`,
  `return_url`, `phone`
- `POST /auth/providers/{provider}/verify`: `tenant_id`, `state`, `code`
- `POST /auth/code/exchange`: `tenant_id`, `code`,
  `return_url`
- `POST /auth/external-accounts/{provider}/link/start`: `return_url`
- `GET /auth/external-accounts` and
  `DELETE /auth/external-accounts/{provider}/{accountID}`: no JSON body
- `GET /auth/providers` and `GET /auth/session`: no JSON body

Tenant selectors from `X-Tenant-ID`, `tenant_id` query parameters,
and JSON must agree. When omitted, the host's initialized Tenant is used.
The application key is established by the Binding and is never accepted from
browser input.

`refresh_token` is not a valid JSON field on any browser session mutation. A
browser sends the refresh cookie using `credentials: include`.

Role switching is a session mutation rather than a presentation preference.
The gateway requires the current Bearer token and HttpOnly refresh cookie,
then asks Identity to verify that both credentials identify the same live
session and that `role_key` is currently assigned. Success rotates the refresh
credential and returns a newly signed, role-bounded session with
`active_role`; selecting an unavailable role leaves the valid session intact.

An installation subject may own more than one active Tenant membership. After
credential and MFA verification, Identity returns
`tenant_selection_required` with safe membership candidates and a short-lived,
one-time selection credential. The gateway stores that credential only in a
separate HttpOnly cookie; browser JSON receives candidates and expiry, never
the credential. `POST /auth/session/tenant` consumes it to create the first
Tenant-bound session. For an already authenticated session, the same endpoint
requires the current Bearer plus refresh cookie and rotates into a new logical
session for the selected membership. A body may never supply either secret.

## Response boundary

Authenticated session JSON is projected through a browser-specific allowlist.
It includes the Tenant ID, short-lived access token, session/user/role and
authorization fields, but never includes `workspace_id` or `refresh_token`.
`GET /auth/session` uses the same Tenant-only rule. Challenge responses
contain only `status` and `challenge`. Tenant-selection responses contain only
`status`, active membership candidates, and expiry.

Every JSON response and logout response carries `Cache-Control: no-store`.

## Refresh-cookie lifecycle

The refresh credential is carried only by a cookie with an explicit path,
`HttpOnly`, an explicit `SameSite` mode, and the configured lifetime. Hosts must
set `Secure` in production (the standalone Identity server does so from its
production environment setting).

- Successful password, OTP, authorization-code, password-change, and refresh
  operations issue or atomically rotate the cookie. A successful role switch
  also rotates it.
- A post-authentication Tenant-selection credential uses a separate,
  short-lived HttpOnly cookie. Successful selection consumes and expires that
  cookie while issuing the ordinary rotating refresh cookie.
- Reusing a rotated credential is detected by Identity and revokes its session
  family; the gateway rejects it and expires the browser cookie.
- Logout revokes the presented session and always expires the browser cookie,
  including when the downstream revocation reports an error.
- Invalid, expired, revoked, or reused refresh credentials expire the cookie.
  Transient downstream failures leave it intact so a later retry is possible.
- A successful binding response without a new refresh credential is rejected
  as an invalid upstream response and any stale cookie is expired.

Cookie `Domain`, `Path`, `Secure`, `SameSite`, and maximum age are host
configuration. The cookie path must cover every mounted browser auth endpoint.
