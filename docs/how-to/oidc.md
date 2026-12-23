# Sign in to the dashboard with a directory account

prefixd can sign dashboard users in through one OpenID Connect issuer, such as
Microsoft Entra ID or Keycloak, and take their role from directory groups. Local
accounts keep working beside it. [ADR 035](../adr/035-directory-group-mapping.md)
explains the design.

[Before you start](#before-you-start) · [Configure prefixd](#configure-prefixd) ·
[Signing algorithms](#signing-algorithms) ·
[Compose install, step by step](#compose-install-step-by-step) ·
[Issuers](#issuers) · [Private CA](#private-ca) ·
[Sessions and roles](#sessions-and-roles) · [Remove access](#remove-access) ·
[Accounts and audit](#accounts-and-audit) · [Failed sign-ins](#failed-sign-ins) ·
[Callback logs](#callback-logs) · [What has been tested](#what-has-been-tested)

## Before you start

- Use `http.auth.mode: credentials` and serve the dashboard over HTTPS with
  secure cookies. Both are required.
- Keep at least one local Admin account. Local sign-in does not contact the
  issuer, so it still works when the issuer is down. prefixd refuses to delete
  the last local Admin, and directory accounts do not count toward it.
- Keep the controller's clock synchronized. ID token expiry is checked with no
  allowance for clock differences.
- Make sure the controller can reach the issuer over HTTPS. The browser must be
  able to reach it too.
- Upgrade every controller that shares the database first. The
  [schema change is one-way](upgrading.md#schema-version-27).

## Configure prefixd

1. Register prefixd with the issuer as a confidential web application that uses
   the authorization code flow.

2. Register this exact callback, with your dashboard's public hostname:

   ```text
   https://prefixd.example.org/api/prefixd/v1/auth/oidc/callback
   ```

   This path goes through the dashboard, so a user still gets back to the login
   page if the dashboard cannot reach the controller. The shipped nginx
   configuration also sends `/v1/auth/oidc/callback` straight to the controller.
   If that connection fails, the user sees an nginx error page instead.

3. Put the client secret in the controller's environment. With Compose, add the
   variable to the controller service. With systemd, use
   `/etc/default/prefixd`.

4. Add one `oidc` block to `prefixd.yaml`:

   ```yaml
   http:
     auth:
       mode: credentials
       oidc:
         issuer: https://sso.example.org/realms/network
         client_id: prefixd
         client_secret_env: PREFIXD_OIDC_SECRET
         redirect_uri: https://prefixd.example.org/api/prefixd/v1/auth/oidc/callback
         role_claim: groups
         role_mappings:
           /netops/audit: viewer
           /netops/on-call: operator
           /netops/leads: admin
   ```

   `issuer` must match the issuer's own `iss` value exactly, including any
   trailing slash. The [configuration reference](../reference/configuration.md#directory-sign-in)
   lists every key.

5. Check the configuration in the same environment, then restart prefixd:

   ```bash
   prefixd --check --config /etc/prefixd
   ```

   The check and startup both refuse a missing or empty client secret. Neither
   contacts the issuer.

6. Open the dashboard and choose **Sign in with SSO**. The account menu shows
   your role.

### Signing algorithms

Where your issuer supports it, configure this client's ID tokens to be signed
with ES256, ES384 or EdDSA (Ed25519). RS256 with an RSA key of at least 2048
bits is also supported, as are RS384, RS512, PS256, PS384 and PS512. The issuer
must also advertise the algorithm it uses.

prefixd refuses `none` and every HMAC algorithm, such as HS256. It ignores RSA
keys smaller than 2048 bits, so a token signed by one is refused. The RSA
library refuses keys larger than 4096 bits. These rules apply only to the keys
that sign ID tokens. None of these algorithms is quantum-safe.

**Keycloak keys.** A new Keycloak realm has an RSA-generated signing key and
signs ID tokens with RS256, which prefixd supports without a key change. ES256
and ES384 need an **ECDSA-generated** key provider (`ecdsa-generated`) first,
with curve **P-256** for ES256 or **P-384** for ES384. Keycloak can also generate
an **EdDSA-generated** key (`eddsa-generated`) with curve **Ed25519** for EdDSA.
Keycloak's ES512 (P-521) is not in the list above, so prefixd refuses it.

## Compose install, step by step

The [quickstart](../tutorials/quickstart.md) serves plain HTTP and has no `oidc`
block. This procedure starts from a fresh copy of that stack, keeps the local
Admin account, and adds HTTPS through the shipped nginx image and directory
sign-in. The example uses `localhost` for the dashboard and the documentation
hostname `sso.example.org` for the issuer. In a real deployment, use the
dashboard's and issuer's hostnames and a certificate issued for the dashboard's
hostname.

The commands are for the `rustbgpd` profile. On a GoBGP install, write `gobgp`
for `rustbgpd` in every `--profile` option and bootstrap command, `prefixd-gobgp`
for `prefixd-rustbgpd`, and edit `configs/prefixd-gobgp.yaml`.

1. **Prepare the stack.** Follow the quickstart through
   `scripts/compose-bootstrap.sh env rustbgpd`. Add the optional HTTPS and SSO
   overlay to `.env` in the repository root:

   ```dotenv
   COMPOSE_FILE=docker-compose.yml:docker-compose.https.yml
   ```

   If `.env` already sets `COMPOSE_FILE`, append `:docker-compose.https.yml` to
   that line instead. Compose then reads only the files listed there: if you have
   a `docker-compose.override.yml`, add `:docker-compose.override.yml` at the end
   of the line, or its settings are lost.

   [`docker-compose.https.yml`](../../docker-compose.https.yml)
   replaces the nginx configuration and host ports, mounts the certificate and
   key, and reads the client secret from `.prefixd/oidc.env` with Compose's raw
   `env_file` format. That format needs Docker Compose 2.30.0 or later; an older
   Compose refuses the file. `PREFIXD_HTTPS_PORT` and `PREFIXD_HTTP_PORT` change
   the published ports from their defaults of `443` and `80`. The HTTP redirect
   in the example assumes HTTPS on port 443.

2. **Make the certificate.** For a local trial, generate a self-signed P-384
   certificate for `localhost` into the Git-ignored `.prefixd` directory:

   ```bash
   mkdir -p .prefixd/tls
   openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes \
     -keyout .prefixd/tls/server.key -out .prefixd/tls/server.crt \
     -days 30 -subj "/CN=localhost" \
     -addext "subjectAltName=DNS:localhost"
   chmod 600 .prefixd/tls/server.key
   chmod 644 .prefixd/tls/server.crt
   ```

   For a real install, put the CA-issued certificate and key at those paths, or
   change the paths in the overlay. Browsers must trust the certificate. The
   example's `--cacert` command below trusts `.prefixd/tls/server.crt` only for
   the commands that use it. Because this example sends HSTS on
   `https://localhost`, once a browser trusts the certificate it uses HTTPS for
   every port of `localhost` for two years, which can break other local work; use
   a dedicated hostname such as `prefixd.example.org` for local trials where
   that matters.

3. **Inspect nginx.** The overlay mounts
   [`configs/nginx-https.conf`](../../configs/nginx-https.conf). It terminates
   TLS 1.3, sends HSTS, keeps the callback query out of access and error logs,
   and sends `Referrer-Policy: no-referrer` on both callback paths. If using a
   different nginx file, copy those callback rules from it or from
   [keep the SSO callback out of proxy logs](deployment.md#keep-the-sso-callback-out-of-proxy-logs).

4. **Store the client secret as a file.** Put the secret in
   `.prefixd/oidc.env` without putting it in shell history or on a command line:

   ```bash
   (umask 077; printf 'Client secret: ' >&2; IFS= read -rs PREFIXD_OIDC_SECRET; printf '\n' >&2; printf 'PREFIXD_OIDC_SECRET=%s\n' "$PREFIXD_OIDC_SECRET" > .prefixd/oidc.env)
   ```

   The raw `env_file` format passes the value exactly as written, including `$`,
   `#`, spaces and both quote characters. Compose passes `PREFIXD_OIDC_SECRET`
   from that file to the controller, and `client_secret_env` names the variable.
   `.prefixd` is mode 0700 in the quickstart and is ignored by Git. The file is
   optional in the overlay so HTTPS works without directory sign-in; when an
   `oidc` block is present, `--check` and startup refuse the missing secret.

5. **Configure prefixd.** Remove `secure_cookies: false` from
   `configs/prefixd.yaml` so cookies carry `Secure`. Add the `oidc` block under
   `http.auth`, and register the callback with the issuer:

   ```yaml
   http:
     auth:
       mode: credentials
       oidc:
         issuer: https://sso.example.org/realms/network
         client_id: prefixd
         client_secret_env: PREFIXD_OIDC_SECRET
         redirect_uri: https://localhost/api/prefixd/v1/auth/oidc/callback
         role_claim: groups
         role_mappings:
           /netops/audit: viewer
           /netops/on-call: operator
           /netops/leads: admin
   ```

   If the issuer uses a private CA, follow
   [add a private CA with Compose](deployment.md#add-a-private-ca-with-compose)
   before starting, and add its file to `COMPOSE_FILE` as in step 1.

6. **Start prefixd and nginx.**

   ```bash
   docker compose --profile rustbgpd up -d --no-build --force-recreate nginx prefixd-rustbgpd
   ```

   On a fresh stack, create the local Admin account and token files with the
   quickstart's bootstrap command:

   ```bash
   scripts/compose-bootstrap.sh rustbgpd
   ```

7. **Check the configuration and health.** The check uses the controller's
   secret file and configuration mounts and does not contact the issuer:

   ```bash
   docker compose --profile rustbgpd run --rm --no-deps prefixd-rustbgpd --check --config /etc/prefixd
   curl -fsS --cacert .prefixd/tls/server.crt https://localhost/v1/health
   ```

   The health response includes `"oidc_enabled":true`. If `--check` reports a
   missing or empty client secret, check `.prefixd/oidc.env` and its mode. The
   overlay's optional secret file does not hide that refusal when `http.auth.oidc`
   is configured.

8. **Sign in.** Open `https://localhost` and choose **Sign in with SSO**. A user
   in a mapped group gets that role; a user with no mapped group is refused with
   the fixed `no_role` message. The local Admin still signs in with the username
   and password fields.

### If the identity provider is down

The local account is the way back in. Username and password sign-in does not
contact the issuer, and `--check` and startup only require the secret variable
to be present; they do not contact the issuer either. If the issuer is
unreachable, **Sign in with SSO** returns the login page with
`sso_error=provider_unavailable`, and the local fields continue to work. Keep at
least one local Admin account; prefixd refuses to delete the last one. If the
stack will not start, restore `.prefixd/oidc.env`, including its mode 0600, and
the certificate files before restarting.

## Issuers

### Microsoft Entra ID

Entra signs ID tokens with RS256, which prefixd supports, so no algorithm change
is needed.

1. In the app registration, define one app role for each prefixd role, such as
   `prefixd.viewer`, `prefixd.operator` and `prefixd.admin`.
2. Under **Enterprise applications**, assign each directory group to its app
   role. Assigning groups needs a license that supports it
   ([Microsoft's guide](https://learn.microsoft.com/en-us/entra/identity-platform/howto-add-app-roles-in-apps)).
3. Use your tenant's own issuer, and map the role values:

   ```yaml
   issuer: https://login.microsoftonline.com/YOUR-TENANT-ID/v2.0
   role_claim: roles
   role_mappings:
     prefixd.viewer: viewer
     prefixd.operator: operator
     prefixd.admin: admin
   ```

Prefer app roles to the `groups` claim. When a user is in too many groups, Entra
leaves the list out of the token, and prefixd then denies the sign-in. Entra
also gives each application its own subject for a user. If you replace the app
registration, every user gets a new prefixd account and audit ID.

### Keycloak

1. Create an OpenID Connect client with client authentication and the standard
   flow enabled.
2. Add a **Group Membership** mapper on the client's dedicated scope
   (`prefixd-dedicated` under the client's **Client scopes**) or directly on the
   client. Set the token claim name to `groups`, include it in the ID token, and
   turn on the full group path.
3. In the client's advanced settings, choose an ID token signature algorithm
   from [the list above](#signing-algorithms), and make sure the realm has an
   active key for it. The default RSA-generated key signs RS256 and works as is.
   For ES256 or ES384, first add an **ECDSA-generated** key provider with curve
   P-256 or P-384 under the realm's keys. For EdDSA, add an **EdDSA-generated**
   provider with curve Ed25519. Keycloak's ES512 curve P-521 is not accepted.

The configuration above matches this setup. Keycloak's short access token
lifetime does not shorten prefixd sessions.

### AD or LDAP without OIDC

prefixd does not connect to LDAP, SAML or RADIUS. Put an OIDC issuer in front of
the directory:

- **LDAP or Active Directory:** use Keycloak with LDAP user federation, or Dex
  with its [LDAP connector](https://dexidp.io/docs/connectors/ldap/). For Dex,
  set `extra_scopes: [groups]` and `role_claim: groups`.
- **SAML:** use Keycloak as an identity broker.

That issuer searches the groups, so check that it includes nested groups and
each user's primary group if your roles depend on them.

## Private CA

prefixd checks the issuer's certificate against the operating system's trust
store. You cannot turn this check off.

- **Bare metal:** add the CA with `update-ca-certificates` (Debian, Ubuntu) or
  `update-ca-trust` (RHEL, Fedora), then restart prefixd.
- **Compose:** see [add a private CA](deployment.md#add-a-private-ca-with-compose).

**Before you restart, check the CA certificates, and run `prefixd --check` with the
same environment and mounts as the controller.** If no certificates load,
mitigation and local sign-in still work, and so does `prefixdctl` with an `http://`
API. Startup and `--check` refuse to run **only if rustbgpd uses `https://`
without `ca_cert_path`, or scrubbers are enabled and their readiness client cannot be built**. `--check` does
not test directory sign-in or alerts, so it can pass while both fail. See
[what stops without CA certificates](deployment.md#what-stops-without-ca-certificates).

## Sessions and roles

- **Roles:** if several groups are mapped, the highest role wins: `admin`, then
  `operator`, then `viewer`. Values must match exactly, including case.
- **Denied sign-ins:** sign-in is denied when no value is mapped, or when the
  claim is missing, is not an array of strings, or is incomplete. A single
  string is not accepted as an array.
- **Length:** a session lasts up to `max_session_seconds`, 8 hours by default.
  Activity does not extend it, and the ID token's expiry does not shorten it.
  The live event feed closes at the same time.
- **Several devices or controllers:** each sign-in has its own role and end
  time. Signing in somewhere else does not change a session you already have.
- **Configuration changes do not remove access.** After you change or remove the
  `oidc` block and restart, the controller refuses sessions made under the old
  block, but does not end them. If you restore the old block, the unexpired ones
  work again. Other controllers that still use it keep accepting them. To end a
  person's sessions, [delete their account](#remove-access). Changing only the
  client secret's value does not affect sessions.
- **Sign out:** this ends the prefixd session in this browser only. It does not
  sign the user out of the identity provider, so **Sign in with SSO** may not ask
  for a password next time. It does not close a live event feed that is already
  open. See [live event feeds](#live-event-feeds).

## Remove access

prefixd checks groups only at sign-in. Someone whose group is removed keeps their
current session until it ends, up to 8 hours with the default setting. They may
also finish a sign-in they had already started, which begins another session of up
to that length. Anything they created, and any password they changed, keeps
working after that.

Follow these steps in order. If the removal is urgent, do steps 4 and 5 right after
step 2, then **repeat them after step 3**.

1. **At the identity provider, remove the mapped group or app assignment, or
   disable the user.** Make sure the issuer uses the change. Directory sync, caches
   and existing sign-ins at the issuer can delay it. Otherwise the person can
   sign in again.
2. In prefixd, open **Settings → Access → Directory accounts** and delete the
   account. This ends all its sessions on every controller that shares the
   database. Sign-ins that started before the deletion cannot use the account. If
   the account is not listed, or is already deleted, go on to the next step.
3. **Wait at least 10 minutes after the issuer starts using the change, then check
   the list again. If the account is active, delete it.** A person who had never
   signed in, or whose account was already deleted, may have had a sign-in in
   progress. It can take up to 5 minutes and 40 seconds, **plus time spent in
   PostgreSQL, which has no fixed limit**. So 10 minutes is not a guarantee. If
   PostgreSQL was slow or unavailable, wait 10 minutes after it recovers. Then use
   `pg_stat_activity` to make sure no older prefixd transaction is still running.
4. **Reset the password of every local account the person could have changed,
   starting with the emergency Admin.** Someone who was an Admin could have changed
   any of them. Do not rely on logs alone to rule that out.
5. **Review every account and API token the person could have created or used.**
   Find them by the account's audit ID, shown in the same list:

   ```bash
   prefixdctl tokens list --created-by oidc:ACCOUNT-ID
   ```

   Look for the same ID with the search in **Settings → Access**, under
   **Created by** in `prefixdctl operators list`, or in `created_by` from
   `GET /v1/operators`.
   For each local account you find, and each account whose password the person
   knew or could have changed, look for the accounts and tokens **it** created.
   Repeat until you find nothing new. Include accounts whose creator is not
   recorded (`null` in JSON) and tokens made with `prefixdctl`. A creator does not tell
   you who knows the password.

   Delete those accounts or reset their passwords, and revoke the tokens. After
   each deletion or password reset, check again for anything that account created.
   prefixd checks the session again before it creates an account or API token, or
   changes a password. So these changes were either saved before that account's
   session ended, and you can see them now, or were refused.
6. **Review the configuration, including webhook adapters.** Replace any webhook
   secret the person knew. They could have used it under a new source name.
   Configuration changes do not check the session again.
7. Deal with [live event feeds](#live-event-feeds).

**When to do the final review.** A request that was already authorized can still
finish, even after a local user signs out. prefixd allows 30 seconds to read its
body, starting with the first read, but the database lookup before that and the
work after it have no fixed limit. Do the final review of configuration and
mitigations after these requests have finished. A request to delete an account or
revoke a token can also still finish, because neither checks the session again. If
a session expires while one of the checked changes is being saved, that change can
still finish just after the deadline.

### Live event feeds

Signing out or deleting an account does not close a live event feed (WebSocket)
that is already open. The feed is read-only.

- **Directory accounts:** the feed closes when that sign-in's session would have
  ended.
- **Local accounts:** the feed has no end time. Restarting only nginx or the
  dashboard does not end feeds connected directly to the controller. To end them
  all, restart every controller that could have one, one at a time. Follow the
  [controller restart](upgrading.md#controller-restart) steps. Start each
  controller again before the remaining lease runs out, or its leased rules are
  withdrawn. Unleased rules can outlive their TTL while the controller is stopped.

## Accounts and audit

The issuer and subject identify each account. prefixd never links accounts by
username or email, so a local account with the same name stays separate.

Audit entries and `created_by` use the actor `oidc:ACCOUNT-ID`. It never changes,
even if the person's name changes or the account is deleted and they sign in
again. Admins can match it to an issuer, subject and display name under
**Directory accounts**, which also lists deleted accounts, or with
[`GET /v1/sso-accounts`](../reference/api.md#directory-accounts-admin-session-only).
Both need a signed-in Admin session.

The display name is `preferred_username`, or `name` if that is empty. It is never
used for authorization. Some issuers let users choose it, so identify people by
the audit ID, issuer and subject.

The first directory sign-in writes `sso_account.create`. If someone signs in
again after deletion and regains access, look for `sso_account.restore` under
the same ID. Both entries use the account's audit ID as actor and target.
Routine sign-ins to an active account write neither entry.

Deleting a directory account writes an `sso_account.delete` audit entry with the
Admin's actor, the account's `oidc:<account_id>` target, and empty details. The
issuer and subject stay in the Admin-only directory account list. See
[account actions](../reference/api.md#account-actions).

**Personal data.** prefixd keeps each account's issuer, subject and display name
after deletion, so old audit entries can still be matched to a person. There is
no setting that removes them. Cover this in your retention policy and database
backups.

## Failed sign-ins

After a failed sign-in, the login page shows a fixed message. The controller logs
`SSO sign-in failed` with a `stage` and a `reason`. It never logs the issuer's own
text.

Before ID token validation, a browser can repeat failures without an account.
The controller warns at most once every 60 seconds for each combination of
`stage`, `reason` and standard `oauth_error`. That includes [rate-limited
requests](../reference/api.md#rate-limiting), issuer discovery and token
exchange. ID token, role, grant and session failures still log every time.
`suppressed` counts failures that logged nothing since the previous warning,
across all clients. Only a later failure reports them.

A failed password sign-in at `POST /v1/auth/login` logs `password sign-in failed`
with the same limit. It has `client`, the TCP peer of the request that caused the
line (behind a reverse proxy, the proxy), and `suppressed`. It never includes the
attempted username or password, including at debug, because people sometimes type
a password in the username field. An unknown username and a wrong password
produce the same line. The audit log records account changes, not sign-in
outcomes. A session can fail to save after the account change commits.

| `sso_error` in the URL | What to check |
| --- | --- |
| `not_enabled` | The controller has no `oidc` block. |
| `login_expired` | The sign-in took more than 5 minutes, was used twice, or was replaced in another tab. `account_deleted` at the `grant` stage means the account was deleted after this sign-in started; sign in again. The browser may also have blocked its cookie, or controllers behind one hostname may have different `oidc` blocks. |
| `provider_error` | The issuer returned an error. `oauth_error` in the log has the code if it is a standard one. |
| `provider_unavailable` | `reason` has the cause. `untrusted_certificate` means the [CA is missing](#private-ca). `issuer_mismatch` means `issuer` is not an exact match. `oauth_error: invalid_client` means the client ID or secret is wrong. `timeout` means the issuer took more than 10 seconds in total. `unexpected_content_type` means the response was not JSON, such as an error page. `no_supported_signing_algorithm` is covered under [signing algorithms](#signing-algorithms). |
| `invalid_response` | At the `id_token` stage, check the clock, client ID and signing key. `malformed` can mean a name claim is not a string, or another standard claim has the wrong type. |
| `no_role` | `missing_claim`, `malformed_claim`, `incomplete_claim` or `no_mapped_role`. Check the claim and the mappings. |
| `rate_limited` | Too many sign-in attempts. `issuer_busy` means 16 sign-ins of the same kind, starting or finishing, were already waiting for the issuer. Wait, then start again. |
| `internal_error` | The controller, its database or the dashboard's connection to it failed. Check the controller and dashboard logs. `http_client` means no [CA certificate](#private-ca) loaded when the controller started. |

If the issuer publishes an RSA key that prefixd cannot use, the log also has
`ignored unusable SSO issuer signing keys`. `rsa_key_too_small` and
`rsa_key_invalid` count those keys in the sampled response. This warning has
its own 60-second window. Sign-ins still work if the issuer signs with another
key.

If nginx cannot reach the dashboard, the user sees an nginx error, because nothing
can serve the login page.

## Callback logs

The callback URL contains a one-time code and state. The shipped nginx
configuration leaves them out of its logs. If you use your own nginx
configuration, or have another proxy or load balancer in front of prefixd, change
its logging too. See
[keep the SSO callback out of proxy logs](deployment.md#keep-the-sso-callback-out-of-proxy-logs).

## What has been tested

Automated tests run the real sign-in routes, PostgreSQL storage and issuer client
against a test issuer that uses HTTPS and a private CA. A separate test checks the
shipped nginx configuration's logs.

**Compose walkthrough, 2026-12-23.** A fresh copy of the quickstart stack ran
prefixd 0.30.0, the 0.30.0 dashboard, rustbgpd 0.89.1, nginx 1.31.11,
PostgreSQL 18 and Keycloak 26.8.2. The stack served HTTPS through the shipped
nginx configuration with self-signed test certificates, and the controller
trusted a private test CA for the scratch issuer. A scripted form with curl
completed sign-ins through nginx, the dashboard proxy and the controller for an
operator group and a viewer group, refused a user without a mapped group with
`no_role`, and then signed in with the local Admin account after Keycloak was
stopped. The main sign-ins used ES256 with an `ecdsa-generated` P-256 key;
operator sign-in was also checked with ES384 (P-384), EdDSA (Ed25519) and RS256.
This was control-plane evidence only: no mitigation, speaker rule or router
enforcement was exercised.

**Earlier Compose check, 2026-12-11.** A complete sign-in through nginx, the
dashboard and the controller was tested with Keycloak 26.8.2, control plane only.

**Not tested:**

- a live Entra tenant, including app roles and large group lists;
- AD FS, including how it sends a single group;
- a production public certificate authority, or an issuer with a production
  private CA;
- a slow request body through nginx or the dashboard;
- Dex with this version of sign-in.

**Earlier draft, 2026-11-19.** Separate local fixtures exercised an earlier draft
with Keycloak 26.4.0, and with Dex 2.43.1 and OpenLDAP. Each issuer authenticated
a user through its login form. The controller created a PostgreSQL-backed viewer
session and returned `403` from the admin operator list. Those checks used
loopback HTTP and called the Rust routes directly. Sign-in has been rewritten
since, so they do not qualify this version.
