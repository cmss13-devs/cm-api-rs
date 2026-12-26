# Staging the CM14 authentication broker

The broker is part of the CM API. Use an isolated CM API deployment with a
restored staging database, the existing account portal and a separate game
server. Keep normal Wizden authentication available throughout. Production
configuration, player data and credentials do not belong in the build context.

## 1. Prepare MariaDB

Back up the CM API database. Check which `ss14_*` tables already exist and
confirm the existing `steam_tokens` table is available. Use a separate
schema owner for DDL. Grant the application only the runtime access it needs.

- **Existing CM API, no SS14 tables.** Run the following from the repository
  root. Review the four CREATE TABLE statements and apply them once to the
  selected CM API database through the normal database change process.

  ```sh
  python3 deploy/fresh_schema.py > ss14-fresh.sql
  ```

- **Existing draft or ticket tables.** Stop broker traffic and use the
  [upgrade instructions](../README.md#space-station-14-authentication-broker).
  Keep each existing game UUID. Independently verify and bind every legacy
  owner. Do not infer ownership from the current username or ckey.
- **Already upgraded.** Leave the schema in place and verify readiness.

The broker schema is separate from the CM14 game database. No game migration
is part of this rollout.

## 2. Configure and build

Use the existing protected staging `Api.toml` and `Rocket.toml` outside the
repository. Keep both `cmdb` and `cmapi` pools, the Rocket secret key, OIDC
settings, CORS origin and Steam settings. Bind Rocket to `0.0.0.0:8080` inside
the container. Use `/api` as the base path. An authenticated public portal
requires its own HTTPS issuer, client and registered callback for staging.

Merge [the broker section](ss14auth.example.toml) into `Api.toml`. Replace all
example addresses. Verify the Authentik service account can read users and
their OAuth connections. Keep the existing `ss14` source and verify it stores
the Wizden UUID. Verify OIDC `sub` matches the immutable CM user UUID.

- With direct connections, allow only the actual MultiAuthProxy peer IP.
- Behind an ingress, set `trusted_proxy_ips` only to the immediate, dedicated
  ingress peers, and `allowed_server_ips` to MultiAuthProxy's observed source
  IP. The ingress must strip client-provided values and set a single
  `X-Real-IP` from its verified connection. Restrict the confirmation route
  there too. Never allow a shared ingress as a substitute for the game proxy.
- Do not cache broker or portal responses. Exclude sensitive request headers,
  bodies and handshake queries from logs. Keep `wizden_url` unset when using
  MultiAuthProxy. Retain HTTPS for the CM broker and identity providers.

Set `CM_API_TOML` and `CM_ROCKET_TOML` to the absolute paths of the protected
files on the Docker host. The staging template publishes only on loopback.
Use a host HTTPS ingress to serve the portal and API on the same origin.

```sh
docker compose -f deploy/compose.staging.yml config --quiet
docker compose -f deploy/compose.staging.yml up -d --build
python3 deploy/check_broker.py https://staging.example.org/api/ss14auth/
```

Run the last command against the actual HTTPS base from **outside** the
confirmation allowlist. Expect readiness 200 with JSON, three anonymous 401s,
and 403 for session confirmation. Readiness covers schema, connection and
unbound owner checks. It cannot attest to provider credentials or player links.
From the authorized proxy, a nonexistent session must return an invalid
result. Never point a public proxy at a broker serving portal HTML.

## 3. Verify one returning player before opening joins

1. Use the [official Wizden name lookup](https://auth.spacestation14.com/api/query/name?name=USERNAME)
   with the exact current username. Record `userId` and confirm it matches
   the player's previous CM14 game UUID. The public lookup alone cannot prove
   ownership.
2. Sign into the matching CM account and open **Account settings > Linked
   Accounts**. If needed, link Space Station 14 through the official sign-in
   flow. Never enter a UUID manually to establish a link.
3. Click **Verify CM14 link**. The read-only `GET /api/ss14auth/api/link-status`
   uses the portal session or the launcher's existing SS14Auth credential.
   It compares the verified OAuth connection with the official Wizden profile
   and checks existing broker ownership. It never creates a profile or ticket.
   Compare the full UUID on screen. `registered=false` means this CM account
   has no broker row yet. It says nothing about previously earned game hours.
   Stop on a mismatch, 409 conflict or 423 migration hold. A 428 means the
   account has no verified SS14 link.
4. Set the proxy's mounted Docker config to include the staging broker once,
   alongside both existing providers. The game's `auth.server` must remain the
   private proxy base URL, including its trailing slash. Keep TCP 9119 private.
5. Configure a private launcher build for the staging game, broker and portal.
   Check the actual Steam authentication URL separately. The current CM
   launcher defaults to the production `/api/Steam/Authenticate` endpoint.
   In an isolated test build, point that endpoint to the same staging CM API
   that reads the Steam tokens. The instance and app ID must match the Steam
   configuration. Do not copy production tokens into the test database.
6. Join with stock Wizden, CM browser login, Steam, then Wizden again. Compare
   the server-observed UUID, saved characters, hours, unlocks and restrictions.
   The portal check should now report a matching registered identity. Test
   one stock and one CM player in the same round and repeat with CM offline.

## 4. Rollback

Disable CM launches. Remove the CM upstream from the mounted proxy configuration
and restart the proxy. Verify stock joins. Restore the previous CM API image
and configuration. Keep the identity data and backups for review. Do not drop
tables or repoint player IDs as a rollback shortcut.

## Local and CI checks

Use a disposable local MariaDB called `*_test` and set `CM14_TEST_DB` to its
MySQL URL on 127.0.0.1. Load the Steam token table and new broker tables.
Install PyMySQL in a test environment. From `backend/` run the following.

```sh
cargo test --locked
cargo test --locked ticket_and_session_are_consumed_once -- --ignored
cargo build --locked
python3 tests/ss14_links.py
cargo build --release --locked
python3 tests/ss14_release.py
```

Set `CM14_PROXY_DLL` to the absolute path of the published .NET 10
`Content.MultiAuthProxy.dll` for a real proxy handoff in the link suite.
The standalone release test uses local OIDC discovery and throwaway config.
Discard the test database afterward. Use release builds exclusively outside
local tests. Debug builds contain development authentication shortcuts.
