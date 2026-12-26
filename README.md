# cm-api-rs

## Project Structure

This is a **monorepo** containing:

- `backend/` - Rust API server built with Rocket
- `frontend/` - React/TypeScript web interface

## Backend Configuration

The backend is configured via two TOML files: `Api.toml` and `Rocket.toml`.

### Api.toml

#### Host Configuration

```toml
[host]
base_url = "/api" # base path for API routes (default: "/api")
```

#### Topic Configuration

```toml
[topic]
host = "play.cm-ss13.com:1400" # game server address for status pings
auth = "your-comms-key"        # comms key to contact the game server
```

#### Logging Configuration

```toml
[logging]
webhook = "https://discord.com/api/webhooks/..."       # Discord webhook for database actions
user_manager_webhook = "https://discord.com/api/..."   # (optional) separate webhook for user management
```

#### API Authentication

```toml
[api_auth]
token = "your-bearer-token" # bearer token for API authorization (alternative to session-based auth)
```

#### CORS Configuration

```toml
[cors]
allowed_origin = "https://yourdomain.com" # allowed origin for CORS (required in production, defaults to "*" in debug)
```

#### OIDC Configuration

```toml
[oidc]
issuer_url = "https://auth.example.com/application/o/app/"
client_id = "your-client-id"
client_secret = "your-client-secret"
redirect_uri = "https://yourdomain.com/api/auth/callback"
scopes = ["openid", "profile", "email", "groups"]       # (optional) defaults to these values
staff_groups = ["staff", "admins"]                       # groups allowed to access the API
management_groups = ["management"]                       # groups with elevated permissions
session_secret = "your-secure-session-secret"            # secret for signing session JWTs
session_duration_hours = 24                              # (optional) session duration in hours (default: 24)
post_login_redirect = "/"                                # (optional) redirect after login (default: "/")
post_logout_redirect = "/"                               # (optional) redirect after logout (default: "/")
userinfo_endpoint = "https://auth.example.com/userinfo/" # (optional) override userinfo endpoint
```

#### Authentik Integration

```toml
[authentik]
token = "your-authentik-api-token"
base_url = "https://auth.example.com"
allowed_admin_ranks = ["R_ADMIN", "R_MOD", "R_EVENT"]    # allowed admin rank values for groups
allowed_instances = ["cm13-live", "cm13-rp"]             # allowed instance names for admin_ranks config
webhook_secret = "secret-for-webhook-auth"               # (optional) secret for authenticating webhooks

[authentik.group_permissions]
staff_management = ["admins", "moderators"]              # maps permission roles to manageable groups
mentor_overseer = ["mentors"]

[authentik.discourse]                                    # (optional) Discourse integration
base_url = "https://forum.example.com"
api_key = "your-discourse-api-key"
api_username = "system"
provider_name = "oidc"                                   # identity provider name in Discourse
webhook_secret = "discourse-webhook-secret"              # (optional) webhook authentication
```

#### Space Station 14 Authentication Broker

See the [staging and rollback guide](deploy/README.md) before enabling this section.

Lets SS14 game servers (CM14) accept CM accounts as real logins alongside Space Wizards
accounts, whether the player signed into the launcher with a password or through Steam.
CM14's auth server is [MultiAuthProxy](https://github.com/cmss13-devs/MultiAuthProxy), which
checks the last working provider and falls back to the configured upstreams.
Include this broker once in the mounted `AuthServers` list and restart the proxy.
Keep the game's `auth.server` pointed at MultiAuthProxy.

```json
{
  "AuthServers": [
    "https://auth.spacestation14.com/",
    "https://db.cm-ss13.com/api/ss14auth/",
    "https://auth.playss14.com/"
  ]
}
```

```toml
[ss14auth]
allowed_server_ips = ["203.0.113.10"]   # hosts allowed to call hasJoined (the proxy), required when enabled
# wizden_url = "https://auth.spacestation14.com/"  # only when used WITHOUT a multi-auth proxy:
#                                                   # unknown logins are then forwarded to Space Wizards
# userinfo_url = "https://auth.example.com/application/o/userinfo/"  # defaults to <authentik.base_url>/application/o/userinfo/
# trust = 1.0
```

The CM portal already lists linked accounts at `/account`. Configure a trusted
Authentik OAuth/OIDC source with slug `ss14` for Space Wizards. Require an authenticated
CM session and proof of the Wizden account. Map the verified, stable game UUID to the
connection identifier. Disable automatic matches by email or username and verify the
mapping against a real staging account. The service account needs read access to users
and their OAuth connections. The browser login must provide the Authentik user UUID as
`sub`. Steam requires both the validated CM token and a matching Steam connection.
Keep Steam and ckey attributes controlled by trusted workflows.

- The broker uses the Authentik UUID as the CM owner. A verified link plays as the
  Wizden UUID, with the Wizden username and account creation date. A public name
  lookup cannot create a link. The broker ignores user-supplied SS14 attributes.
- An unlinked first launch returns 428. Offer **Link Space Station 14** and retry
  after authorization. Only an explicit `POST api/launch?create_cm=true` creates a
  separate profile. Its game UUID is derived once from the immutable CM owner.
- A changed or removed Wizden link locks CM access (410). Restore the same link.
  Conflicts return 409. A later link from a CM-only profile locks the original
  profile for review (423). It records the verified target, invalidates outstanding
  CM tickets and sessions and refuses to select a different target automatically.
  Use the CM14 repository's `Tools/_CMU14/migrate_account.py` and migration runbook
  in `Docs/client-compatibility.md` for profiles with history.
- The background worker checks one due linked account every five seconds. It
  queries `https://auth.spacestation14.com/api/query/userid` directly, without CM
  credentials. Set `profile_url` to a trusted HTTPS base for staging. A successful
  check schedules the next one in 24 hours. Failures preserve the verified name and
  retry in 15 minutes. Accounts inactive for 30 days resume checks after a CM login.
  Keep `ss14_name_history` restricted and apply your retention policy. Name searches
  return only an unambiguous current match.

Endpoints, all under `/api/ss14auth/`:

- `POST api/launch` (launcher) takes `Authorization: SS14Auth <OIDC access token>` or
  `Authorization: SS14Auth steam:<CM access token from /api/Steam/Authenticate>`.
  The second form uses the existing CM token table and active Authentik account.
  It never accepts a Steam ID supplied by the launcher as proof of identity.
  The response contains `userId`, `userName` and a five-minute, one-use `ticket`.
  Only the ticket goes into the game process as `ROBUST_AUTH_TOKEN`.
- `GET api/identity` (launcher, `Authorization: SS14Auth <CM access token>`): the identity the
  account will play as, which the launcher passes to the game before it starts.
- `POST api/session/join` (game client) accepts `Authorization: SS14Auth <ticket>`.
  It consumes the ticket and records the connection hash in one transaction. Direct
  CM access tokens remain supported for older integrations.
- `GET api/session/hasJoined` (game server via the proxy): answers recorded CM logins; anything
  else is "not valid" so the proxy's other auth servers answer for Space Wizards players. With
  `wizden_url` set, unknown logins are forwarded instead.
- `GET api/query/name?name=` and `GET api/query/userid?userid=`: identity lookups in Space
  Wizards' format, used by the proxy and by in-game admin commands. CM accounts only.
- `GET user-by-ss14-id/<id>` (API bearer token): the CM ckey behind an SS14 user id, for
  applying CM bans and whitelists in game.

For a new installation apply the four `ss14_*` definitions in `backend/schema/cmapi.sql`.
Steam also uses the existing `steam_tokens` table. For an upgrade, stop the broker,
back up the database and expire existing sessions and tickets. If upgrading from the
draft without launch tickets, add `ss14_launch_tickets` from that schema and run
`ALTER TABLE ss14_sessions MODIFY hash VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL;`.
Then apply `backend/schema/upgrade_ss14_links.sql` once to the older schema.
Do not run the upgrade on a fresh schema.

For every legacy identity independently verify the owner, set `cm_user_id` to the
canonical lower-case, hyphenated Authentik UUID, and retain the existing game UUID.
Leave `user_name` empty (SQL NULL) until a verified login populates it. A matching
ckey alone is insufficient. New enrollment is blocked while any owner is NULL.
Recheck both kinds of existing identity before reopening the service.

GET `ready` checks broker enablement, schema and legacy owner bindings. GET
`api/link-status` checks the current CM portal session or launcher credential
against Authentik and Wizden without creating an identity or launch ticket.

Session rows last 90 seconds and can be confirmed once. Expose client routes over
HTTPS. Restrict `hasJoined` to the game server or proxy and verify the client IP
seen by Rocket behind any reverse proxy.

For a database-backed regression test, load the schema into a disposable MariaDB
database, set `CM14_TEST_DB` to its MySQL URL and run
`cargo test --locked ticket_and_session_are_consumed_once -- --ignored` from `backend/`.
This test writes temporary fixture rows and needs no external account.
For an end-to-end broker test with simulated providers, use a fresh local test
database on 127.0.0.1 with a name ending in `_test`. Adjust the database name
in both CREATE DATABASE and USE when loading the schema. Install PyMySQL, set
`CM14_TEST_DB`, run `cargo build --locked` and then `python tests/ss14_links.py`
from `backend/`. Discard the test database afterwards.

#### Discord Bot Integration

```toml
[discord_bot]
token = "your-discord-bot-token"

[discord_bot.link_role_changes.123456789012345678]       # server (guild) ID
roles_to_add = ["987654321098765432"]                    # role IDs to add on link
roles_to_remove = ["111222333444555666"]                 # role IDs to remove on link
minimum_playtime_minutes = 60                            # (optional) minimum playtime required

[discord_bot.link_role_changes.123456789012345678.whitelist_roles]
WHITELIST_SYNTHETIC = ["synth-role-id"]                  # maps whitelist status to role IDs
WHITELIST_COMMANDER = ["co-role-id"]
```

### Rocket.toml

```toml
[default]
address = "0.0.0.0" # address to bind the web server (e.g., "0.0.0.0" for containers)
port = 8080         # port to listen on

[default.databases.cmdb]
url = "mysql://root:password@127.0.0.1:3306/cmdb" # MySQL connection string
```
