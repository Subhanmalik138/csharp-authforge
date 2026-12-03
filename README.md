# AuthForge — OAuth2 Authorization Server in C#

A zero-dependency OAuth2 authorization server in C# (.NET 8): authorization code
flow with PKCE, client credentials, refresh-token rotation with reuse detection,
RS256 JWT access tokens, token introspection, revocation, JWKS, and RFC 8414
discovery metadata. Built as a learning-grade implementation of the core
OAuth2 RFCs — small enough to read in an evening, complete enough to run a
real login flow against.

> **Not production-hardened.** No rate limiting, no TLS termination, no
> account lockout, and the demo credentials in `seed` are public. Run it on
> localhost, behind a reverse proxy, for development and learning.

## What it implements

| Feature | Spec |
|---|---|
| Authorization code grant (+ PKCE S256/plain) | RFC 6749 §4.1, RFC 7636 |
| Client credentials grant | RFC 6749 §4.4 |
| Refresh token grant, rotation + reuse detection | RFC 6749 §6, RFC 6819 §5.2.2.3 |
| RS256 JWT access tokens (1 hour) | RFC 7519, RFC 7515 |
| Token introspection | RFC 7662 |
| Token revocation | RFC 7009 |
| Authorization server metadata | RFC 8414 |
| JWKS publication | RFC 7517 |

## Design decisions

1. **The service layer knows nothing about HTTP.** `AuthorizationService`
   takes requests and returns tokens or throws `OAuthException`; the Kestrel
   layer only maps those onto status codes and JSON. Every grant is unit
   tested without a socket, and the HTTP layer is tested in-process on
   TestServer.
2. **Access tokens are self-contained RS256 JWTs; refresh tokens are opaque.**
   Resource servers validate access tokens offline against `/jwks`, while
   refresh tokens stay server-side so they can be revoked and rotated.
   Rotating a refresh token invalidates its parent, and presenting an
   already-rotated token revokes the whole token family — a stolen refresh
   token can't be replayed silently.
3. **One JSON file, written atomically.** All state (clients, users, codes,
   refresh tokens, the signing key) lives in `authforge-state.json`, rewritten
   via temp-file + rename after every mutation, so a crash can't leave a torn
   state file. The RSA signing key is generated on first start and persisted,
   so tokens survive restarts.
4. **No session cookies in the authorize flow.** The login form re-posts the
   authorize parameters as hidden fields, so the two authorize requests are
   stateless. Public clients *must* use PKCE — it's their only authentication.

## Quickstart

```bash
dotnet build AuthForge.sln -c Release

# Create demo data: public client "demo-app", confidential client
# "demo-service" (secret: demo-service-secret), user alice / wonderland.
dotnet src/AuthForge.Cli/bin/Release/net8.0/AuthForge.Cli.dll seed

# Start the server on http://127.0.0.1:5299
dotnet src/AuthForge.Server/bin/Release/net8.0/AuthForge.Server.dll serve
```

Or run the whole demo flow end to end (seed → serve → login → exchange →
introspect → revoke):

```bash
bash examples/demo-flow.sh
```

## The authorization code flow, by hand

```bash
# 1. Generate a PKCE pair (any tool works; RFC 7636 Appendix B test vector shown)
VERIFIER="dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
CHALLENGE="E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"

# 2. Open the authorize URL in a browser and sign in as alice / wonderland.
#    You are redirected to http://localhost:8080/callback?code=...&state=xyz
open "http://127.0.0.1:5299/authorize?response_type=code&client_id=demo-app&redirect_uri=http://localhost:8080/callback&scope=openid%20read&state=xyz&code_challenge=$CHALLENGE&code_challenge_method=S256"

# 3. Exchange the code for tokens.
curl -s -X POST http://127.0.0.1:5299/token \
  --data-urlencode "grant_type=authorization_code" \
  --data-urlencode "code=<code from step 2>" \
  --data-urlencode "redirect_uri=http://localhost:8080/callback" \
  --data-urlencode "code_verifier=$VERIFIER" \
  --data-urlencode "client_id=demo-app"

# 4. Client credentials (machine-to-machine), with HTTP Basic auth.
curl -s -X POST http://127.0.0.1:5299/token \
  -u demo-service:demo-service-secret \
  --data-urlencode "grant_type=client_credentials" \
  --data-urlencode "scope=read"

# 5. Check a token.
curl -s -X POST http://127.0.0.1:5299/introspect \
  --data-urlencode "token=<access token>" \
  --data-urlencode "client_id=demo-service" \
  --data-urlencode "client_secret=demo-service-secret"

# 6. Revoke it.
curl -s -X POST http://127.0.0.1:5299/revoke \
  --data-urlencode "token=<access token>" \
  --data-urlencode "token_type_hint=access_token" \
  --data-urlencode "client_id=demo-service" \
  --data-urlencode "client_secret=demo-service-secret"
```

## Endpoints

| Method & path | Purpose |
|---|---|
| `GET /` | Landing page with endpoint list |
| `GET /health` | Liveness + client/user counts |
| `GET /.well-known/oauth-authorization-server` | RFC 8414 metadata |
| `GET /jwks` (also `/.well-known/jwks.json`) | RS256 public key |
| `GET /authorize` | Login + consent page |
| `POST /authorize` | Authenticate user, issue code (302 to `redirect_uri`) |
| `POST /token` | `authorization_code`, `client_credentials`, `refresh_token` |
| `POST /introspect` | RFC 7662 (requires client auth) |
| `POST /revoke` | RFC 7009 (requires client auth) |

Client authentication on `/token`, `/introspect`, and `/revoke` accepts HTTP
Basic auth or `client_id`/`client_secret` form fields. Error responses follow
RFC 6749 §5.2 (`{"error": "...", "error_description": "..."}`); authorize
errors after validation are redirected back to the client with `error`
parameters instead.

## Scopes

`openid`, `profile`, `email`, `read`, `write`, `admin`. A client can only be
granted scopes it was registered with, and a refresh token can only narrow —
never widen — the scopes it was issued with.

## CLI reference

```
authforge serve [--port 5299] [--bind 127.0.0.1] [--data authforge-data]
authforge client add --id <id> --redirect-uri <uri> [--redirect-uri ...]
                     [--scope ...] [--public | --secret <secret>]
authforge client list [--json]
authforge client remove --id <id>
authforge user add --username <name> [--password <password>]
authforge user list [--json]
authforge user remove --username <name>
authforge token --url <issuer> --client-id <id> [--client-secret <s>] [--scope ...]
authforge jwks --url <issuer>
authforge seed [--data <dir>]
```

Client secrets are hashed with PBKDF2-HMAC-SHA256 and printed once at
creation — they are never stored in cleartext. `user add` prompts for the
password (no echo) when `--password` is omitted. All commands accept
`--data <dir>` (default `authforge-data`, or `$AUTHFORGE_DATA`).

## Tests

56 xUnit tests: PKCE vectors (including the RFC 7636 Appendix B vector),
JWT issue/verify/tamper/expiry, all three grants, refresh rotation and reuse
detection, introspection and revocation, JSON persistence round-trips, and
end-to-end HTTP flows against the real app on TestServer.

```bash
dotnet test AuthForge.sln -c Release
```

## Project structure

```
src/
  AuthForge.Core/     Models, PKCE, PBKDF2 hashing, RS256 JWT, AuthorizationService, store interface
  AuthForge.Server/   Kestrel minimal API, login/consent pages, JSON file store
  AuthForge.Cli/      Admin CLI (clients, users, tokens, seed, serve)
tests/
  AuthForge.Tests/    xUnit suite (runs on TestServer — no sockets needed)
examples/
  demo-flow.sh        Full demo flow against a live server
```

## Tech stack

- .NET 8, C# 12 — no runtime NuGet dependencies (BCL only: Kestrel minimal
  APIs, `System.Security.Cryptography`, `System.Text.Json`)
- xUnit + Microsoft.AspNetCore.TestHost for tests
