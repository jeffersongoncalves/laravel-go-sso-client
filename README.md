![Laravel Go SSO Client](banners/laravel-go-sso-client.png)

# Laravel Go SSO Client

[![Release](https://img.shields.io/github/v/release/jeffersongoncalves/laravel-go-sso-client?style=flat-square)](https://github.com/jeffersongoncalves/laravel-go-sso-client/releases)
[![Tests](https://img.shields.io/github/actions/workflow/status/jeffersongoncalves/laravel-go-sso-client/tests.yml?branch=main&label=tests&style=flat-square)](https://github.com/jeffersongoncalves/laravel-go-sso-client/actions/workflows/tests.yml)
[![License](https://img.shields.io/github/license/jeffersongoncalves/laravel-go-sso-client?style=flat-square)](LICENSE.md)

SSO client for [Laravel for Go](https://go.laravel.com):

- login with the OAuth2 authorization code flow + PKCE (S256);
- access token verification: RS256 against the server's JWKS (cached, refetched for an unknown `kid`, `iss`/`aud`/`exp` checked, `jti` single use), or the server's HMAC-signed userinfo;
- single logout through a signed webhook, which revokes every session of the subject;
- your app maps the verified claims to its own user; the package logs them in with the session guard.

Go port of [jeffersongoncalves/laravel-sso-client](https://github.com/jeffersongoncalves/laravel-sso-client). Failures are a `*web.Error` with status 401 (422 for a bad webhook payload) carrying the reason.

> Laravel for Go is in beta (0.x). This module follows it and may break with it until 1.0.

## Installation

```bash
go get github.com/jeffersongoncalves/laravel-go-sso-client
```

```go
import ssoclient "github.com/jeffersongoncalves/laravel-go-sso-client"

func syncUser(ctx context.Context, claims ssoclient.Claims) (*models.User, error) {
	if !ssoclient.EmailTrusted(claims) {
		return nil, &web.Error{Status: http.StatusForbidden}
	}
	// find by claims["sub"], or create
}

laravel.Options{
	Packages:   []laravel.Package{ssoclient.New(syncUser)},
	Middleware: func(m *laravel.Middleware, cfg *config.Config) { m.Web.Append(auth.Session[models.User]{}) },
}
```

Routes:

| Route | Name | |
|---|---|---|
| `GET /sso/redirect` | `sso.redirect` | Sends the browser to the server with `state` + PKCE |
| `GET /sso/callback` | `sso.callback` | Checks `state`, exchanges the code, verifies, syncs, logs in, goes to the intended URL |
| `POST /sso/logout` | `sso.logout` | Logs out locally, then at the server (`token_hint`) |
| `POST /sso/slo-webhook` | `sso.slo-webhook` | Signed single logout (outside the web group) |

Protect pages with `ssoclient.Authenticate{}`: guests go to the SSO login (GETs come back after login), JSON requests get 401, and a session revoked by single logout is logged out.

```go
route.Middleware(ssoclient.Authenticate{}).Get("/dashboard", dashboard.Show)
```

## Configuration

| Env | Default | Meaning |
|---|---|---|
| `SSO_SERVER_URL` | | SSO server base URL |
| `SSO_ISSUER` | server URL | Expected `iss` |
| `SSO_CLIENT_ID` | | Client id, expected in `aud` |
| `SSO_CLIENT_SECRET` | | Token exchange and HMAC signatures |
| `SSO_REDIRECT_URI` | `<APP_URL>/sso/callback` | |
| `SSO_POST_LOGOUT_REDIRECT_URI` | home URL | |
| `SSO_VERIFICATION` | `jwks` | `jwks` or `userinfo` |
| `SSO_ROUTE_PREFIX` | `sso` | |

Paths, leeway (30s), signature tolerance (5 min), JWKS cache (5 min), HTTP timeout, home and logout TTL are set in code: `ssoclient.New(syncUser, func(cfg *ssoclient.Config) { cfg.Home = "/dashboard" })`.

Signed responses and webhooks carry `X-SSO-Timestamp` and `X-SSO-Signature` = hex HMAC-SHA256 of `timestamp.body` with the client secret. The webhook body is `{"event":"logout","aud":"<client id>","sub":"...","jti":"..."}`.

## Testing

```bash
go test ./...
```

## License

The MIT License (MIT). See [LICENSE](LICENSE.md).
