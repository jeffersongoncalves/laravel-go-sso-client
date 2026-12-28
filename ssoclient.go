// Package ssoclient is an SSO client for Laravel for Go: log users in against an SSO server with
// the OAuth2 authorization code flow + PKCE, verify the access token (RS256 against the server's
// JWKS, or the server's HMAC-signed userinfo), and honor single logout through a signed webhook.
//
// Your app maps the verified claims to its own user with a [SyncFunc]; the package logs that user
// in with the session guard (auth.Session must be in the web group).
package ssoclient

import (
	"context"
	"crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/cache"
	"go.laravel.com/config"
	"go.laravel.com/httpclient"
	"go.laravel.com/routing"
	"go.laravel.com/urls"
	"go.laravel.com/web"
)

// Claims are the verified claims of the logged-in SSO user (sub, email, name...).
type Claims = map[string]any

// SyncFunc maps verified claims to a local user (find, create or update it). Called on every
// login; an error refuses the login (such as an unverified email that would link an account).
type SyncFunc[U any] func(ctx context.Context, claims Claims) (*U, error)

const (
	sessionState           = "sso_client.state"
	sessionVerifier        = "sso_client.verifier"
	sessionSub             = "sso_client.sub"
	sessionAuthenticatedAt = "sso_client.authenticated_at"
	sessionAccessToken     = "sso_client.access_token"
	intendedKey            = "url.intended"
	// TimestampHeader and SignatureHeader sign userinfo responses and webhooks.
	TimestampHeader = "X-SSO-Timestamp"
	SignatureHeader = "X-SSO-Signature"
)

// Verification is how the access token is turned into claims.
type Verification string

const (
	// JWKS verifies the RS256 JWT locally against the server's JWKS (cached).
	JWKS Verification = "jwks"
	// Userinfo asks the server's userinfo endpoint (which rejects logged-out users); its response is HMAC-signed.
	Userinfo Verification = "userinfo"
)

// Config holds the package settings.
type Config struct {
	ServerURL string // SSO_SERVER_URL
	// Issuer is SSO_ISSUER, default the server URL.
	Issuer       string
	ClientID     string // SSO_CLIENT_ID
	ClientSecret string // SSO_CLIENT_SECRET
	// RedirectURI is SSO_REDIRECT_URI, default <APP_URL>/<prefix>/callback.
	RedirectURI string
	// PostLogoutRedirectURI is SSO_POST_LOGOUT_REDIRECT_URI, default the home URL.
	PostLogoutRedirectURI string
	// Verification is SSO_VERIFICATION: jwks (default) or userinfo.
	Verification                                                 Verification
	AuthorizePath, TokenPath, UserinfoPath, JWKSPath, LogoutPath string
	JWKSCacheTTL                                                 time.Duration
	// Leeway is the clock skew allowed on exp/nbf/iat.
	Leeway time.Duration
	// SignatureTolerance is the max age of a signed response or webhook.
	SignatureTolerance time.Duration
	HTTPTimeout        time.Duration
	// Home is where to go after login when there's no intended URL.
	Home string
	// Prefix is SSO_ROUTE_PREFIX, default sso.
	Prefix string
	// LogoutTTL is how long a remote logout is remembered (the session lifetime).
	LogoutTTL time.Duration
}

// DefaultConfig is the config without env vars.
func DefaultConfig() Config {
	return Config{Verification: JWKS, AuthorizePath: "/sso/authorize", TokenPath: "/sso/token",
		UserinfoPath: "/sso/userinfo", JWKSPath: "/.well-known/jwks.json", LogoutPath: "/sso/logout",
		JWKSCacheTTL: 5 * time.Minute, Leeway: 30 * time.Second, SignatureTolerance: 5 * time.Minute,
		HTTPTimeout: 5 * time.Second, Home: "/", Prefix: "sso", LogoutTTL: 2 * time.Hour}
}

func (c Config) endpoint(path string) string {
	return strings.TrimRight(c.ServerURL, "/") + "/" + strings.TrimLeft(path, "/")
}

func (c Config) issuer() string {
	if c.Issuer != "" {
		return c.Issuer
	}
	return strings.TrimRight(c.ServerURL, "/")
}

func (c Config) prefix() string { return strings.Trim(c.Prefix, "/") }

// unauthorized is an SSO failure: a 401 for the browser, the reason in the message.
func unauthorized(format string, args ...any) error {
	return &web.Error{Status: http.StatusUnauthorized, Message: fmt.Sprintf(format, args...)}
}

// SSO holds the config and the protocol steps; it is the service From resolves.
type SSO struct{ config Config }

// WithConfig returns the protocol steps for cfg (for use without registering the package).
func WithConfig(cfg Config) *SSO { return &SSO{config: cfg} }

// From resolves the registered service.
func From(ctx context.Context) *SSO { return laravel.ServicesOf[*SSO](ctx) }

// Config returns the settings in use.
func (s *SSO) Config() Config { return s.config }

func (s *SSO) secret() (string, error) {
	if s.config.ClientSecret == "" {
		return "", unauthorized("SSO_CLIENT_SECRET is not configured.")
	}
	return s.config.ClientSecret, nil
}

func (s *SSO) redirectURI(ctx context.Context) string {
	if s.config.RedirectURI != "" {
		return s.config.RedirectURI
	}
	return urls.To(ctx, "/"+s.config.prefix()+"/callback")
}

func (s *SSO) postLogoutRedirectURI(ctx context.Context) string {
	if s.config.PostLogoutRedirectURI != "" {
		return s.config.PostLogoutRedirectURI
	}
	return urls.To(ctx, s.config.Home)
}

func (s *SSO) http() *httpclient.Client {
	return httpclient.Timeout(s.config.HTTPTimeout).AcceptJSON()
}

// AuthorizationURL starts a login: it stores a fresh state and PKCE verifier in the session and
// returns the server's authorize URL.
func (s *SSO) AuthorizationURL(r *web.Request) string {
	state, verifier := rand.Text(), rand.Text()+rand.Text()
	r.Session().Put(sessionState, state)
	r.Session().Put(sessionVerifier, verifier)
	challenge := sha256.Sum256([]byte(verifier))
	return s.config.endpoint(s.config.AuthorizePath) + "?" + url.Values{
		"response_type":         {"code"},
		"client_id":             {s.config.ClientID},
		"redirect_uri":          {s.redirectURI(r)},
		"state":                 {state},
		"code_challenge":        {base64.RawURLEncoding.EncodeToString(challenge[:])},
		"code_challenge_method": {"S256"},
	}.Encode()
}

// LogoutURL is the server's logout URL, with the access token as hint.
func (s *SSO) LogoutURL(ctx context.Context, accessToken string) string {
	return s.config.endpoint(s.config.LogoutPath) + "?" + url.Values{
		"client_id":                {s.config.ClientID},
		"token_hint":               {accessToken},
		"post_logout_redirect_uri": {s.postLogoutRedirectURI(ctx)},
	}.Encode()
}

// RequestAccessToken exchanges an authorization code (and its PKCE verifier) for an access token.
func (s *SSO) RequestAccessToken(ctx context.Context, code, verifier string) (string, error) {
	secret, err := s.secret()
	if err != nil {
		return "", err
	}
	res, err := s.http().Form(url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {s.config.ClientID},
		"client_secret": {secret},
		"code":          {code},
		"redirect_uri":  {s.redirectURI(ctx)},
		"code_verifier": {verifier},
	}).Post(ctx, s.config.endpoint(s.config.TokenPath))
	if err != nil {
		return "", unauthorized("SSO server unreachable: %v", err)
	}
	var body struct {
		AccessToken string `json:"access_token"`
		Error       string `json:"error"`
	}
	_ = json.Unmarshal(res.Body, &body)
	if res.Failed() {
		detail := ""
		if body.Error != "" {
			detail = " (" + body.Error + ")"
		}
		return "", unauthorized("SSO token exchange failed with HTTP %d%s.", res.Status, detail)
	}
	if body.AccessToken == "" {
		return "", unauthorized("SSO token response has no access_token.")
	}
	return body.AccessToken, nil
}

// Claims turns an access token into verified claims, using the configured verification.
func (s *SSO) Claims(ctx context.Context, token string) (Claims, error) {
	if s.config.Verification == Userinfo {
		return s.FetchUserInfo(ctx, token)
	}
	return s.VerifyAccessToken(ctx, token)
}

// VerifySignature checks X-SSO-Signature (hex HMAC-SHA256 of "timestamp.payload" with the client
// secret) and that the timestamp is within the tolerance.
func (s *SSO) VerifySignature(payload []byte, timestamp, signature string) error {
	secret, err := s.secret()
	if err != nil {
		return err
	}
	at, err := strconv.ParseInt(timestamp, 10, 64)
	expected, hexErr := hex.DecodeString(signature)
	if err != nil || hexErr != nil {
		return unauthorized("Invalid X-SSO-Signature.")
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(timestamp + "."))
	mac.Write(payload)
	if !hmac.Equal(mac.Sum(nil), expected) {
		return unauthorized("Invalid X-SSO-Signature.")
	}
	if age := time.Since(time.Unix(at, 0)); age > s.config.SignatureTolerance || -age > s.config.SignatureTolerance {
		return unauthorized("X-SSO-Timestamp is outside the tolerance window.")
	}
	return nil
}

// FetchUserInfo resolves claims through the server's userinfo endpoint, which signs its response.
func (s *SSO) FetchUserInfo(ctx context.Context, token string) (Claims, error) {
	res, err := s.http().Token(token).Get(ctx, s.config.endpoint(s.config.UserinfoPath))
	if err != nil {
		return nil, unauthorized("SSO server unreachable: %v", err)
	}
	if res.Failed() {
		return nil, unauthorized("SSO userinfo failed with HTTP %d.", res.Status)
	}
	if err := s.VerifySignature(res.Body, res.Header.Get(TimestampHeader), res.Header.Get(SignatureHeader)); err != nil {
		return nil, err
	}
	var claims Claims
	if json.Unmarshal(res.Body, &claims) != nil {
		return nil, unauthorized("SSO userinfo is not JSON.")
	}
	if sub, _ := claims["sub"].(string); sub == "" {
		return nil, unauthorized(`SSO userinfo response has no "sub".`)
	}
	return claims, nil
}

func (s *SSO) jwks(ctx context.Context, refresh bool) ([]map[string]any, error) {
	const key = "sso-client:jwks"
	if !refresh {
		if keys, ok, err := cache.Get[[]map[string]any](ctx, key); err != nil || ok {
			return keys, err
		}
	}
	res, err := s.http().Get(ctx, s.config.endpoint(s.config.JWKSPath))
	if err != nil {
		return nil, unauthorized("SSO server unreachable: %v", err)
	}
	var body struct {
		Keys []map[string]any `json:"keys"`
	}
	if json.Unmarshal(res.Body, &body) != nil || res.Failed() || body.Keys == nil {
		return nil, unauthorized("Unable to fetch SSO JWKS (HTTP %d).", res.Status)
	}
	return body.Keys, cache.Put(ctx, key, body.Keys, s.config.JWKSCacheTTL)
}

func decodePart(part string, v any) error {
	b, err := base64.RawURLEncoding.DecodeString(part)
	if err != nil {
		return unauthorized("Invalid SSO token: bad base64.")
	}
	if json.Unmarshal(b, v) != nil {
		return unauthorized("Invalid SSO token: bad JSON.")
	}
	return nil
}

func rsaKey(key map[string]any) *rsa.PublicKey {
	n, _ := key["n"].(string)
	e, _ := key["e"].(string)
	nb, err1 := base64.RawURLEncoding.DecodeString(n)
	eb, err2 := base64.RawURLEncoding.DecodeString(e)
	if err1 != nil || err2 != nil || len(nb) == 0 || len(eb) == 0 || len(eb) > 4 {
		return nil
	}
	return &rsa.PublicKey{N: new(big.Int).SetBytes(nb), E: int(new(big.Int).SetBytes(eb).Int64())}
}

func number(claims Claims, name string) (float64, bool) {
	n, ok := claims[name].(float64)
	return n, ok
}

// DecodeJWT verifies an RS256 JWT against JWKS keys and returns its claims (time claims checked
// with leeway).
func DecodeJWT(token string, keys []map[string]any, leeway time.Duration) (Claims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, unauthorized("Invalid SSO token: not a JWT.")
	}
	var head struct{ Alg, Kid string }
	if err := decodePart(parts[0], &head); err != nil {
		return nil, err
	}
	if head.Alg != "RS256" {
		return nil, unauthorized("Invalid SSO token: alg must be RS256.")
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, unauthorized("Invalid SSO token: bad signature encoding.")
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	verified := slices.ContainsFunc(keys, func(key map[string]any) bool {
		if key["kty"] != "RSA" || head.Kid != "" && key["kid"] != head.Kid {
			return false
		}
		public := rsaKey(key)
		return public != nil && rsa.VerifyPKCS1v15(public, crypto.SHA256, digest[:], signature) == nil
	})
	if !verified {
		return nil, unauthorized("Invalid SSO token: signature verification failed.")
	}
	var claims Claims
	if err := decodePart(parts[1], &claims); err != nil || claims == nil {
		return nil, unauthorized("Invalid SSO token: claims are not an object.")
	}
	now, slack := float64(time.Now().Unix()), leeway.Seconds()
	if exp, ok := number(claims, "exp"); ok && now > exp+slack {
		return nil, unauthorized("SSO token has expired.")
	}
	for _, name := range []string{"nbf", "iat"} {
		if at, ok := number(claims, name); ok && at > now+slack {
			return nil, unauthorized("SSO token %q is in the future.", name)
		}
	}
	return claims, nil
}

// VerifyAccessToken verifies an access token locally: RS256 against the JWKS (refetched once for
// an unknown kid), required sub/jti/exp, matching iss and aud, and single use of jti.
func (s *SSO) VerifyAccessToken(ctx context.Context, token string) (Claims, error) {
	keys, err := s.jwks(ctx, false)
	if err != nil {
		return nil, err
	}
	var head struct{ Kid string }
	if parts := strings.Split(token, "."); decodePart(parts[0], &head) == nil && head.Kid != "" &&
		!slices.ContainsFunc(keys, func(key map[string]any) bool { return key["kid"] == head.Kid }) {
		if keys, err = s.jwks(ctx, true); err != nil {
			return nil, err
		}
	}
	claims, err := DecodeJWT(token, keys, s.config.Leeway)
	if err != nil {
		return nil, err
	}
	for _, name := range []string{"sub", "jti"} {
		if v, _ := claims[name].(string); v == "" {
			return nil, unauthorized("SSO token is missing the %q claim.", name)
		}
	}
	exp, ok := number(claims, "exp")
	if !ok {
		return nil, unauthorized(`SSO token is missing "exp".`)
	}
	if claims["iss"] != s.config.issuer() {
		return nil, unauthorized(`SSO token "iss" does not match SSO_ISSUER.`)
	}
	audience := claims["aud"] == s.config.ClientID
	if list, ok := claims["aud"].([]any); ok {
		audience = slices.Contains(list, any(s.config.ClientID))
	}
	if !audience {
		return nil, unauthorized(`SSO token "aud" does not include SSO_CLIENT_ID.`)
	}
	ttl := time.Until(time.Unix(int64(exp), 0).Add(s.config.Leeway))
	if fresh, err := ConsumeOnce(ctx, claims["jti"].(string), ttl); err != nil || !fresh {
		if err == nil {
			err = unauthorized("SSO token was already used.")
		}
		return nil, err
	}
	return claims, nil
}

// ConsumeOnce remembers id for ttl; false when it was already seen (replay).
func ConsumeOnce(ctx context.Context, id string, ttl time.Duration) (bool, error) {
	sum := sha256.Sum256([]byte(id))
	return cache.Add(ctx, "sso-client:jti:"+hex.EncodeToString(sum[:]), true, max(ttl, time.Second))
}

func logoutKey(sub string) string {
	sum := sha256.Sum256([]byte(sub))
	return "sso-client:logout:" + hex.EncodeToString(sum[:])
}

func unixNow() float64 { return float64(time.Now().UnixMicro()) / 1e6 }

// LogoutSubject revokes every session of this SSO subject logged in before now.
func (s *SSO) LogoutSubject(ctx context.Context, sub string) error {
	return cache.Put(ctx, logoutKey(sub), unixNow(), s.config.LogoutTTL)
}

// IsRevoked reports whether the session's SSO subject was logged out remotely after this session
// logged in.
func IsRevoked(r *web.Request) (bool, error) {
	sub, ok := r.Session().Value[string](sessionSub)
	if !ok {
		return false, nil
	}
	loggedOutAt, ok, err := cache.Get[float64](r, logoutKey(sub))
	if err != nil || !ok {
		return false, err
	}
	authenticatedAt, _ := r.Session().Value[float64](sessionAuthenticatedAt)
	return loggedOutAt >= authenticatedAt, nil
}

// EmailTrusted reports whether the server vouches for the claims' email (no email_verified claim
// counts as yes).
func EmailTrusted(claims Claims) bool {
	verified, ok := claims["email_verified"]
	return !ok || verified == true
}

// Authenticate is a middleware: only SSO-logged-in users pass. A session revoked by single
// logout is logged out; guests go to the SSO login (a GET is remembered as the intended URL),
// JSON requests get 401.
type Authenticate struct{}

func (Authenticate) Handle(r *web.Request, next web.Next) *web.Response {
	authenticated := auth.Check(r)
	if authenticated {
		revoked, err := IsRevoked(r)
		if err != nil {
			return web.Fail(err)
		}
		if !revoked {
			return next(r)
		}
		if err := auth.Logout(r); err != nil {
			return web.Fail(err)
		}
	}
	if r.ExpectsJSON() {
		return web.Fail(auth.ErrUnauthenticated)
	}
	if r.Method == http.MethodGet {
		r.Session().Put(intendedKey, r.FullURL())
	}
	return web.RedirectRoute("sso.redirect")
}

// Client is the package: the SSO steps plus the routes that log users of type U in.
type Client[U auth.Authenticatable] struct {
	*SSO
	sync      SyncFunc[U]
	configure []func(cfg *Config)
}

// New returns the package. sync maps claims to your user; configure runs after the env vars.
func New[U auth.Authenticatable](sync SyncFunc[U], configure ...func(cfg *Config)) *Client[U] {
	cfg := DefaultConfig()
	for _, c := range configure {
		c(&cfg)
	}
	return &Client[U]{SSO: WithConfig(cfg), sync: sync, configure: configure}
}

// Register reads SSO_*, binds *SSO and adds the routes: GET /sso/redirect (sso.redirect),
// GET /sso/callback (sso.callback), POST /sso/logout (sso.logout) in the web group and
// POST /sso/slo-webhook (sso.slo-webhook) outside it.
func (c *Client[U]) Register(app *laravel.Registrar) error {
	env := app.Env()
	cfg := DefaultConfig()
	cfg.ServerURL = env.String("SSO_SERVER_URL", "")
	cfg.Issuer = env.String("SSO_ISSUER", "")
	cfg.ClientID = env.String("SSO_CLIENT_ID", "")
	cfg.ClientSecret = env.String("SSO_CLIENT_SECRET", "")
	cfg.RedirectURI = env.String("SSO_REDIRECT_URI", "")
	cfg.PostLogoutRedirectURI = env.String("SSO_POST_LOGOUT_REDIRECT_URI", "")
	if env.String("SSO_VERIFICATION", "") == string(Userinfo) {
		cfg.Verification = Userinfo
	}
	cfg.Prefix = env.String("SSO_ROUTE_PREFIX", cfg.Prefix)
	for _, configure := range c.configure {
		configure(&cfg)
	}
	c.SSO = WithConfig(cfg)
	app.Services(c.SSO)
	prefix := "/" + cfg.prefix()
	app.Web(func(route *routing.Router, _ *config.Config) {
		route.Get(prefix+"/redirect", c.redirect).Name("sso.redirect")
		route.Get(prefix+"/callback", c.callback).Name("sso.callback")
		route.Post(prefix+"/logout", c.logout).Name("sso.logout")
	})
	app.Bare(func(route *routing.Router, _ *config.Config) {
		route.Post(prefix+"/slo-webhook", c.webhook).Name("sso.slo-webhook")
	})
	return nil
}

func (c *Client[U]) redirect(r *web.Request) *web.Response {
	return web.Redirect(c.AuthorizationURL(r))
}

// callback checks state, exchanges the code, verifies the claims, syncs the user and logs them
// in, then goes to the intended URL (or Home). Any failure is a 401.
func (c *Client[U]) callback(r *web.Request) *web.Response {
	session := r.Session()
	// Single use, even when validation fails.
	expected, _ := session.Pull[string](sessionState)
	verifier, _ := session.Pull[string](sessionVerifier)
	query := r.URL.Query()
	if state := query.Get("state"); expected == "" || subtle.ConstantTimeCompare([]byte(expected), []byte(state)) != 1 {
		return web.Fail(unauthorized("Invalid SSO state."))
	}
	code := query.Get("code")
	if code == "" || verifier == "" {
		return web.Fail(unauthorized("Missing authorization code."))
	}
	token, err := c.RequestAccessToken(r, code, verifier)
	if err != nil {
		return web.Fail(err)
	}
	claims, err := c.Claims(r, token)
	if err != nil {
		return web.Fail(err)
	}
	user, err := c.sync(r, claims)
	if err != nil {
		return web.Fail(err)
	}
	if err := auth.Login(r, user, false); err != nil {
		return web.Fail(err)
	}
	// Lets a later single-logout webhook (keyed by sub) revoke this session.
	session.Put(sessionSub, claims["sub"])
	session.Put(sessionAuthenticatedAt, unixNow())
	// token_hint for client-initiated logout.
	session.Put(sessionAccessToken, token)
	return auth.RedirectIntended(c.config.Home)
}

// logout logs out locally, then at the SSO server when there's a token.
func (c *Client[U]) logout(r *web.Request) *web.Response {
	token, _ := r.Session().Value[string](sessionAccessToken)
	if err := auth.Logout(r); err != nil {
		return web.Fail(err)
	}
	if token == "" {
		return web.Redirect(c.postLogoutRedirectURI(r))
	}
	return web.Redirect(c.LogoutURL(r, token))
}

// webhook is the server's signed single-logout call ({"event":"logout","aud":client_id,"sub":..,"jti":..}).
func (c *Client[U]) webhook(r *web.Request) *web.Response {
	body, err := io.ReadAll(io.LimitReader(r.Body, 64<<10))
	if err != nil {
		return web.Fail(err)
	}
	if err := c.VerifySignature(body, r.Header.Get(TimestampHeader), r.Header.Get(SignatureHeader)); err != nil {
		return web.Fail(err)
	}
	var payload struct{ Event, Aud, Sub, Jti string }
	_ = json.Unmarshal(body, &payload)
	if payload.Sub == "" || payload.Jti == "" || payload.Event != "logout" || payload.Aud != c.config.ClientID {
		return web.Fail(&web.Error{Status: http.StatusUnprocessableEntity, Message: "Invalid SSO logout payload."})
	}
	fresh, err := ConsumeOnce(r, "webhook:"+payload.Jti, 2*c.config.SignatureTolerance)
	if err != nil {
		return web.Fail(err)
	}
	if fresh {
		if err := c.LogoutSubject(r, payload.Sub); err != nil {
			return web.Fail(err)
		}
	}
	return web.NoContent()
}
