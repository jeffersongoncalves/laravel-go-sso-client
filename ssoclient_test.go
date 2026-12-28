package ssoclient_test

import (
	"context"
	"crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/config"
	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/httpclienttest"
	"go.laravel.com/laraveltest"
	"go.laravel.com/model"
	"go.laravel.com/routing"
	"go.laravel.com/schema"
	"go.laravel.com/web"
	"go.laravel.com/webtest"

	ssoclient "github.com/jeffersongoncalves/laravel-go-sso-client"
)

const secret = "client-secret"

type User struct {
	ID            int64
	SSOID         string `db:"sso_id"`
	Email         string
	Password      string  `json:"-"`
	RememberToken *string `json:"-"`
}

func (u User) AuthIdentifier() string    { return strconv.FormatInt(u.ID, 10) }
func (u User) AuthPassword() string      { return u.Password }
func (u User) AuthRememberToken() string { return "" }

var key = sync.OnceValue(func() *rsa.PrivateKey {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	return k
})

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func jwks() []map[string]any {
	public := key().PublicKey
	return []map[string]any{{"kty": "RSA", "kid": "k1", "alg": "RS256", "use": "sig",
		"n": b64(public.N.Bytes()), "e": b64(big.NewInt(int64(public.E)).Bytes())}}
}

func jwt(t *testing.T, header, claims map[string]any) string {
	t.Helper()
	h, _ := json.Marshal(header)
	c, _ := json.Marshal(claims)
	input := b64(h) + "." + b64(c)
	digest := sha256.Sum256([]byte(input))
	signature, err := rsa.SignPKCS1v15(nil, key(), crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return input + "." + b64(signature)
}

func claims(jti string) map[string]any {
	now := time.Now().Unix()
	return map[string]any{"iss": "https://sso.test", "aud": []string{"app-1"}, "sub": "u-42", "jti": jti,
		"email": "taylor@laravel.com", "exp": now + 300, "iat": now}
}

func sign(timestamp, payload string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(timestamp + "." + payload))
	return hex.EncodeToString(mac.Sum(nil))
}

// syncUser finds the user by sub, or creates them.
func syncUser(ctx context.Context, claims ssoclient.Claims) (*User, error) {
	if !ssoclient.EmailTrusted(claims) {
		return nil, &web.Error{Status: http.StatusForbidden}
	}
	sub, _ := claims["sub"].(string)
	user, err := model.Query[User]().WhereEq("sso_id", sub).First(ctx)
	if err == nil {
		return &user, nil
	}
	if !db.IsNotFound(err) {
		return nil, err
	}
	email, _ := claims["email"].(string)
	user = User{SSOID: sub, Email: email}
	return &user, model.Create(ctx, &user)
}

func newApp(t *testing.T, verification string) (*laraveltest.Client, *httpclienttest.Fake) {
	t.Helper()
	client := laraveltest.New(t, laravel.Options{
		Drivers:  []db.Driver{sqlite.Driver},
		Packages: []laravel.Package{ssoclient.New(syncUser)},
		Migrations: []db.Migration{{Name: "0001_create_users_table", Run: func(ctx context.Context) error {
			return schema.Create(ctx, "users", func(t *schema.Blueprint) {
				t.ID()
				t.String("sso_id")
				t.String("email")
				t.String("password").Nullable()
				t.RememberToken()
			})
		}}},
		Middleware: func(m *laravel.Middleware, _ *config.Config) { m.Web.Append(auth.Session[User]{}) },
		Routes: laravel.Routes{Web: func(route *routing.Router, _ *config.Config) {
			route.Middleware(ssoclient.Authenticate{}).Get("/dashboard", func(r *web.Request) *web.Response {
				return web.Text("Hello " + auth.User[User](r).Email)
			})
		}},
	}, laraveltest.Env(map[string]string{
		"DATABASE_URL":      "sqlite::memory:",
		"SSO_SERVER_URL":    "https://sso.test",
		"SSO_CLIENT_ID":     "app-1",
		"SSO_CLIENT_SECRET": secret,
		"SSO_VERIFICATION":  verification,
	}), laraveltest.RefreshDatabase)
	return client, httpclienttest.New(client)
}

// login starts a login and returns the state the server would send back.
func login(t *testing.T, client *laraveltest.Client) string {
	t.Helper()
	location, err := url.Parse(client.Get("/sso/redirect").Header.Get("Location"))
	if err != nil || location.Host != "sso.test" || location.Path != "/sso/authorize" {
		t.Fatalf("authorize URL = %v, %v", location, err)
	}
	query := location.Query()
	if query.Get("client_id") != "app-1" || query.Get("code_challenge_method") != "S256" || query.Get("response_type") != "code" ||
		!strings.HasSuffix(query.Get("redirect_uri"), "/sso/callback") {
		t.Errorf("authorize query = %v", query)
	}
	return query.Get("state")
}

func TestJWTsAreVerifiedAgainstTheKeySet(t *testing.T) {
	keys, header := jwks(), map[string]any{"alg": "RS256", "kid": "k1"}
	token := jwt(t, header, claims("a"))
	if got, err := ssoclient.DecodeJWT(token, keys, 30*time.Second); err != nil || got["sub"] != "u-42" {
		t.Fatalf("DecodeJWT = %v, %v", got, err)
	}

	parts := strings.Split(token, ".")
	parts[1] = b64([]byte(`{"sub":"admin"}`))
	if _, err := ssoclient.DecodeJWT(strings.Join(parts, "."), keys, 30*time.Second); err == nil {
		t.Error("changed claims accepted")
	}

	expired := jwt(t, header, map[string]any{"sub": "u", "exp": time.Now().Unix() - 100})
	if _, err := ssoclient.DecodeJWT(expired, keys, 30*time.Second); err == nil {
		t.Error("expired accepted")
	}
	if _, err := ssoclient.DecodeJWT(expired, keys, 200*time.Second); err != nil {
		t.Errorf("within leeway: %v", err)
	}
	none := b64([]byte(`{"alg":"none"}`)) + "." + b64([]byte("{}")) + "."
	if _, err := ssoclient.DecodeJWT(none, keys, 30*time.Second); err == nil {
		t.Error("alg none accepted")
	}
	if _, err := ssoclient.DecodeJWT(jwt(t, map[string]any{"alg": "RS256", "kid": "other"}, claims("b")), keys, 30*time.Second); err == nil {
		t.Error("unknown kid accepted")
	}
	var web *web.Error
	if _, err := ssoclient.DecodeJWT("x", keys, 0); !errors.As(err, &web) || web.Status != 401 {
		t.Errorf("not a JWT = %v, want a 401", err)
	}
}

func TestALoginRoundTripWithJWKSVerification(t *testing.T) {
	client, fake := newApp(t, "jwks")
	token := jwt(t, map[string]any{"alg": "RS256", "kid": "k1"}, claims("jti-1"))
	fake.Respond("sso.test/sso/token", httpclienttest.JSON(map[string]any{"access_token": token, "token_type": "Bearer"})).
		Respond("sso.test/.well-known/jwks.json", httpclienttest.JSON(map[string]any{"keys": jwks()}))

	// A guest is sent to the SSO login, which redirects to the server with PKCE.
	// (the test client follows local redirects: /dashboard → /sso/redirect → the server)
	if location := client.Get("/dashboard").Header.Get("Location"); !strings.HasPrefix(location, "https://sso.test/sso/authorize?") {
		t.Fatalf("guest redirect = %q", location)
	}
	state := login(t, client)

	// The server sends the browser back with a code.
	// and lands on the intended page.
	client.Get("/sso/callback?code=abc&state=" + url.QueryEscape(state)).AssertRedirect("/dashboard")
	exchanged := false
	for _, sent := range fake.Sent() {
		exchanged = exchanged || strings.Contains(sent.URL, "/sso/token") && strings.Contains(string(sent.Body), "code_verifier=")
	}
	if !exchanged {
		t.Error("the code exchange should send the PKCE verifier")
	}
	client.Get("/dashboard").AssertOK().AssertSee("Hello taylor@laravel.com")

	// The same token (same jti) can't log in twice.
	state = login(t, client)
	client.Get("/sso/callback?code=abc&state=" + url.QueryEscape(state)).AssertStatus(401)
}

func TestAWrongStateIsRefused(t *testing.T) {
	client, _ := newApp(t, "jwks")
	login(t, client)
	client.Get("/sso/callback?code=abc&state=forged").AssertStatus(401)
	client.Get("/sso/callback?code=abc&state=").AssertStatus(401)
}

func userinfo(fake *httpclienttest.Fake) {
	body := `{"sub":"u-7","email":"abigail@laravel.com"}`
	timestamp := strconv.FormatInt(time.Now().Unix(), 10)
	fake.Respond("sso.test/sso/token", httpclienttest.JSON(map[string]any{"access_token": "opaque"})).
		Respond("sso.test/sso/userinfo", httpclienttest.Text(body).
			WithHeader(ssoclient.TimestampHeader, timestamp).WithHeader(ssoclient.SignatureHeader, sign(timestamp, body)))
}

func TestUserinfoVerificationChecksTheServerSignature(t *testing.T) {
	client, fake := newApp(t, "userinfo")
	userinfo(fake)
	state := login(t, client)
	client.Get("/sso/callback?code=abc&state=" + url.QueryEscape(state)).AssertRedirect("/")
	client.Get("/dashboard").AssertSee("Hello abigail@laravel.com")
}

func TestTheLogoutWebhookRevokesSessionsOfTheSubject(t *testing.T) {
	client, fake := newApp(t, "userinfo")
	userinfo(fake)
	state := login(t, client)
	client.Get("/sso/callback?code=abc&state=" + url.QueryEscape(state))
	client.Get("/dashboard").AssertOK()

	payload := `{"event":"logout","aud":"app-1","sub":"u-7","jti":"w1"}`
	timestamp := strconv.FormatInt(time.Now().Unix(), 10)
	webhook := func(signature string) *webtest.Response {
		req := httptest.NewRequest("POST", "/sso/slo-webhook", strings.NewReader(payload))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(ssoclient.TimestampHeader, timestamp)
		req.Header.Set(ssoclient.SignatureHeader, signature)
		return client.Do(req)
	}
	webhook("00").AssertStatus(401)
	webhook(sign(timestamp, payload)).AssertStatus(204)

	if location := client.Get("/dashboard").Header.Get("Location"); !strings.HasPrefix(location, "https://sso.test/sso/authorize?") {
		t.Errorf("revoked session should go back to the SSO login, got %q", location)
	}
}
