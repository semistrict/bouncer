package bouncer

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

var b64 = base64.RawURLEncoding

// ---------------------------------------------------------------------------
// Test helpers
// ---------------------------------------------------------------------------

func signTestJWT(t *testing.T, priv *mldsa.PrivateKey, kid, typ string, claims map[string]any) string {
	t.Helper()
	hBytes, err := json.Marshal(map[string]string{"alg": PQAlg, "typ": typ, "kid": kid})
	if err != nil {
		t.Fatal(err)
	}
	pBytes, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	signingInput := b64.EncodeToString(hBytes) + "." + b64.EncodeToString(pBytes)
	sig, err := priv.Sign(nil, []byte(signingInput), nil)
	if err != nil {
		t.Fatal(err)
	}
	return signingInput + "." + b64.EncodeToString(sig)
}

// openSealedPolicy opens a sealed policy exactly as docs/app-protocol.md specifies, independently
// of the SDK's sealing code.
func openSealedPolicy(dk *mlkem.DecapsulationKey768, origin string, sp SealedPolicy) ([]byte, error) {
	if sp.Alg != "ML-KEM-768+A256GCM" {
		return nil, fmt.Errorf("unexpected alg %q", sp.Alg)
	}
	ek, err := b64.DecodeString(sp.EK)
	if err != nil || len(ek) != 1088 {
		return nil, fmt.Errorf("ek must be 1088 bytes of base64url (err=%v, len=%d)", err, len(ek))
	}
	iv, err := b64.DecodeString(sp.IV)
	if err != nil || len(iv) != 12 {
		return nil, fmt.Errorf("iv must be 12 bytes of base64url (err=%v, len=%d)", err, len(iv))
	}
	ct, err := b64.DecodeString(sp.CT)
	if err != nil {
		return nil, err
	}
	ss, err := dk.Decapsulate(ek)
	if err != nil {
		return nil, err
	}
	key, err := hkdf.Key(sha256.New, ss, []byte{}, "bouncer-policy-v1:"+origin, 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return gcm.Open(nil, iv, ct, []byte(origin))
}

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

// fakeBouncer is an httptest Bouncer: JWKS (one ML-DSA-65 sig key, one ML-KEM-768 enc key),
// the token and device endpoints, and a pluggable management API.
type fakeBouncer struct {
	t      *testing.T
	srv    *httptest.Server
	origin string
	clock  *fakeClock
	sigKey *mldsa.PrivateKey

	mu          sync.Mutex
	kem         *mlkem.DecapsulationKey768
	kemKid      string
	jwksFetches int
	tokenForms  []url.Values
	appTokens   int
	// tokenFailures makes the next n client_credentials requests fail with 400.
	tokenFailures int
	devicePending int
	authTime      int64 // auth_time claim; 0 omits it
	api           http.HandlerFunc
	introspect    http.HandlerFunc
}

func newFakeBouncer(t *testing.T, origin string) *fakeBouncer {
	t.Helper()
	sigKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	kem, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeBouncer{
		t:      t,
		origin: origin,
		clock:  &fakeClock{now: time.Unix(1_800_000_000, 0)},
		sigKey: sigKey,
		kem:    kem,
		kemKid: "kem_1",
	}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeBouncer) newClient(opts Options) *Client {
	f.t.Helper()
	opts.Issuer = f.srv.URL
	opts.Origin = f.origin
	c, err := New(opts)
	if err != nil {
		f.t.Fatal(err)
	}
	c.now = f.clock.Now
	return c
}

func (f *fakeBouncer) rotateKEM(kid string) *mlkem.DecapsulationKey768 {
	f.t.Helper()
	kem, err := mlkem.GenerateKey768()
	if err != nil {
		f.t.Fatal(err)
	}
	f.mu.Lock()
	f.kem, f.kemKid = kem, kid
	f.mu.Unlock()
	return kem
}

func (f *fakeBouncer) forms() []url.Values {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.tokenForms)
}

func (f *fakeBouncer) writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		f.t.Errorf("encoding response: %v", err)
	}
}

func (f *fakeBouncer) serve(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/.well-known/jwks.json":
		f.mu.Lock()
		f.jwksFetches++
		keys := []jwkKey{
			{Kty: "AKP", Alg: "ML-KEM-768", Use: "enc", Kid: f.kemKid, Pub: b64.EncodeToString(f.kem.EncapsulationKey().Bytes())},
			{Kty: "AKP", Alg: PQAlg, Use: "sig", Kid: "sig_1", Pub: b64.EncodeToString(f.sigKey.PublicKey().Bytes())},
		}
		f.mu.Unlock()
		f.writeJSON(w, http.StatusOK, jwksDoc{Keys: keys})
	case "/oauth/device_authorization":
		f.writeJSON(w, http.StatusOK, DeviceAuth{DeviceCode: "dev_1", UserCode: "ABCD-2345", VerificationURI: f.srv.URL + "/device", ExpiresIn: 600, Interval: 1})
	case "/oauth/token":
		f.serveToken(w, r)
	case "/oauth/introspect":
		if f.introspect == nil {
			http.NotFound(w, r)
			return
		}
		f.introspect(w, r)
	default:
		if strings.HasPrefix(r.URL.Path, "/api/v1/") && f.api != nil {
			f.api(w, r)
			return
		}
		http.NotFound(w, r)
	}
}

func (f *fakeBouncer) serveToken(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		f.t.Errorf("parsing token form: %v", err)
	}
	f.mu.Lock()
	f.tokenForms = append(f.tokenForms, r.PostForm)
	grant := r.PostForm.Get("grant_type")
	if grant == "client_credentials" {
		if f.tokenFailures > 0 {
			f.tokenFailures--
			f.mu.Unlock()
			f.writeJSON(w, http.StatusBadRequest, oauthErrorResponse{Error: "invalid_client", ErrorDescription: "kid not published"})
			return
		}
		f.appTokens++
		n := f.appTokens
		f.mu.Unlock()
		f.writeJSON(w, http.StatusOK, map[string]any{"access_token": "bapp_" + strconv.Itoa(n), "token_type": "Bearer", "expires_in": 600})
		return
	}
	if grant == "urn:ietf:params:oauth:grant-type:device_code" && f.devicePending > 0 {
		f.devicePending--
		f.mu.Unlock()
		f.writeJSON(w, http.StatusBadRequest, oauthErrorResponse{Error: "authorization_pending"})
		return
	}
	authTime := f.authTime
	f.mu.Unlock()

	now := f.clock.Now().Unix()
	claims := map[string]any{
		"iss":         f.srv.URL,
		"sub":         "usr_1",
		"aud":         f.origin,
		"iat":         now,
		"exp":         now + 3600,
		"role":        "editor",
		"roles":       []string{"editor"},
		"permissions": []string{"docs:write"},
		"org_id":      r.PostForm.Get("organization_id"),
	}
	if r.PostForm.Get("client_assertion") == "" {
		claims["client_auth"] = "none"
	}
	if authTime != 0 {
		claims["auth_time"] = authTime
	}
	f.writeJSON(w, http.StatusOK, tokenResponse{
		AccessToken:  "at_1",
		TokenType:    "Bearer",
		ExpiresIn:    3600,
		Scope:        "openid offline_access",
		IDToken:      signTestJWT(f.t, f.sigKey, "sig_1", "JWT", claims),
		RefreshToken: "rt_next",
	})
}

func mustErrCode(t *testing.T, err error, code string) {
	t.Helper()
	var bErr *Error
	if !errors.As(err, &bErr) || bErr.Code != code {
		t.Fatalf("expected bouncer error %q, got %v", code, err)
	}
}

func testOriginKey(t *testing.T) OriginKey {
	t.Helper()
	kp, err := DeriveOriginKeyPair(OriginKey{Seed: "bqs_AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA", Kid: "pq_test"})
	if err != nil {
		t.Fatal(err)
	}
	return kp.Key
}

// checkAssertion verifies a client assertion against key and returns its claims.
func checkAssertion(t *testing.T, key OriginKey, assertion string) ClientAssertionClaims {
	t.Helper()
	kp, err := DeriveOriginKeyPair(key)
	if err != nil {
		t.Fatal(err)
	}
	pubBytes, err := b64.DecodeString(kp.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := mldsa.NewPublicKey(mldsa.MLDSA65(), pubBytes)
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(assertion, ".")
	if len(parts) != 3 {
		t.Fatalf("assertion is not a compact JWS: %q", assertion)
	}
	sig, err := b64.DecodeString(parts[2])
	if err != nil {
		t.Fatal(err)
	}
	if err := mldsa.Verify(pub, []byte(parts[0]+"."+parts[1]), sig, nil); err != nil {
		t.Fatalf("assertion signature does not verify: %v", err)
	}
	header, err := b64.DecodeString(parts[0])
	if err != nil {
		t.Fatal(err)
	}
	if got, want := string(header), `{"alg":"ML-DSA-65","typ":"JWT","kid":"`+kp.Key.Kid+`"}`; got != want {
		t.Fatalf("assertion header:\n got %s\nwant %s", got, want)
	}
	payload, err := b64.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var claims ClientAssertionClaims
	if err := json.Unmarshal(payload, &claims); err != nil {
		t.Fatal(err)
	}
	return claims
}

// ---------------------------------------------------------------------------
// Policy sealing
// ---------------------------------------------------------------------------

type policySealFixture struct {
	BouncerKEMSeed      string          `json:"bouncer_kem_seed"`
	BouncerKEMKid       string          `json:"bouncer_kem_kid"`
	BouncerKEMPublicKey string          `json:"bouncer_kem_public_key"`
	Origin              string          `json:"origin"`
	Policy              json.RawMessage `json:"policy"`
	Plaintext           string          `json:"plaintext"`
	Envelope            SealedPolicy    `json:"envelope"`
}

func loadPolicySealFixture(t *testing.T) (policySealFixture, *mlkem.DecapsulationKey768) {
	t.Helper()
	raw, err := os.ReadFile("../../docs/testdata/policy-seal-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var fx policySealFixture
	if err := json.Unmarshal(raw, &fx); err != nil {
		t.Fatal(err)
	}
	seed, err := b64.DecodeString(fx.BouncerKEMSeed)
	if err != nil {
		t.Fatal(err)
	}
	dk, err := mlkem.NewDecapsulationKey768(seed)
	if err != nil {
		t.Fatal(err)
	}
	if got := b64.EncodeToString(dk.EncapsulationKey().Bytes()); got != fx.BouncerKEMPublicKey {
		t.Fatalf("fixture seed does not derive bouncer_kem_public_key")
	}
	return fx, dk
}

func TestPolicySealFixtureOpens(t *testing.T) {
	fx, dk := loadPolicySealFixture(t)

	plaintext, err := openSealedPolicy(dk, fx.Origin, fx.Envelope)
	if err != nil {
		t.Fatalf("opening fixture envelope for %s: %v", fx.Origin, err)
	}
	if string(plaintext) != fx.Plaintext {
		t.Fatalf("fixture plaintext:\n got %s\nwant %s", plaintext, fx.Plaintext)
	}
	if fx.Envelope.Kid != "kem_fixture" || fx.BouncerKEMKid != "kem_fixture" {
		t.Fatalf("unexpected fixture kid %q / %q", fx.Envelope.Kid, fx.BouncerKEMKid)
	}

	if _, err := openSealedPolicy(dk, "https://evil.example.com", fx.Envelope); err == nil {
		t.Fatal("fixture envelope opened for another origin")
	}
}

func TestPolicyJSONMatchesFixturePlaintext(t *testing.T) {
	fx, _ := loadPolicySealFixture(t)

	// The SDK's Policy encodes the fixture's policy to the fixture's exact plaintext.
	var p Policy
	if err := json.Unmarshal(fx.Policy, &p); err != nil {
		t.Fatal(err)
	}
	got, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != fx.Plaintext {
		t.Fatalf("Policy JSON:\n got %s\nwant %s", got, fx.Plaintext)
	}

	// And New maps every option onto it.
	c, err := New(Options{
		Origin:          "https://app.example.com",
		Name:            "Fixture App",
		Waitlist:        true,
		WaitlistMode:    "app",
		Admins:          []string{"owner@example.com"},
		AllowedDomains:  []string{"example.com"},
		Orgs:            true,
		DefaultRole:     "viewer",
		MultipleRoles:   true,
		Roles:           map[string][]string{"editor": {"docs:write"}},
		RequestName:     true,
		RequestUsername: true,
		MinAge:          18,
		NativeClients:   true,
	})
	if err != nil {
		t.Fatal(err)
	}
	full, err := json.Marshal(c.Policy())
	if err != nil {
		t.Fatal(err)
	}
	const wantFull = `{"v":1,"name":"Fixture App","waitlist":true,"waitlist_mode":"app","admins":["owner@example.com"],"allowed_domains":["example.com"],"orgs":true,"default_role":"viewer","multiple_roles":true,"roles":{"editor":["docs:write"]},"request_name":true,"request_username":true,"min_age":18,"native_clients":true}`
	if string(full) != wantFull {
		t.Fatalf("full policy JSON:\n got %s\nwant %s", full, wantFull)
	}

	empty, err := json.Marshal(Policy{})
	if err != nil {
		t.Fatal(err)
	}
	if string(empty) != `{"v":1}` {
		t.Fatalf("empty policy JSON: %s", empty)
	}
}

func TestSealPolicyRoundTrip(t *testing.T) {
	fx, dk := loadPolicySealFixture(t)
	policy := Policy{Name: "Round Trip", Admins: []string{"owner@example.com"}, NativeClients: true}

	sealed, err := SealPolicy(policy, fx.Origin, fx.BouncerKEMKid, dk.EncapsulationKey())
	if err != nil {
		t.Fatal(err)
	}
	if sealed.Alg != "ML-KEM-768+A256GCM" || sealed.Kid != "kem_fixture" {
		t.Fatalf("unexpected sealed header: alg=%q kid=%q", sealed.Alg, sealed.Kid)
	}
	plaintext, err := openSealedPolicy(dk, fx.Origin, *sealed)
	if err != nil {
		t.Fatalf("opening SealPolicy output: %v", err)
	}
	const want = `{"v":1,"name":"Round Trip","admins":["owner@example.com"],"native_clients":true}`
	if string(plaintext) != want {
		t.Fatalf("plaintext:\n got %s\nwant %s", plaintext, want)
	}
	if _, err := openSealedPolicy(dk, "https://app.example.com.evil.test", *sealed); err == nil {
		t.Fatal("sealed policy opened for another origin")
	}

	// Every seal is fresh (new encapsulation and IV).
	again, err := SealPolicy(policy, fx.Origin, fx.BouncerKEMKid, dk.EncapsulationKey())
	if err != nil {
		t.Fatal(err)
	}
	if again.EK == sealed.EK || again.IV == sealed.IV {
		t.Fatal("SealPolicy reused its encapsulation or IV")
	}
}

// ---------------------------------------------------------------------------
// Origin keys and client assertions
// ---------------------------------------------------------------------------

func TestDeriveOriginKeyPair(t *testing.T) {
	// Cross-SDK FIPS 204 determinism check against @noble/post-quantum (TypeScript).
	kp, err := DeriveOriginKeyPair(OriginKey{Seed: "bqs_AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA"})
	if err != nil {
		t.Fatal(err)
	}
	const wantSHA256 = "6TNpf3o9ZxuMKURSRlIw1NQz0zev0luZ26iEF1VBqFU"
	if kp.PublicKeySHA256 != wantSHA256 {
		t.Fatalf("ML-DSA-65 public key SHA-256: got %s, want %s", kp.PublicKeySHA256, wantSHA256)
	}
	if kp.Key.Kid != "pq_6TNpf3o9ZxuM" {
		t.Fatalf("derived kid: %s", kp.Key.Kid)
	}
	if kp.Key.Seed != "bqs_AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA" {
		t.Fatalf("seed round trip: %s", kp.Key.Seed)
	}
	want := WellKnownKey{Kid: "pq_6TNpf3o9ZxuM", Alg: "ML-DSA-65", Use: "sig", PublicKey: kp.PublicKey}
	if kp.WellKnownKey != want {
		t.Fatalf("well-known key: %+v", kp.WellKnownKey)
	}
	if pub, _ := b64.DecodeString(kp.PublicKey); len(pub) != 1952 {
		t.Fatalf("public key length %d", len(pub))
	}

	gen, err := GenerateOriginKeyPair("pq_gen")
	if err != nil {
		t.Fatal(err)
	}
	if gen.Key.Kid != "pq_gen" || !strings.HasPrefix(gen.Key.Seed, PQSeedPrefix) {
		t.Fatalf("generated key: %+v", gen.Key)
	}

	_, err = DeriveOriginKeyPair(OriginKey{Seed: "bqs_tooshort"})
	mustErrCode(t, err, "invalid_config")
}

func TestSignClientAssertion(t *testing.T) {
	key := testOriginKey(t)
	now := time.Unix(1_800_000_000, 0)

	assertion, err := SignClientAssertion(key, "https://app.example.com", "https://bouncer.example.com/", now)
	if err != nil {
		t.Fatal(err)
	}
	claims := checkAssertion(t, key, assertion)
	if len(claims.Jti) != 24 {
		t.Fatalf("jti %q: want 18 random bytes", claims.Jti)
	}
	want := ClientAssertionClaims{
		Iss: "https://app.example.com",
		Sub: "https://app.example.com",
		Aud: "https://bouncer.example.com/oauth/token",
		Iat: 1_800_000_000,
		Exp: 1_800_000_060,
		Jti: claims.Jti,
	}
	if claims != want {
		t.Fatalf("assertion claims:\n got %+v\nwant %+v", claims, want)
	}

	other, err := SignClientAssertion(key, "https://app.example.com", "https://bouncer.example.com", now)
	if err != nil {
		t.Fatal(err)
	}
	if checkAssertion(t, key, other).Jti == claims.Jti {
		t.Fatal("two assertions share a jti")
	}
}

// ---------------------------------------------------------------------------
// Token requests: web apps vs native clients
// ---------------------------------------------------------------------------

func TestWebAppTokenRequestsCarryAssertion(t *testing.T) {
	const origin = "https://app.example.com"
	f := newFakeBouncer(t, origin)
	key := testOriginKey(t)
	c := f.newClient(Options{RedirectURI: origin + "/callback", OriginKey: &key})

	authURL, err := c.AuthorizationURL(AuthURLOptions{OrganizationID: "org_1", MaxAge: new(300)})
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(authURL.URL)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	wantQuery := url.Values{
		"response_type":         {"code"},
		"client_id":             {origin},
		"redirect_uri":          {origin + "/callback"},
		"scope":                 {"openid"},
		"state":                 {authURL.State},
		"code_challenge":        {authURL.CodeChallenge},
		"code_challenge_method": {"S256"},
		"organization_id":       {"org_1"},
		"max_age":               {"300"},
	}
	if q.Encode() != wantQuery.Encode() {
		t.Fatalf("authorize query:\n got %s\nwant %s", q.Encode(), wantQuery.Encode())
	}

	ctx := t.Context()
	res, err := c.ExchangeCode(ctx, ExchangeCodeParams{Code: "code_1", CodeVerifier: authURL.CodeVerifier})
	if err != nil {
		t.Fatalf("ExchangeCode: %v", err)
	}
	if res.User.Sub != "usr_1" || res.User.Role != "editor" || res.Claims.ClientAuth != "" {
		t.Fatalf("unexpected exchange result: %+v", res.User)
	}
	refreshed, err := c.RefreshWithOrg(ctx, "rt_1", "org_2")
	if err != nil {
		t.Fatalf("RefreshWithOrg: %v", err)
	}
	if refreshed.User.OrgID != "org_2" {
		t.Fatalf("refresh org: %q", refreshed.User.OrgID)
	}

	forms := f.forms()
	if len(forms) != 2 {
		t.Fatalf("expected 2 token requests, got %d", len(forms))
	}
	wantKeys := [][]string{
		{"client_assertion", "client_assertion_type", "client_id", "code", "code_verifier", "grant_type", "redirect_uri"},
		{"client_assertion", "client_assertion_type", "client_id", "grant_type", "organization_id", "refresh_token"},
	}
	for i, form := range forms {
		keys := slices.Sorted(func(yield func(string) bool) {
			for k := range form {
				if !yield(k) {
					return
				}
			}
		})
		if !slices.Equal(keys, wantKeys[i]) {
			t.Fatalf("token request %d params: got %v, want %v", i, keys, wantKeys[i])
		}
		if form.Get("client_id") != origin || form.Get("client_assertion_type") != "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" {
			t.Fatalf("token request %d client auth: %v", i, form)
		}
		claims := checkAssertion(t, key, form.Get("client_assertion"))
		if claims.Aud != f.srv.URL+"/oauth/token" || claims.Iss != origin || claims.Sub != origin ||
			claims.Iat != f.clock.Now().Unix() || claims.Exp != f.clock.Now().Unix()+60 {
			t.Fatalf("token request %d assertion claims: %+v", i, claims)
		}
	}
	if forms[0].Get("code_verifier") != authURL.CodeVerifier || forms[0].Get("redirect_uri") != origin+"/callback" {
		t.Fatalf("code exchange PKCE params: %v", forms[0])
	}
	if a, b := forms[0].Get("client_assertion"), forms[1].Get("client_assertion"); a == b {
		t.Fatal("assertion reused across token requests")
	}
}

func TestNativeClientSendsPKCEOnly(t *testing.T) {
	const origin = "https://app.example.com"
	f := newFakeBouncer(t, origin)
	f.devicePending = 1
	c := f.newClient(Options{OfflineAccess: true})
	if !c.IsNative() {
		t.Fatal("client without OriginKey must be native")
	}

	ctx := t.Context()
	var authURL *url.URL
	res, err := c.LoginCLI(ctx, func(raw string) {
		u, err := url.Parse(raw)
		if err != nil {
			t.Errorf("auth URL: %v", err)
			return
		}
		authURL = u
		cb := u.Query().Get("redirect_uri") + "?code=code_1&state=" + url.QueryEscape(u.Query().Get("state"))
		go func() {
			resp, err := http.Get(cb)
			if err != nil {
				t.Errorf("loopback callback: %v", err)
				return
			}
			resp.Body.Close()
		}()
	})
	if err != nil {
		t.Fatalf("LoginCLI: %v", err)
	}
	if res.User.Sub != "usr_1" || res.Claims.ClientAuth != "none" || res.RefreshToken != "rt_next" {
		t.Fatalf("unexpected LoginCLI result: %+v claims=%+v", res.User, res.Claims)
	}
	if authURL.Query().Get("client_id") != origin || authURL.Query().Get("scope") != "openid offline_access" {
		t.Fatalf("auth URL query: %s", authURL.RawQuery)
	}
	if !strings.HasPrefix(authURL.Query().Get("redirect_uri"), "http://127.0.0.1:") {
		t.Fatalf("redirect_uri: %s", authURL.Query().Get("redirect_uri"))
	}

	if _, err := c.Refresh(ctx, "rt_next"); err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	dev, err := c.PollDeviceLogin(ctx, "dev_1", time.Millisecond)
	if err != nil {
		t.Fatalf("PollDeviceLogin: %v", err)
	}
	if dev.User.Sub != "usr_1" {
		t.Fatalf("device sub: %s", dev.User.Sub)
	}

	forms := f.forms()
	grants := make([]string, len(forms))
	for i, form := range forms {
		grants[i] = form.Get("grant_type")
		if form.Get("client_id") != origin {
			t.Fatalf("token request %d client_id: %q", i, form.Get("client_id"))
		}
		if form.Has("client_assertion") || form.Has("client_assertion_type") {
			t.Fatalf("native token request %d carries an assertion: %v", i, form)
		}
	}
	wantGrants := []string{
		"authorization_code",
		"refresh_token",
		"urn:ietf:params:oauth:grant-type:device_code",
		"urn:ietf:params:oauth:grant-type:device_code",
	}
	if !slices.Equal(grants, wantGrants) {
		t.Fatalf("grants: got %v, want %v", grants, wantGrants)
	}
	if forms[0].Get("code_verifier") == "" || forms[0].Get("code") != "code_1" {
		t.Fatalf("native code exchange lacks PKCE: %v", forms[0])
	}

	_, err = c.AppToken(ctx)
	mustErrCode(t, err, "invalid_config")
	_, err = c.WellKnownBouncerJSON(ctx)
	mustErrCode(t, err, "invalid_config")
	rec := httptest.NewRecorder()
	c.WellKnownHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, WellKnownPath, nil))
	if rec.Code != http.StatusInternalServerError || strings.Contains(rec.Body.String(), "keys") {
		t.Fatalf("native WellKnownHandler: %d %q", rec.Code, rec.Body)
	}
	_, err = c.ListOrgs(ctx)
	mustErrCode(t, err, "invalid_config")
}

func TestDeviceFlowNeverSendsAssertion(t *testing.T) {
	const origin = "https://app.example.com"
	f := newFakeBouncer(t, origin)
	key := testOriginKey(t)
	c := f.newClient(Options{OriginKey: &key})

	if _, err := c.PollDeviceLogin(t.Context(), "dev_1", time.Millisecond); err != nil {
		t.Fatal(err)
	}
	forms := f.forms()
	if len(forms) != 1 || forms[0].Has("client_assertion") {
		t.Fatalf("device grant forms: %v", forms)
	}
}

// ---------------------------------------------------------------------------
// ID token verification
// ---------------------------------------------------------------------------

func TestExchangeCodeChecksAuthTimeAgainstMaxAge(t *testing.T) {
	const origin = "https://app.example.com"
	f := newFakeBouncer(t, origin)
	key := testOriginKey(t)
	c := f.newClient(Options{RedirectURI: origin + "/callback", OriginKey: &key})
	now := f.clock.Now().Unix()

	exchange := func(authTime int64, maxAge *int) error {
		f.mu.Lock()
		f.authTime = authTime
		f.mu.Unlock()
		_, err := c.ExchangeCode(t.Context(), ExchangeCodeParams{Code: "c", CodeVerifier: "v", MaxAge: maxAge})
		return err
	}

	// max_age 300 with 60 s clock skew: auth_time may be up to 360 s old.
	if err := exchange(now-360, new(300)); err != nil {
		t.Fatalf("auth_time at the skew boundary rejected: %v", err)
	}
	mustErrCode(t, exchange(now-361, new(300)), "auth_too_old")
	mustErrCode(t, exchange(0, new(300)), "auth_too_old")
	if err := exchange(0, nil); err != nil {
		t.Fatalf("no MaxAge must not require auth_time: %v", err)
	}
}

func TestVerifyIDTokenRejectsAccessTokens(t *testing.T) {
	const origin = "https://app.example.com"
	f := newFakeBouncer(t, origin)
	c := f.newClient(Options{})
	now := f.clock.Now().Unix()
	claims := map[string]any{"iss": f.srv.URL, "sub": "usr_1", "aud": origin, "client_id": origin, "iat": now, "exp": now + 60}

	_, err := c.VerifyIDToken(t.Context(), signTestJWT(t, f.sigKey, "sig_1", "at+jwt", claims), VerifyIDTokenOptions{})
	mustErrCode(t, err, "invalid_token")

	got, err := c.VerifyIDToken(t.Context(), signTestJWT(t, f.sigKey, "sig_1", "JWT", claims), VerifyIDTokenOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if got.Sub != "usr_1" {
		t.Fatalf("sub: %s", got.Sub)
	}

	// A kid that is not a signing key (here Bouncer's encryption key) is never used to verify.
	_, err = c.VerifyIDToken(t.Context(), signTestJWT(t, f.sigKey, "kem_1", "JWT", claims), VerifyIDTokenOptions{})
	mustErrCode(t, err, "unknown_kid")

	f.clock.Advance(121 * time.Second) // exp + 60 s skew has passed
	_, err = c.VerifyIDToken(t.Context(), signTestJWT(t, f.sigKey, "sig_1", "JWT", claims), VerifyIDTokenOptions{})
	mustErrCode(t, err, "token_expired")
}

func TestVerifyAccessToken(t *testing.T) {
	const origin = "https://app.example.com"
	f := newFakeBouncer(t, origin)
	c := f.newClient(Options{})
	now := f.clock.Now().Unix()
	at := signTestJWT(t, f.sigKey, "sig_1", "at+jwt", map[string]any{
		"iss":         f.srv.URL,
		"sub":         "agt_1",
		"aud":         origin + "/mcp",
		"client_id":   origin,
		"client_auth": "none",
		"scope":       "mcp:tools read:data",
		"iat":         now,
		"exp":         now + 3600,
		"actor_type":  "agent",
	})
	claims, err := c.VerifyAccessToken(t.Context(), at, VerifyAccessTokenOptions{Resource: origin + "/mcp", RequiredScopes: []string{"mcp:tools"}})
	if err != nil {
		t.Fatal(err)
	}
	if claims.Sub != "agt_1" || claims.ActorType != "agent" || claims.ClientAuth != "none" {
		t.Fatalf("access token claims: %+v", claims)
	}

	_, err = c.VerifyAccessToken(t.Context(), at, VerifyAccessTokenOptions{Resource: origin + "/mcp", RequiredScopes: []string{"admin"}})
	mustErrCode(t, err, "insufficient_scope")
	_, err = c.VerifyAccessToken(t.Context(), at, VerifyAccessTokenOptions{Resource: origin + "/other"})
	mustErrCode(t, err, "invalid_audience")
}

// ---------------------------------------------------------------------------
// App token and management API
// ---------------------------------------------------------------------------

func TestAppTokenIsCachedSharedAndRenewed(t *testing.T) {
	const origin = "https://app.example.com"
	f := newFakeBouncer(t, origin)
	key := testOriginKey(t)
	c := f.newClient(Options{OriginKey: &key})
	ctx := t.Context()

	// A failure is returned and not cached.
	f.tokenFailures = 1
	_, err := c.AppToken(ctx)
	mustErrCode(t, err, "invalid_client")

	// Concurrent callers share one client_credentials request.
	const callers = 16
	tokens := make([]string, callers)
	errs := make([]error, callers)
	var wg sync.WaitGroup
	for i := range callers {
		wg.Go(func() { tokens[i], errs[i] = c.AppToken(ctx) })
	}
	wg.Wait()
	for i := range callers {
		if errs[i] != nil || tokens[i] != "bapp_1" {
			t.Fatalf("caller %d: token=%q err=%v", i, tokens[i], errs[i])
		}
	}
	forms := f.forms()
	if len(forms) != 2 {
		t.Fatalf("expected 2 client_credentials requests (1 failed + 1 shared), got %d", len(forms))
	}
	for i, form := range forms {
		if form.Get("grant_type") != "client_credentials" || form.Get("client_id") != origin ||
			form.Get("client_assertion_type") != ClientAssertionType {
			t.Fatalf("client_credentials request %d: %v", i, form)
		}
		checkAssertion(t, key, form.Get("client_assertion"))
	}

	// Cached until 60 s before its 600 s expiry.
	f.clock.Advance(539 * time.Second)
	if tok, err := c.AppToken(ctx); err != nil || tok != "bapp_1" {
		t.Fatalf("at 539 s: token=%q err=%v", tok, err)
	}
	f.clock.Advance(time.Second)
	if tok, err := c.AppToken(ctx); err != nil || tok != "bapp_2" {
		t.Fatalf("at 540 s: token=%q err=%v", tok, err)
	}
	if n := len(f.forms()); n != 3 {
		t.Fatalf("expected 3 token requests, got %d", n)
	}
}

func TestManagementAPIUsesAppTokenAndRetriesOn401(t *testing.T) {
	const origin = "https://app.example.com"
	f := newFakeBouncer(t, origin)
	key := testOriginKey(t)
	c := f.newClient(Options{OriginKey: &key})

	var mu sync.Mutex
	var seen []string
	rejected := map[string]bool{"bapp_1": true}
	f.api = func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		mu.Lock()
		seen = append(seen, strings.TrimSpace(r.Method+" "+r.URL.Path+" "+auth+" "+r.Header.Get("Bouncer-Act-Sub")))
		reject := rejected[strings.TrimPrefix(auth, "Bearer ")]
		mu.Unlock()
		if reject {
			f.writeJSON(w, http.StatusUnauthorized, oauthErrorResponse{Error: "invalid_token"})
			return
		}
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decoding API body: %v", err)
		}
		if body["name"] != "Beta" || body["admin_email"] != "owner@example.com" {
			t.Errorf("API body: %v", body)
		}
		f.writeJSON(w, http.StatusCreated, map[string]any{"id": "org_beta", "name": "Beta", "membership": nil})
	}

	org, err := c.CreateOrg(t.Context(), CreateOrgParams{Name: "Beta", AdminEmail: "owner@example.com"})
	if err != nil {
		t.Fatalf("CreateOrg: %v", err)
	}
	if org.ID != "org_beta" || org.Membership != nil {
		t.Fatalf("created org: %+v", org)
	}
	wantSeen := []string{
		"POST /api/v1/orgs Bearer bapp_1",
		"POST /api/v1/orgs Bearer bapp_2",
	}
	if !slices.Equal(seen, wantSeen) {
		t.Fatalf("API requests:\n got %v\nwant %v", seen, wantSeen)
	}

	// The fresh token is cached for the next call.
	if _, err := c.CreateOrg(t.Context(), CreateOrgParams{Name: "Beta", AdminEmail: "owner@example.com"}); err != nil {
		t.Fatal(err)
	}
	if got := seen[len(seen)-1]; got != "POST /api/v1/orgs Bearer bapp_2" {
		t.Fatalf("second call: %s", got)
	}

	// Acting for a user adds Bouncer-Act-Sub, on the retry too.
	mu.Lock()
	rejected["bapp_2"] = true
	mu.Unlock()
	if _, err := c.CreateOrg(t.Context(), CreateOrgParams{Name: "Beta", AdminEmail: "owner@example.com"}, ActingUser("usr_pairwise_1")); err != nil {
		t.Fatal(err)
	}
	if got := seen[len(seen)-2:]; !slices.Equal(got, []string{
		"POST /api/v1/orgs Bearer bapp_2 usr_pairwise_1",
		"POST /api/v1/orgs Bearer bapp_3 usr_pairwise_1",
	}) {
		t.Fatalf("acting-user calls: %v", got)
	}

	// Retries exactly once: a second 401 is returned.
	mu.Lock()
	rejected["bapp_3"], rejected["bapp_4"] = true, true
	seen = nil
	mu.Unlock()
	_, err = c.CreateOrg(t.Context(), CreateOrgParams{Name: "Beta", AdminEmail: "owner@example.com"})
	mustErrCode(t, err, "invalid_token")
	var bErr *Error
	if errors.As(err, &bErr); bErr.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status: %d", bErr.StatusCode)
	}
	wantSeen = []string{
		"POST /api/v1/orgs Bearer bapp_3",
		"POST /api/v1/orgs Bearer bapp_4",
	}
	if !slices.Equal(seen, wantSeen) {
		t.Fatalf("API requests after rejection:\n got %v\nwant %v", seen, wantSeen)
	}
}

// ---------------------------------------------------------------------------
// /.well-known/bouncer.json
// ---------------------------------------------------------------------------

func TestWellKnownHandler(t *testing.T) {
	const origin = "https://app.example.com"
	f := newFakeBouncer(t, origin)
	key := testOriginKey(t)
	c := f.newClient(Options{OriginKey: &key, Name: "My App", Waitlist: true, NativeClients: true})
	h := c.WellKnownHandler()

	get := func() (*httptest.ResponseRecorder, WellKnownDocument) {
		t.Helper()
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, WellKnownPath, nil))
		var doc WellKnownDocument
		if rec.Code == http.StatusOK {
			if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
				t.Fatal(err)
			}
		}
		return rec, doc
	}

	rec, doc := get()
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	if ct, cc := rec.Header().Get("Content-Type"), rec.Header().Get("Cache-Control"); ct != "application/json" || cc != "public, max-age=300" {
		t.Fatalf("headers: Content-Type=%q Cache-Control=%q", ct, cc)
	}
	kp, err := DeriveOriginKeyPair(key)
	if err != nil {
		t.Fatal(err)
	}
	if doc.Origin != origin || len(doc.Keys) != 1 || doc.Keys[0] != kp.WellKnownKey {
		t.Fatalf("document: %+v", doc)
	}
	if doc.Policy == nil || doc.Policy.Kid != "kem_1" {
		t.Fatalf("policy: %+v", doc.Policy)
	}
	plaintext, err := openSealedPolicy(f.kem, origin, *doc.Policy)
	if err != nil {
		t.Fatalf("opening served policy: %v", err)
	}
	if string(plaintext) != `{"v":1,"name":"My App","waitlist":true,"native_clients":true}` {
		t.Fatalf("served policy plaintext: %s", plaintext)
	}

	// Reused while the JWKS encryption kid is unchanged, even after the JWKS is refetched.
	f.clock.Advance(6 * time.Minute)
	_, again := get()
	if *again.Policy != *doc.Policy {
		t.Fatal("policy re-sealed although the encryption kid did not change")
	}
	if f.jwksFetches != 2 {
		t.Fatalf("JWKS fetches: %d", f.jwksFetches)
	}

	// Re-sealed once Bouncer rotates its encryption key.
	newKEM := f.rotateKEM("kem_2")
	f.clock.Advance(6 * time.Minute)
	_, rotated := get()
	if rotated.Policy.Kid != "kem_2" {
		t.Fatalf("policy kid after rotation: %s", rotated.Policy.Kid)
	}
	if _, err := openSealedPolicy(newKEM, origin, *rotated.Policy); err != nil {
		t.Fatalf("opening re-sealed policy: %v", err)
	}

	head := httptest.NewRecorder()
	h.ServeHTTP(head, httptest.NewRequest(http.MethodHead, WellKnownPath, nil))
	if head.Code != http.StatusOK || head.Body.Len() != 0 || head.Header().Get("Cache-Control") != "public, max-age=300" {
		t.Fatalf("HEAD: %d %q %v", head.Code, head.Body, head.Header())
	}

	post := httptest.NewRecorder()
	h.ServeHTTP(post, httptest.NewRequest(http.MethodPost, WellKnownPath, nil))
	if post.Code != http.StatusMethodNotAllowed || post.Header().Get("Allow") != "GET, HEAD" {
		t.Fatalf("POST: %d %v", post.Code, post.Header())
	}
}

func TestWellKnownHandlerWithoutEncryptionKey(t *testing.T) {
	jwks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"keys":[]}`))
	}))
	t.Cleanup(jwks.Close)
	key := testOriginKey(t)
	c, err := New(Options{Origin: "https://app.example.com", Issuer: jwks.URL, OriginKey: &key})
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.WellKnownBouncerJSON(t.Context())
	mustErrCode(t, err, "jwks_failed")

	rec := httptest.NewRecorder()
	c.WellKnownHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, WellKnownPath, nil))
	if rec.Code != http.StatusInternalServerError || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("status %d Cache-Control %q", rec.Code, rec.Header().Get("Cache-Control"))
	}
}

// ---------------------------------------------------------------------------
// Configuration and logout
// ---------------------------------------------------------------------------

func TestNewValidatesOriginAndPolicy(t *testing.T) {
	for _, origin := range []string{"https://app.example.com", "http://localhost:3000", "http://127.0.0.1:8787"} {
		if _, err := New(Options{Origin: origin}); err != nil {
			t.Errorf("New(%q): %v", origin, err)
		}
	}
	for _, origin := range []string{
		"http://app.example.com",
		"https://app.example.com:8443",
		"https://app.example.com/",
		"https://app.example.com/path",
		"ftp://app.example.com",
		"app.example.com",
	} {
		_, err := New(Options{Origin: origin})
		mustErrCode(t, err, "invalid_config")
	}

	bad := []Options{
		{MinAge: 121},
		{MinAge: -1},
		{WaitlistMode: "queue"},
		{Name: strings.Repeat("x", 81)},
		{Admins: make([]string, 51)},
		{AllowedDomains: make([]string, 51)},
		{OriginKey: &OriginKey{Seed: "not-a-seed"}},
	}
	for i, opts := range bad {
		opts.Origin = "https://app.example.com"
		_, err := New(opts)
		if err == nil {
			t.Errorf("options %d accepted", i)
			continue
		}
		mustErrCode(t, err, "invalid_config")
	}
}

func TestLogoutHelpers(t *testing.T) {
	var mu sync.Mutex
	var revoked []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/oauth/revoke" {
			http.NotFound(w, r)
			return
		}
		if err := r.ParseForm(); err != nil {
			t.Errorf("parsing revoke form: %v", err)
		}
		mu.Lock()
		revoked = append(revoked, r.FormValue("token"))
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"revoked":true}`))
	}))
	t.Cleanup(srv.Close)

	client, err := New(Options{Issuer: srv.URL, Origin: "https://browsish.semistrict.com"})
	if err != nil {
		t.Fatal(err)
	}
	logoutURL, err := client.Logout(t.Context(), LogoutOptions{
		PostLogoutRedirectURI: "https://browsish.semistrict.com/signed-out",
		IDTokenHint:           "id.jwt.hint",
		State:                 "bye_go",
		RefreshToken:          "rt_go",
		AccessToken:           "at_go",
	})
	if err != nil {
		t.Fatalf("Logout: %v", err)
	}
	if !slices.Equal(revoked, []string{"rt_go", "at_go"}) {
		t.Fatalf("revoked: %v", revoked)
	}
	want := srv.URL + "/oauth/logout?" + url.Values{
		"client_id":                {"https://browsish.semistrict.com"},
		"post_logout_redirect_uri": {"https://browsish.semistrict.com/signed-out"},
		"id_token_hint":            {"id.jwt.hint"},
		"state":                    {"bye_go"},
	}.Encode()
	if logoutURL != want {
		t.Fatalf("logout URL:\n got %s\nwant %s", logoutURL, want)
	}
}

func TestUserFromClaimsAdminComesOnlyFromAppRole(t *testing.T) {
	orgCreator := UserFromClaims(&IDTokenClaims{Sub: "usr_creator", Role: "admin", Roles: []string{"admin"}, OrgID: "org_1", OrgName: "Acme", AppRole: "member"})
	if orgCreator.IsAdmin || orgCreator.AppRole != "member" || orgCreator.Role != "admin" {
		t.Fatalf("org creator = %+v, want Role admin, AppRole member, IsAdmin false", orgCreator)
	}
	appAdminInOrg := UserFromClaims(&IDTokenClaims{Sub: "usr_owner", Role: "member", OrgID: "org_1", AppRole: "admin"})
	if !appAdminInOrg.IsAdmin || appAdminInOrg.AppRole != "admin" || appAdminInOrg.Role != "member" {
		t.Fatalf("app admin in org = %+v, want Role member, AppRole admin, IsAdmin true", appAdminInOrg)
	}
	noAppRole := UserFromClaims(&IDTokenClaims{Sub: "usr_old", Role: "admin"})
	if noAppRole.IsAdmin || noAppRole.AppRole != "member" {
		t.Fatalf("token without app_role = %+v, want AppRole member, IsAdmin false", noAppRole)
	}
}

func TestActingUserRejectsBlankSubWithoutCallingBouncer(t *testing.T) {
	const origin = "https://app.example.com"
	f := newFakeBouncer(t, origin)
	key := testOriginKey(t)
	c := f.newClient(Options{OriginKey: &key})
	f.api = func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("unexpected API call %s %s", r.Method, r.URL.Path)
	}
	for _, sub := range []string{"", "   "} {
		_, err := c.ListOrgs(t.Context(), ActingUser(sub))
		var be *Error
		if !errors.As(err, &be) || be.Code != "invalid_request" || be.Description != "ActingUser needs a non-empty pairwise sub" {
			t.Fatalf("ListOrgs(ActingUser(%q)) error = %v, want invalid_request", sub, err)
		}
	}
}

func TestPolicyKeepsRolesWithoutPermissionsAsEmptyLists(t *testing.T) {
	policy, err := policyFromOptions(Options{Origin: "https://app.example.com", Roles: map[string][]string{"viewer": {}, "editor": nil}})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(policy)
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"v":1,"roles":{"editor":[],"viewer":[]}}`; string(raw) != want {
		t.Fatalf("policy JSON = %s, want %s", raw, want)
	}
}

// ---------------------------------------------------------------------------
// Access token verification (opaque tokens by introspection)
// ---------------------------------------------------------------------------

const testOpaqueToken = "bat_q2VQ8vY0m6dJrFj3s9zN1xKpLwT4uHcB7eGiOaRyS5k"

// introspectionCall is one POST /oauth/introspect the fake saw.
type introspectionCall struct{ auth, resource string }

// serveIntrospection answers introspection with body for activeFor (and testOpaqueToken), and
// {"active": false} otherwise, recording each call. rejectFirst answers the first call 401.
func (f *fakeBouncer) serveIntrospection(activeFor string, body map[string]any, rejectFirst bool) *[]introspectionCall {
	var calls []introspectionCall
	f.introspect = func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			f.t.Errorf("parsing introspection form: %v", err)
		}
		f.mu.Lock()
		calls = append(calls, introspectionCall{r.Header.Get("Authorization"), r.PostForm.Get("resource")})
		first := len(calls) == 1
		f.mu.Unlock()
		if rejectFirst && first {
			f.writeJSON(w, http.StatusUnauthorized, oauthErrorResponse{Error: "invalid_client", ErrorDescription: "app token rejected"})
			return
		}
		if r.PostForm.Get("token") != testOpaqueToken || r.PostForm.Get("resource") != activeFor {
			f.writeJSON(w, http.StatusOK, map[string]any{"active": false})
			return
		}
		f.writeJSON(w, http.StatusOK, body)
	}
	return &calls
}

func (f *fakeBouncer) introspectionBody(overrides map[string]any) map[string]any {
	now := f.clock.Now().Unix()
	body := map[string]any{
		"active": true, "token_type": "Bearer", "iss": f.srv.URL, "sub": "usr_1",
		"aud": f.origin + "/mcp", "client_id": "dcr_1", "scope": "openid mcp:read",
		"iat": now, "exp": now + 3600, "actor_type": "user", "app_role": "member", "role": "admin",
		"roles": []string{"admin"}, "permissions": []string{"mcp:read"}, "org_id": "org_12345678",
	}
	for k, v := range overrides {
		body[k] = v
	}
	return body
}

func TestVerifyAccessTokenIntrospectsOpaqueTokensWithTheAppToken(t *testing.T) {
	const origin = "https://app.example"
	f := newFakeBouncer(t, origin)
	key := testOriginKey(t)
	c := f.newClient(Options{OriginKey: &key})
	calls := f.serveIntrospection(origin+"/mcp", f.introspectionBody(nil), false)

	claims, err := c.VerifyAccessToken(t.Context(), testOpaqueToken, VerifyAccessTokenOptions{
		Audience:       []string{origin},
		Resource:       origin + "/mcp",
		RequiredScopes: []string{"mcp:read"},
	})
	if err != nil {
		t.Fatalf("VerifyAccessToken(opaque) failed: %v", err)
	}
	if claims.Sub != "usr_1" || claims.OrgID != "org_12345678" || claims.ActorType != "user" || claims.AppRole != "member" {
		t.Fatalf("unexpected claims: %+v", claims)
	}
	want := []introspectionCall{{"Bearer bapp_1", origin}, {"Bearer bapp_1", origin + "/mcp"}}
	if !slices.Equal(*calls, want) {
		t.Fatalf("introspection calls = %v, want one per audience until active: %v", *calls, want)
	}

	_, err = c.VerifyAccessToken(t.Context(), testOpaqueToken, VerifyAccessTokenOptions{
		Resource:       origin + "/mcp",
		RequiredScopes: []string{"mcp:write"},
	})
	mustErrCode(t, err, "insufficient_scope")

	_, err = c.VerifyAccessToken(t.Context(), testOpaqueToken, VerifyAccessTokenOptions{Resource: origin + "/other"})
	var inactive *Error
	if !errors.As(err, &inactive) || inactive.Code != "invalid_token" || inactive.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected invalid_token (401) for another resource, got %v", err)
	}

	res, err := c.Introspect(t.Context(), "bat_unknown", origin+"/mcp")
	if err != nil {
		t.Fatal(err)
	}
	if res.Active || res.Sub != "" {
		t.Fatalf("expected an empty inactive result, got %+v", res)
	}
}

func TestIntrospectRetriesOnceWithAFreshAppToken(t *testing.T) {
	const origin = "https://app.example"
	f := newFakeBouncer(t, origin)
	key := testOriginKey(t)
	c := f.newClient(Options{OriginKey: &key})
	calls := f.serveIntrospection(origin+"/mcp", f.introspectionBody(nil), true)

	if _, err := c.VerifyAccessToken(t.Context(), testOpaqueToken, VerifyAccessTokenOptions{Resource: origin + "/mcp"}); err != nil {
		t.Fatalf("VerifyAccessToken failed: %v", err)
	}
	want := []introspectionCall{{"Bearer bapp_1", origin + "/mcp"}, {"Bearer bapp_2", origin + "/mcp"}}
	if !slices.Equal(*calls, want) {
		t.Fatalf("introspection calls = %v, want %v", *calls, want)
	}
}

func TestIntrospectedClaimsPassTheJWTClaimChecks(t *testing.T) {
	const origin = "https://app.example"
	f := newFakeBouncer(t, origin)
	key := testOriginKey(t)
	c := f.newClient(Options{OriginKey: &key})
	now := f.clock.Now().Unix()
	for _, tc := range []struct {
		name      string
		overrides map[string]any
		code      string
	}{
		{"wrong issuer", map[string]any{"iss": "https://evil.test"}, "invalid_issuer"},
		{"wrong audience", map[string]any{"aud": "https://other.example/mcp"}, "invalid_audience"},
		{"expired", map[string]any{"exp": now - 600}, "token_expired"},
		{"no sub", map[string]any{"sub": ""}, "invalid_token"},
	} {
		f.serveIntrospection(origin+"/mcp", f.introspectionBody(tc.overrides), false)
		_, err := c.VerifyAccessToken(t.Context(), testOpaqueToken, VerifyAccessTokenOptions{Resource: origin + "/mcp"})
		var bErr *Error
		if !errors.As(err, &bErr) || bErr.Code != tc.code {
			t.Errorf("%s: expected %s, got %v", tc.name, tc.code, err)
		}
	}
}

func TestVerifyOpaqueAccessTokenNeedsTheOriginKey(t *testing.T) {
	f := newFakeBouncer(t, "https://app.example")
	c := f.newClient(Options{})
	_, err := c.VerifyAccessToken(t.Context(), testOpaqueToken, VerifyAccessTokenOptions{Resource: "https://app.example/mcp"})
	mustErrCode(t, err, "invalid_config")
}

func TestPolicyCarriesAccessTokenFormatOnlyWhenItOptsOut(t *testing.T) {
	for format, want := range map[string]string{
		"":       `{"v":1}`,
		"opaque": `{"v":1}`,
		"jwt":    `{"v":1,"access_token_format":"jwt"}`,
	} {
		policy, err := policyFromOptions(Options{Origin: "https://app.example.com", AccessTokenFormat: format})
		if err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(policy)
		if err != nil {
			t.Fatal(err)
		}
		if string(raw) != want {
			t.Errorf("AccessTokenFormat %q: policy JSON = %s, want %s", format, raw, want)
		}
	}
	_, err := policyFromOptions(Options{Origin: "https://app.example.com", AccessTokenFormat: "paseto"})
	mustErrCode(t, err, "invalid_config")
}
