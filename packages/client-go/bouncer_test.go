package bouncer

import (
	"context"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func signTestJWT(t *testing.T, priv *mldsa.PrivateKey, kid string, claims map[string]any) string {
	return signTestJWTWithTyp(t, priv, kid, "JWT", claims)
}

func signTestJWTWithTyp(t *testing.T, priv *mldsa.PrivateKey, kid, typ string, claims map[string]any) string {
	t.Helper()
	hBytes, _ := json.Marshal(map[string]string{"alg": PQAlg, "typ": typ, "kid": kid})
	pBytes, _ := json.Marshal(claims)
	h := base64.RawURLEncoding.EncodeToString(hBytes)
	p := base64.RawURLEncoding.EncodeToString(pBytes)
	sig, err := priv.Sign(nil, []byte(h+"."+p), nil)
	if err != nil {
		t.Fatal(err)
	}
	return h + "." + p + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func pubJWK(priv *mldsa.PrivateKey, kid string) jwkKey {
	return jwkKey{
		Kty: "AKP",
		Alg: PQAlg,
		Use: "sig",
		Kid: kid,
		Pub: base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes()),
	}
}

func TestComputePolicyAndAdminHashes(t *testing.T) {
	p1 := ComputePolicy("https://app.example.com", true, []string{"bob@example.com", "Alice@Example.com "})
	p2 := ComputePolicy("https://app.example.com", true, []string{"alice@example.com", "bob@example.com"})
	if p1.PolicyHash != p2.PolicyHash {
		t.Fatalf("expected identical policy hashes, got %s vs %s", p1.PolicyHash, p2.PolicyHash)
	}
	if strings.Contains(p1.CanonicalJSON, "alice@example.com") {
		t.Fatalf("plaintext admin email leaked into canonical JSON")
	}
	if len(p1.Policy.AdminHashes) != 2 {
		t.Fatalf("expected 2 unique admin hashes, got %d", len(p1.Policy.AdminHashes))
	}
}

func TestExchangeRefreshDeviceAndPolicyMismatch(t *testing.T) {
	priv, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	const origin = "http://127.0.0.1"
	const kid = "k1"
	goodPolicy := ComputePolicy(origin, true, []string{"alice@example.com"})
	badPolicy := ComputePolicy(origin, false, nil)

	var srvURL string
	devicePolls := 0

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/oauth/config":
			_ = json.NewEncoder(w).Encode(map[string]any{"config_id": "cfg_go_good", "created": false})
		case "/.well-known/jwks.json":
			_ = json.NewEncoder(w).Encode(jwksDoc{Keys: []jwkKey{pubJWK(priv, kid)}})
		case "/oauth/device_authorization":
			_ = json.NewEncoder(w).Encode(DeviceAuth{
				DeviceCode:              "dev_1",
				UserCode:                "ABCD-2345",
				VerificationURI:         srvURL + "/device",
				VerificationURIComplete: srvURL + "/device?code=ABCD-2345",
				ExpiresIn:               600,
				Interval:                1,
			})
		case "/oauth/token":
			_ = r.ParseForm()
			grant := r.FormValue("grant_type")
			code := r.FormValue("code")
			if grant == "urn:ietf:params:oauth:grant-type:device_code" {
				devicePolls++
				if devicePolls == 1 {
					w.WriteHeader(http.StatusBadRequest)
					_ = json.NewEncoder(w).Encode(oauthErrorResponse{
						Error:            "authorization_pending",
						ErrorDescription: "waiting",
					})
					return
				}
			}
			cfgID := "cfg_go_good"
			if code == "tampered" {
				cfgID = "cfg_go_bad"
			}
			now := time.Now().Unix()
			idTok := signTestJWT(t, priv, kid, map[string]any{
				"iss":         srvURL,
				"sub":         "usr_go_123",
				"aud":         origin,
				"iat":         now,
				"exp":         now + 3600,
				"role":        "admin",
				"config_id":   cfgID,
				"policy_hash": goodPolicy.PolicyHash,
			})
			_ = json.NewEncoder(w).Encode(tokenResponse{
				AccessToken:  "at_go",
				TokenType:    "Bearer",
				ExpiresIn:    3600,
				Scope:        "openid offline_access",
				IDToken:      idTok,
				RefreshToken: "rt_go_next",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	srvURL = srv.URL

	client, err := New(Options{
		Issuer:        srvURL,
		Origin:        origin,
		Waitlist:      true,
		Admins:        []string{"alice@example.com"},
		OfflineAccess: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Test LoginCLI loopback callback end-to-end
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cliAuth, err := client.LoginCLI(ctx, func(authURL string) {
		u, err := url.Parse(authURL)
		if err != nil {
			t.Errorf("invalid auth URL: %v", err)
			return
		}
		cb := u.Query().Get("redirect_uri") + "?code=good_code&state=" + url.QueryEscape(u.Query().Get("state"))
		go func() {
			resp, err := http.Get(cb)
			if err == nil {
				_ = resp.Body.Close()
			}
		}()
	})
	if err != nil {
		t.Fatalf("LoginCLI failed: %v", err)
	}
	if cliAuth.User.Sub != "usr_go_123" || !cliAuth.User.IsAdmin || cliAuth.RefreshToken != "rt_go_next" {
		t.Fatalf("unexpected CLI auth result: %+v", cliAuth)
	}

	// Test Refresh
	refreshed, err := client.Refresh(ctx, cliAuth.RefreshToken)
	if err != nil {
		t.Fatalf("Refresh failed: %v", err)
	}
	if refreshed.User.Sub != "usr_go_123" {
		t.Fatalf("unexpected refreshed sub: %s", refreshed.User.Sub)
	}

	// Test Device flow polling
	devAuth, err := client.PollDeviceLogin(ctx, "dev_1", 10*time.Millisecond)
	if err != nil {
		t.Fatalf("PollDeviceLogin failed: %v", err)
	}
	if devicePolls != 2 || devAuth.User.Sub != "usr_go_123" {
		t.Fatalf("unexpected device flow result: polls=%d sub=%s", devicePolls, devAuth.User.Sub)
	}

	// Test config tampering rejection
	_, err = client.ExchangeCode(ctx, "tampered", "verifier", "http://127.0.0.1:9999/cb")
	var bErr *Error
	if !errors.As(err, &bErr) || bErr.Code != "config_mismatch" {
		t.Fatalf("expected config_mismatch error, got %v", err)
	}
	_ = badPolicy
}

func TestOrgsPolicyParityAndAPI(t *testing.T) {
	legacy := ComputePolicy("https://app.example.com", false, nil)
	if legacy.CanonicalJSON != `{"v":1,"waitlist":false,"admin_hashes":[]}` {
		t.Fatalf("unexpected legacy canonical JSON: %s", legacy.CanonicalJSON)
	}

	rbac := ComputePolicyWithOptions(PolicyOptions{
		Origin:        "https://app.example.com",
		Orgs:          true,
		DefaultRole:   "Viewer",
		MultipleRoles: true,
		Roles: map[string][]string{
			"Editor": {"posts:write", "posts:read", "posts:read"},
			"viewer": {"posts:read"},
		},
	})
	want := `{"v":1,"waitlist":false,"admin_hashes":[],"orgs":true,"default_role":"viewer","multiple_roles":true,"roles":{"editor":["posts:read","posts:write"],"viewer":["posts:read"]}}`
	if rbac.CanonicalJSON != want {
		t.Fatalf("canonical JSON mismatch:\n got: %s\nwant: %s", rbac.CanonicalJSON, want)
	}

	priv, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	const origin = "https://app.example.com"
	const kid = "k1"
	var srvURL string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/oauth/config":
			_ = json.NewEncoder(w).Encode(map[string]any{"config_id": "cfg_org_1", "created": false})
		case "/.well-known/jwks.json":
			_ = json.NewEncoder(w).Encode(jwksDoc{Keys: []jwkKey{pubJWK(priv, kid)}})
		case "/oauth/token":
			_ = r.ParseForm()
			orgID := r.FormValue("organization_id")
			now := time.Now().Unix()
			idTok := signTestJWT(t, priv, kid, map[string]any{
				"iss":         srvURL,
				"sub":         "usr_org_1",
				"aud":         origin,
				"iat":         now,
				"exp":         now + 3600,
				"role":        "editor",
				"roles":       []string{"editor", "org-billing"},
				"permissions": []string{"billing:read", "posts:read", "posts:write"},
				"org_id":      orgID,
				"org_name":    "Beta",
				"config_id":   "cfg_org_1",
				"policy_hash": rbac.PolicyHash,
			})
			_ = json.NewEncoder(w).Encode(tokenResponse{
				AccessToken:  "at_org",
				TokenType:    "Bearer",
				ExpiresIn:    3600,
				Scope:        "openid offline_access",
				IDToken:      idTok,
				RefreshToken: "rt_next",
			})
		case "/api/v1/orgs":
			if r.Header.Get("Authorization") != "Bearer at_org" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"object":            "organization",
				"id":                "org_beta",
				"name":              "Beta",
				"slug":              "beta",
				"domains":           []string{"beta.test"},
				"auto_join_domains": true,
				"metadata":          map[string]any{},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	srvURL = srv.URL

	client, err := New(Options{
		Issuer:        srvURL,
		Origin:        origin,
		RedirectURI:   origin + "/cb",
		Orgs:          true,
		DefaultRole:   "viewer",
		MultipleRoles: true,
		Roles: map[string][]string{
			"editor": {"posts:read", "posts:write"},
			"viewer": {"posts:read"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	authURL, err := client.AuthorizationURL(AuthURLOptions{OrganizationID: "org_beta"})
	if err != nil {
		t.Fatal(err)
	}
	parsed, _ := url.Parse(authURL.URL)
	if parsed.Query().Get("organization_id") != "org_beta" {
		t.Fatalf("expected organization_id in auth URL, got %s", authURL.URL)
	}

	res, err := client.RefreshWithOrg(context.Background(), "rt_1", "org_beta")
	if err != nil {
		t.Fatalf("RefreshWithOrg failed: %v", err)
	}
	if res.User.OrgID != "org_beta" || res.User.OrgName != "Beta" || len(res.User.Permissions) != 3 {
		t.Fatalf("unexpected org user claims: %+v", res.User)
	}

	created, err := client.CreateOrg(context.Background(), res.AccessToken, CreateOrgParams{
		Name:            "Beta",
		Domains:         []string{"beta.test"},
		AutoJoinDomains: true,
	})
	if err != nil {
		t.Fatalf("CreateOrg failed: %v", err)
	}
	if created.ID != "org_beta" {
		t.Fatalf("unexpected created org: %+v", created)
	}

	// Verify allowedDomains hashing and waitlistMode canonicalization
	domPol := ComputePolicyWithOptions(PolicyOptions{
		Origin:         "https://app.example.com",
		Waitlist:       true,
		AllowedDomains: []string{"@Acme.com", "acme.com"},
		WaitlistMode:   "app",
	})
	if strings.Contains(domPol.CanonicalJSON, "acme.com") {
		t.Fatalf("plaintext domain leaked into canonical JSON: %s", domPol.CanonicalJSON)
	}
	if len(domPol.Policy.AllowedDomainHashes) != 1 || domPol.Policy.WaitlistMode != "app" {
		t.Fatalf("unexpected allowed domain policy: %+v", domPol.Policy)
	}

	// Adding or removing admins must NOT change PolicyHash
	pOne := ComputePolicy("https://app.example.com", true, []string{"alice@acme.com"})
	pTwo := ComputePolicy("https://app.example.com", true, []string{"alice@acme.com", "bob@acme.com"})
	if pOne.PolicyHash != pTwo.PolicyHash {
		t.Fatalf("expected PolicyHash to stay stable when admins change: %s vs %s", pOne.PolicyHash, pTwo.PolicyHash)
	}
}

func TestLogoutHelpers(t *testing.T) {
	var revoked []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/oauth/revoke" {
			_ = r.ParseForm()
			revoked = append(revoked, r.FormValue("token"))
			_ = json.NewEncoder(w).Encode(map[string]any{"revoked": true})
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	client, err := New(Options{
		Issuer: srv.URL,
		Origin: "https://browsish.semistrict.com",
	})
	if err != nil {
		t.Fatal(err)
	}

	logoutURL, err := client.Logout(context.Background(), LogoutOptions{
		PostLogoutRedirectURI: "https://browsish.semistrict.com/signed-out",
		IDTokenHint:           "id.jwt.hint",
		State:                 "bye_go",
		RefreshToken:          "rt_go",
		AccessToken:           "at_go",
	})
	if err != nil {
		t.Fatalf("Logout failed: %v", err)
	}
	if len(revoked) != 2 || revoked[0] != "rt_go" || revoked[1] != "at_go" {
		t.Fatalf("expected both tokens revoked, got %v", revoked)
	}
	u, err := url.Parse(logoutURL)
	if err != nil {
		t.Fatal(err)
	}
	if u.Path != "/oauth/logout" ||
		u.Query().Get("client_id") != "https://browsish.semistrict.com" ||
		u.Query().Get("post_logout_redirect_uri") != "https://browsish.semistrict.com/signed-out" ||
		u.Query().Get("id_token_hint") != "id.jwt.hint" ||
		u.Query().Get("state") != "bye_go" {
		t.Fatalf("unexpected logout URL: %s", logoutURL)
	}
}

func TestPostQuantumOriginAuthAndAccessToken(t *testing.T) {
	// Cross-SDK FIPS 204 determinism check against @noble/post-quantum (TypeScript)
	vec, err := DeriveOriginKeyPair("bqs_AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA", "vec_1")
	if err != nil {
		t.Fatalf("DeriveOriginKeyPair failed: %v", err)
	}
	const wantSHA256 = "6TNpf3o9ZxuMKURSRlIw1NQz0zev0luZ26iEF1VBqFU"
	if vec.PublicKeySHA256 != wantSHA256 {
		t.Fatalf("FIPS 204 ML-DSA-65 public key mismatch with TS SDK: got %s, want %s", vec.PublicKeySHA256, wantSHA256)
	}

	kp, err := GenerateOriginKeyPair("pq_go_1")
	if err != nil {
		t.Fatalf("GenerateOriginKeyPair failed: %v", err)
	}
	if kp.Alg != PQAlg || !strings.HasPrefix(kp.Seed, PQSeedPrefix) {
		t.Fatalf("unexpected keypair: %+v", kp)
	}

	priv, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	const origin = "https://go-app.example.com"
	var sawPQAuth bool
	var srvURL string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/jwks.json":
			_ = json.NewEncoder(w).Encode(jwksDoc{Keys: []jwkKey{pubJWK(priv, "k1")}})
		case "/oauth/config":
			// This client's own config: same-origin tokens must carry it.
			_, _ = w.Write([]byte(`{"config_id":"cfg_own"}`))
		case "/api/v1/origin/verify":
			if strings.HasPrefix(r.Header.Get("Authorization"), PQAuthScheme+" ") {
				sawPQAuth = true
			}
			_ = json.NewEncoder(w).Encode(OriginVerificationResult{
				Verified:           true,
				Origin:             origin,
				AppID:              "app_go_1",
				Algorithm:          PQAlg,
				VerificationMethod: "well-known-bouncer",
				SourceURL:          origin + "/.well-known/bouncer.json",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	srvURL = srv.URL

	client, err := New(Options{
		Issuer: srvURL,
		Origin: origin,
		Orgs:   true,
		OriginKey: &OriginKeyConfig{
			Kid:              kp.Kid,
			Seed:             kp.Seed,
			RequirePQAppAuth: true,
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	wk, err := client.WellKnownBouncerJSON()
	if err != nil {
		t.Fatalf("WellKnownBouncerJSON failed: %v", err)
	}
	if wk["require_pq_app_auth"] != true || wk["orgs"] != true {
		t.Fatalf("unexpected well-known doc: %+v", wk)
	}

	ver, err := client.VerifyOrigin(context.Background())
	if err != nil {
		t.Fatalf("VerifyOrigin failed: %v", err)
	}
	if !sawPQAuth || !ver.Verified || ver.Algorithm != PQAlg {
		t.Fatalf("unexpected verify origin result: sawPQ=%v res=%+v", sawPQAuth, ver)
	}

	now := time.Now().Unix()
	at := signTestJWTWithTyp(t, priv, "k1", "at+jwt", map[string]any{
		"iss":        srvURL,
		"sub":        "agt_go_1",
		"aud":        origin + "/mcp",
		"client_id":  "bnc_cli_1",
		"scope":      "mcp:tools read:data",
		"iat":        now,
		"exp":        now + 3600,
		"actor_type": "agent",
	})
	claims, err := client.VerifyAccessToken(context.Background(), at, VerifyAccessTokenOptions{
		Resource:       origin + "/mcp",
		RequiredScopes: []string{"mcp:tools"},
	})
	if err != nil {
		t.Fatalf("VerifyAccessToken failed: %v", err)
	}
	if claims.Sub != "agt_go_1" || claims.ActorType != "agent" {
		t.Fatalf("unexpected access token claims: %+v", claims)
	}

	// A user token issued under someone else's config for this origin must not bind to ours.
	ownAdminHashes := []string{HashAdminEmail(origin, "owner@acme.com")}
	forged := signTestJWTWithTyp(t, priv, "k1", "at+jwt", map[string]any{
		"iss":         srvURL,
		"sub":         "usr_mallory",
		"aud":         origin + "/mcp",
		"client_id":   origin,
		"scope":       "openid",
		"iat":         now,
		"exp":         now + 3600,
		"actor_type":  "user",
		"role":        "admin",
		"policy_hash": "ph_forged",
		"config_id":   "cfg_forged",
		"admin_hash":  HashAdminEmail(origin, "mallory@evil.test"),
	})
	_, err = client.VerifyAccessToken(context.Background(), forged, VerifyAccessTokenOptions{
		Resource:         origin + "/mcp",
		ExpectedConfigID: "cfg_own",
	})
	var bErr *Error
	if !errors.As(err, &bErr) || bErr.Code != "config_mismatch" {
		t.Fatalf("expected config_mismatch, got %v", err)
	}
	_, err = client.VerifyAccessToken(context.Background(), forged, VerifyAccessTokenOptions{
		Resource:            origin + "/mcp",
		ExpectedAdminHashes: ownAdminHashes,
	})
	if !errors.As(err, &bErr) || bErr.Code != "policy_mismatch" {
		t.Fatalf("expected policy_mismatch, got %v", err)
	}

	owner := signTestJWTWithTyp(t, priv, "k1", "at+jwt", map[string]any{
		"iss":         srvURL,
		"sub":         "usr_owner",
		"aud":         origin + "/mcp",
		"client_id":   origin,
		"scope":       "openid",
		"iat":         now,
		"exp":         now + 3600,
		"actor_type":  "user",
		"role":        "admin",
		"policy_hash": "ph_own",
		"config_id":   "cfg_own",
		"admin_hash":  ownAdminHashes[0],
	})
	ownerClaims, err := client.VerifyAccessToken(context.Background(), owner, VerifyAccessTokenOptions{
		Resource:            origin + "/mcp",
		ExpectedConfigID:    "cfg_own",
		ExpectedAdminHashes: ownAdminHashes,
	})
	if err != nil {
		t.Fatalf("VerifyAccessToken(owner) failed: %v", err)
	}
	if ownerClaims.ConfigID != "cfg_own" || ownerClaims.PolicyHash != "ph_own" || ownerClaims.AdminHash != ownAdminHashes[0] {
		t.Fatalf("unexpected owner claims: %+v", ownerClaims)
	}
}

func TestOpaqueAccessTokenIntrospection(t *testing.T) {
	const opaque = "bat_q2VQ8vY0m6dJrFj3s9zN1xKpLwT4uHcB7eGiOaRyS5k"
	var srvURL string
	var resources []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/oauth/introspect" || r.Method != http.MethodPost {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			http.NotFound(w, r)
			return
		}
		if err := r.ParseForm(); err != nil {
			t.Fatal(err)
		}
		resource := r.PostForm.Get("resource")
		resources = append(resources, resource)
		w.Header().Set("Content-Type", "application/json")
		if r.PostForm.Get("token") != opaque || resource != "https://app.example/mcp" {
			_, _ = w.Write([]byte(`{"active":false}`))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"active": true, "token_type": "Bearer", "iss": srvURL, "sub": "usr_1",
			"aud": "https://app.example/mcp", "client_id": "dcr_1", "scope": "openid mcp:read",
			"iat": time.Now().Unix(), "exp": time.Now().Unix() + 3600, "actor_type": "user", "role": "admin",
			"roles": []string{"admin"}, "permissions": []string{"mcp:read"}, "org_id": "org_12345678",
		})
	}))
	defer srv.Close()
	srvURL = srv.URL

	client, err := New(Options{Issuer: srv.URL, Origin: "https://app.example"})
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()

	claims, err := client.VerifyAccessToken(ctx, opaque, VerifyAccessTokenOptions{
		Audience:       []string{"https://app.example"},
		Resource:       "https://app.example/mcp",
		RequiredScopes: []string{"mcp:read"},
	})
	if err != nil {
		t.Fatalf("VerifyAccessToken(opaque) failed: %v", err)
	}
	if claims.Sub != "usr_1" || claims.OrgID != "org_12345678" || claims.ActorType != "user" {
		t.Fatalf("unexpected claims: %+v", claims)
	}
	if strings.Join(resources, ",") != "https://app.example,https://app.example/mcp" {
		t.Fatalf("expected one introspection per audience until active, got %v", resources)
	}

	_, err = client.VerifyAccessToken(ctx, opaque, VerifyAccessTokenOptions{
		Resource:       "https://app.example/mcp",
		RequiredScopes: []string{"mcp:write"},
	})
	var scopeErr *Error
	if !errors.As(err, &scopeErr) || scopeErr.Code != "insufficient_scope" {
		t.Fatalf("expected insufficient_scope, got %v", err)
	}

	_, err = client.VerifyAccessToken(ctx, opaque, VerifyAccessTokenOptions{Resource: "https://other.example/mcp"})
	var inactiveErr *Error
	if !errors.As(err, &inactiveErr) || inactiveErr.Code != "invalid_token" || inactiveErr.StatusCode != 401 {
		t.Fatalf("expected invalid_token for a foreign resource, got %v", err)
	}

	if strings.Count(opaque, ".") != 0 {
		t.Fatal("opaque test token must not look like a JWT")
	}

	res, err := client.Introspect(ctx, "bat_unknown", "https://app.example/mcp")
	if err != nil {
		t.Fatal(err)
	}
	if res.Active || res.Sub != "" {
		t.Fatalf("expected an empty inactive result, got %+v", res)
	}
}

func TestOpaqueAccessTokenClaimChecksAndConfigBinding(t *testing.T) {
	const opaque = "bat_q2VQ8vY0m6dJrFj3s9zN1xKpLwT4uHcB7eGiOaRyS5k"
	const origin = "https://app.example"
	var srvURL string
	var body map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/oauth/config":
			_, _ = w.Write([]byte(`{"config_id":"cfg_own_12345678"}`))
		case "/oauth/introspect":
			_ = json.NewEncoder(w).Encode(body)
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	srvURL = srv.URL

	client, err := New(Options{Issuer: srv.URL, Origin: origin})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	base := func(overrides map[string]any) map[string]any {
		out := map[string]any{
			"active": true, "iss": srvURL, "sub": "usr_1", "aud": origin, "client_id": origin,
			"scope": "openid", "iat": now, "exp": now + 3600, "config_id": "cfg_own_12345678",
		}
		for k, v := range overrides {
			out[k] = v
		}
		return out
	}

	body = base(nil)
	if _, err := client.VerifyAccessToken(t.Context(), opaque, VerifyAccessTokenOptions{Resource: origin}); err != nil {
		t.Fatalf("own-config token rejected: %v", err)
	}

	cases := []struct {
		name string
		body map[string]any
		code string
	}{
		{"foreign config_id", base(map[string]any{"config_id": "cfg_attacker_123"}), "config_mismatch"},
		{"missing config_id", base(map[string]any{"config_id": nil}), "config_mismatch"},
		{"wrong issuer", base(map[string]any{"iss": "https://evil.test"}), "invalid_issuer"},
		{"wrong audience", base(map[string]any{"aud": "https://other.example"}), "invalid_audience"},
		{"expired", base(map[string]any{"exp": now - 600}), "token_expired"},
	}
	for _, tc := range cases {
		body = tc.body
		_, err := client.VerifyAccessToken(t.Context(), opaque, VerifyAccessTokenOptions{Resource: origin})
		var bErr *Error
		if !errors.As(err, &bErr) || bErr.Code != tc.code {
			t.Errorf("%s: expected %s, got %v", tc.name, tc.code, err)
		}
	}

	// The binding follows the token, not how this client spelled its origin
	upper, err := New(Options{Issuer: srv.URL, Origin: "https://APP.example:443"})
	if err != nil {
		t.Fatal(err)
	}
	body = base(map[string]any{"config_id": "cfg_attacker_123"})
	if _, err := upper.VerifyAccessToken(t.Context(), opaque, VerifyAccessTokenOptions{Resource: origin}); err == nil {
		t.Fatal("foreign config_id accepted by a client configured with a non-canonical origin")
	}

	// Agent tokens (another client_id) need no config binding
	body = base(map[string]any{"client_id": "cli_agent", "config_id": nil})
	if _, err := client.VerifyAccessToken(t.Context(), opaque, VerifyAccessTokenOptions{Resource: origin}); err != nil {
		t.Fatalf("agent token rejected: %v", err)
	}

	// The caller's binding options apply to introspected claims, not only to JWTs
	body = base(map[string]any{"client_id": "cli_agent", "admin_hash": "someone-else"})
	for _, tc := range []struct {
		name string
		opts VerifyAccessTokenOptions
		code string
	}{
		{"ExpectedConfigID", VerifyAccessTokenOptions{Resource: origin, ExpectedConfigID: "cfg_other_1234"}, "config_mismatch"},
		{"ExpectedAdminHashes", VerifyAccessTokenOptions{Resource: origin, ExpectedAdminHashes: []string{"not-this-admin"}}, "policy_mismatch"},
	} {
		_, err := client.VerifyAccessToken(t.Context(), opaque, tc.opts)
		var bErr *Error
		if !errors.As(err, &bErr) || bErr.Code != tc.code {
			t.Errorf("%s: expected %s, got %v", tc.name, tc.code, err)
		}
	}
}
