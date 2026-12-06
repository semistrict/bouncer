// Package bouncer is the Go SDK for Bouncer. It implements the app protocol in
// docs/app-protocol.md: an app is its https origin, publishes /.well-known/bouncer.json
// (its ML-DSA-65 public keys and its policy sealed to Bouncer), and authenticates token
// requests with RFC 7523 client assertions.
package bouncer

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	DefaultIssuer = "https://bouncer.semistrict.com"
	PQAlg         = "ML-DSA-65"

	// clockSkew is the leeway applied to every time-based token check (exp, iat, auth_time).
	clockSkew = 60 * time.Second

	maxPolicyNameLen       = 80
	maxPolicyAdmins        = 50
	maxPolicyAllowedDomain = 50
)

type Error struct {
	Code        string
	Description string
	StatusCode  int
}

func (e *Error) Error() string {
	if e.Description != "" {
		return fmt.Sprintf("bouncer (%s): %s", e.Code, e.Description)
	}
	return fmt.Sprintf("bouncer (%s)", e.Code)
}

// Options configures a Client.
//
// With OriginKey set the client is the web app for Origin: a confidential client that serves
// /.well-known/bouncer.json (WellKnownHandler), signs a client assertion on every token request
// and can call the management API. Without OriginKey it is a native public client of Origin
// (CLI, desktop app): loopback or device login only, PKCE without an assertion, and only when
// the web app's policy sets NativeClients.
type Options struct {
	// Origin is the app's https origin (https://<host>, port 443) and its OAuth client_id.
	// http://localhost[:port] and http://127.0.0.1[:port] are accepted for Bouncer's dev mode.
	Origin      string
	RedirectURI string
	// Issuer defaults to DefaultIssuer.
	Issuer        string
	HTTPClient    *http.Client
	JWKSCacheTTL  time.Duration
	OfflineAccess bool
	// OriginKey is the web app's signing key. Leave nil in native clients.
	OriginKey *OriginKey

	// Policy, published sealed in bouncer.json. Only the web app's policy takes effect; it is
	// ignored in native clients.

	// Name is shown on Bouncer's sign-in screens (at most 80 characters). Defaults to the hostname.
	Name     string
	Waitlist bool
	// WaitlistMode: "bouncer" (default, Bouncer shows its waitlist page) or "app" (the user returns
	// to the app with waitlisted: true).
	WaitlistMode    string
	Admins          []string
	AllowedDomains  []string
	Orgs            bool
	DefaultRole     string
	MultipleRoles   bool
	Roles           map[string][]string
	RequestName     bool
	RequestUsername bool
	// MinAge (1–120) makes Bouncer verify the user's age privately; 0 disables it.
	MinAge int
	// NativeClients allows public native clients (loopback and device login) for this origin.
	NativeClients bool
	// AccessTokenFormat is the format of access tokens minted for this origin's RFC 8707
	// resources and its agents: "opaque" (default; VerifyAccessToken introspects them with the
	// app token) or "jwt" (ML-DSA-65 at+jwt, verified offline).
	AccessTokenFormat string
}

type User struct {
	Sub string `json:"sub"`
	// AppRole is the user's role in the app itself ("admin" or "member"), independent of OrgID.
	AppRole        string   `json:"app_role"`
	Role           string   `json:"role"`
	Roles          []string `json:"roles"`
	Permissions    []string `json:"permissions"`
	IsAdmin        bool     `json:"is_admin"`
	Waitlisted     bool     `json:"waitlisted"`
	OrgID          string   `json:"org_id,omitempty"`
	OrgName        string   `json:"org_name,omitempty"`
	FirstName      string   `json:"given_name,omitempty"`
	LastName       string   `json:"family_name,omitempty"`
	Name           string   `json:"name,omitempty"`
	Username       string   `json:"preferred_username,omitempty"`
	AgeVerified    bool     `json:"age_verified,omitempty"`
	MinAgeVerified int      `json:"min_age_verified,omitempty"`
}

type AuthResult struct {
	User         User
	Claims       IDTokenClaims
	IDToken      string
	AccessToken  string
	RefreshToken string
	ExpiresIn    int
	Scope        string
}

type AuthorizationURLResult struct {
	URL           string
	State         string
	CodeVerifier  string
	CodeChallenge string
}

type AuthURLOptions struct {
	RedirectURI   string
	OfflineAccess *bool
	State         string
	Prompt        string
	LoginHint     string
	// MaxAge (seconds) asks Bouncer to re-authenticate users whose sign-in is older. Pass the same
	// value to ExchangeCodeParams.MaxAge so the ID token's auth_time is checked against it.
	MaxAge         *int
	OrganizationID string
}

type ExchangeCodeParams struct {
	Code         string
	CodeVerifier string
	// RedirectURI defaults to the client's RedirectURI.
	RedirectURI string
	// MaxAge, when set, requires the ID token's auth_time to be at most this many seconds old
	// (OIDC Core §3.1.3.7).
	MaxAge *int
}

type LogoutURLOptions struct {
	PostLogoutRedirectURI string
	IDTokenHint           string
	State                 string
}

type LogoutOptions struct {
	PostLogoutRedirectURI string
	IDTokenHint           string
	State                 string
	RefreshToken          string
	AccessToken           string
}

type DeviceAuth struct {
	DeviceCode              string `json:"device_code"`
	UserCode                string `json:"user_code"`
	VerificationURI         string `json:"verification_uri"`
	VerificationURIComplete string `json:"verification_uri_complete"`
	ExpiresIn               int    `json:"expires_in"`
	Interval                int    `json:"interval"`
}

type UserInfo struct {
	Sub               string   `json:"sub"`
	Role              string   `json:"role"`
	Roles             []string `json:"roles"`
	Permissions       []string `json:"permissions"`
	Waitlisted        bool     `json:"waitlisted"`
	OrgID             string   `json:"org_id,omitempty"`
	OrgName           string   `json:"org_name,omitempty"`
	GivenName         string   `json:"given_name,omitempty"`
	FamilyName        string   `json:"family_name,omitempty"`
	Name              string   `json:"name,omitempty"`
	PreferredUsername string   `json:"preferred_username,omitempty"`
	AgeVerified       bool     `json:"age_verified,omitempty"`
	MinAgeVerified    int      `json:"min_age_verified,omitempty"`
}

type tokenResponse struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int    `json:"expires_in"`
	Scope        string `json:"scope"`
	IDToken      string `json:"id_token"`
	RefreshToken string `json:"refresh_token"`
}

type oauthErrorResponse struct {
	Error            string `json:"error"`
	ErrorDescription string `json:"error_description"`
}

type Client struct {
	Origin        string
	RedirectURI   string
	OfflineAccess bool
	Issuer        string

	policy       Policy
	signer       *originSigner // nil for native clients
	httpClient   *http.Client
	jwksCacheTTL time.Duration
	now          func() time.Time

	mu        sync.Mutex
	jwksCache *jwksDoc
	jwksAt    time.Time

	sealMu sync.Mutex
	sealed *SealedPolicy // sealed to the JWKS encryption key named by sealed.Kid

	appTokenMu      sync.Mutex
	appToken        string
	appTokenExpires time.Time
	appTokenCall    *appTokenCall
}

func normalizeOrigin(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	u, err := url.Parse(trimmed)
	if err != nil || u.Scheme == "" || u.Host == "" || u.User != nil {
		return "", &Error{Code: "invalid_config", Description: fmt.Sprintf("invalid origin URL: %q", raw)}
	}
	origin := u.Scheme + "://" + u.Host
	if origin != trimmed {
		return "", &Error{
			Code:        "invalid_config",
			Description: fmt.Sprintf("origin must not contain path or trailing slash (use %q)", origin),
		}
	}
	switch u.Scheme {
	case "https":
		if u.Port() != "" {
			return "", &Error{Code: "invalid_config", Description: fmt.Sprintf("origin %q must use the default https port (drop the port)", origin)}
		}
	case "http":
		if host := u.Hostname(); host != "localhost" && host != "127.0.0.1" {
			return "", &Error{Code: "invalid_config", Description: fmt.Sprintf("origin %q must be https (http is only for localhost and 127.0.0.1 in Bouncer's dev mode)", origin)}
		}
	default:
		return "", &Error{Code: "invalid_config", Description: fmt.Sprintf("origin %q must be https", origin)}
	}
	return origin, nil
}

func policyFromOptions(opts Options) (Policy, error) {
	if utf8.RuneCountInString(opts.Name) > maxPolicyNameLen {
		return Policy{}, &Error{Code: "invalid_config", Description: fmt.Sprintf("Name must be at most %d characters", maxPolicyNameLen)}
	}
	if opts.WaitlistMode != "" && opts.WaitlistMode != "bouncer" && opts.WaitlistMode != "app" {
		return Policy{}, &Error{Code: "invalid_config", Description: `WaitlistMode must be "bouncer" or "app"`}
	}
	if len(opts.Admins) > maxPolicyAdmins {
		return Policy{}, &Error{Code: "invalid_config", Description: fmt.Sprintf("at most %d Admins", maxPolicyAdmins)}
	}
	if len(opts.AllowedDomains) > maxPolicyAllowedDomain {
		return Policy{}, &Error{Code: "invalid_config", Description: fmt.Sprintf("at most %d AllowedDomains", maxPolicyAllowedDomain)}
	}
	if opts.MinAge < 0 || opts.MinAge > 120 {
		return Policy{}, &Error{Code: "invalid_config", Description: "MinAge must be between 1 and 120 (0 disables it)"}
	}
	accessTokenFormat := opts.AccessTokenFormat
	switch accessTokenFormat {
	case "", "opaque":
		accessTokenFormat = "" // the default: left out of the policy
	case "jwt":
	default:
		return Policy{}, &Error{Code: "invalid_config", Description: `AccessTokenFormat must be "opaque" or "jwt"`}
	}
	var roles map[string][]string
	if len(opts.Roles) > 0 {
		roles = make(map[string][]string, len(opts.Roles))
		for slug, perms := range opts.Roles {
			// A role may grant no permissions: keep it [] on the wire, never null.
			roles[slug] = append(make([]string, 0, len(perms)), perms...)
		}
	}
	return Policy{
		Name:              opts.Name,
		Waitlist:          opts.Waitlist,
		WaitlistMode:      opts.WaitlistMode,
		Admins:            append([]string(nil), opts.Admins...),
		AllowedDomains:    append([]string(nil), opts.AllowedDomains...),
		Orgs:              opts.Orgs,
		DefaultRole:       opts.DefaultRole,
		MultipleRoles:     opts.MultipleRoles,
		Roles:             roles,
		RequestName:       opts.RequestName,
		RequestUsername:   opts.RequestUsername,
		MinAge:            opts.MinAge,
		NativeClients:     opts.NativeClients,
		AccessTokenFormat: accessTokenFormat,
	}, nil
}

func New(opts Options) (*Client, error) {
	origin, err := normalizeOrigin(opts.Origin)
	if err != nil {
		return nil, err
	}
	pol, err := policyFromOptions(opts)
	if err != nil {
		return nil, err
	}
	var signer *originSigner
	if opts.OriginKey != nil {
		if signer, err = newOriginSigner(*opts.OriginKey); err != nil {
			return nil, err
		}
	}
	issuer := strings.TrimRight(opts.Issuer, "/")
	if issuer == "" {
		issuer = DefaultIssuer
	}
	httpClient := opts.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 30 * time.Second}
	}
	ttl := opts.JWKSCacheTTL
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	return &Client{
		Origin:        origin,
		RedirectURI:   opts.RedirectURI,
		OfflineAccess: opts.OfflineAccess,
		Issuer:        issuer,
		policy:        pol,
		signer:        signer,
		httpClient:    httpClient,
		jwksCacheTTL:  ttl,
		now:           time.Now,
	}, nil
}

// Policy returns the policy this client publishes in bouncer.json.
func (c *Client) Policy() Policy {
	return c.policy
}

// IsNative reports whether the client is a native public client (no OriginKey).
func (c *Client) IsNative() bool {
	return c.signer == nil
}

func errRequiresOriginKey(what string) error {
	return &Error{
		Code:        "invalid_config",
		Description: what + " requires OriginKey (native clients cannot act as the app)",
	}
}

func randomBase64URL(byteLen int) (string, error) {
	b := make([]byte, byteLen)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func sha256Base64URL(input string) string {
	sum := sha256.Sum256([]byte(input))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// AuthorizationURL builds an authorization request with PKCE (S256).
func (c *Client) AuthorizationURL(opts AuthURLOptions) (AuthorizationURLResult, error) {
	redirectURI := opts.RedirectURI
	if redirectURI == "" {
		redirectURI = c.RedirectURI
	}
	if redirectURI == "" {
		return AuthorizationURLResult{}, &Error{
			Code:        "missing_redirect_uri",
			Description: "RedirectURI must be configured on Client or AuthURLOptions",
		}
	}

	verifier, err := randomBase64URL(48)
	if err != nil {
		return AuthorizationURLResult{}, err
	}
	challenge := sha256Base64URL(verifier)

	state := opts.State
	if state == "" {
		if state, err = randomBase64URL(24); err != nil {
			return AuthorizationURLResult{}, err
		}
	}

	offline := c.OfflineAccess
	if opts.OfflineAccess != nil {
		offline = *opts.OfflineAccess
	}
	scope := "openid"
	if offline {
		scope = "openid offline_access"
	}

	q := url.Values{}
	q.Set("response_type", "code")
	q.Set("client_id", c.Origin)
	q.Set("redirect_uri", redirectURI)
	q.Set("scope", scope)
	q.Set("state", state)
	q.Set("code_challenge", challenge)
	q.Set("code_challenge_method", "S256")
	if opts.Prompt != "" {
		q.Set("prompt", opts.Prompt)
	}
	if opts.LoginHint != "" {
		q.Set("login_hint", opts.LoginHint)
	}
	if opts.MaxAge != nil {
		q.Set("max_age", strconv.Itoa(*opts.MaxAge))
	}
	if opts.OrganizationID != "" {
		q.Set("organization_id", opts.OrganizationID)
	}

	return AuthorizationURLResult{
		URL:           c.Issuer + "/oauth/authorize?" + q.Encode(),
		State:         state,
		CodeVerifier:  verifier,
		CodeChallenge: challenge,
	}, nil
}

// ExchangeCode redeems an authorization code. Web apps authenticate with a client assertion;
// native clients rely on PKCE alone.
func (c *Client) ExchangeCode(ctx context.Context, params ExchangeCodeParams) (*AuthResult, error) {
	redirectURI := params.RedirectURI
	if redirectURI == "" {
		redirectURI = c.RedirectURI
	}
	if redirectURI == "" {
		return nil, &Error{Code: "missing_redirect_uri", Description: "RedirectURI is required"}
	}

	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", params.Code)
	form.Set("redirect_uri", redirectURI)
	form.Set("code_verifier", params.CodeVerifier)
	if err := c.setClientAuth(form); err != nil {
		return nil, err
	}

	tok, err := c.postToken(ctx, form)
	if err != nil {
		return nil, err
	}
	return c.verifyAndBuild(ctx, tok, VerifyIDTokenOptions{MaxAge: params.MaxAge})
}

func (c *Client) Refresh(ctx context.Context, refreshToken string) (*AuthResult, error) {
	return c.RefreshWithOrg(ctx, refreshToken, "")
}

// RefreshWithOrg rotates a refresh token and optionally switches the active organization.
func (c *Client) RefreshWithOrg(ctx context.Context, refreshToken, organizationID string) (*AuthResult, error) {
	form := url.Values{}
	form.Set("grant_type", "refresh_token")
	form.Set("refresh_token", refreshToken)
	if organizationID != "" {
		form.Set("organization_id", organizationID)
	}
	if err := c.setClientAuth(form); err != nil {
		return nil, err
	}

	tok, err := c.postToken(ctx, form)
	if err != nil {
		return nil, err
	}
	return c.verifyAndBuild(ctx, tok, VerifyIDTokenOptions{})
}

// setClientAuth identifies the client on a token request: client_id always, plus a fresh
// RFC 7523 client assertion for web apps.
func (c *Client) setClientAuth(form url.Values) error {
	form.Set("client_id", c.Origin)
	if c.signer == nil {
		return nil
	}
	assertion, err := c.signer.signClientAssertion(c.Origin, c.Issuer, c.now())
	if err != nil {
		return err
	}
	form.Set("client_assertion_type", ClientAssertionType)
	form.Set("client_assertion", assertion)
	return nil
}

// StartDeviceLogin begins an RFC 8628 device authorization. The app's policy must allow native clients.
func (c *Client) StartDeviceLogin(ctx context.Context) (*DeviceAuth, error) {
	form := url.Values{}
	form.Set("client_id", c.Origin)
	form.Set("scope", "openid offline_access")

	var out DeviceAuth
	if err := c.postForm(ctx, "/oauth/device_authorization", form, "device_authorization_failed", &out); err != nil {
		return nil, err
	}
	if out.Interval <= 0 {
		out.Interval = 2
	}
	return &out, nil
}

// PollDeviceLogin polls the token endpoint until the device code is approved. The device grant
// never carries a client assertion.
func (c *Client) PollDeviceLogin(ctx context.Context, deviceCode string, interval time.Duration) (*AuthResult, error) {
	if interval <= 0 {
		interval = 2 * time.Second
	}
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		form := url.Values{}
		form.Set("grant_type", "urn:ietf:params:oauth:grant-type:device_code")
		form.Set("device_code", deviceCode)
		form.Set("client_id", c.Origin)

		tok, err := c.postToken(ctx, form)
		if err == nil {
			return c.verifyAndBuild(ctx, tok, VerifyIDTokenOptions{})
		}
		var bErr *Error
		if errors.As(err, &bErr) {
			switch bErr.Code {
			case "authorization_pending":
				if err := sleepCtx(ctx, interval); err != nil {
					return nil, err
				}
				continue
			case "slow_down":
				interval += 2 * time.Second
				if err := sleepCtx(ctx, interval); err != nil {
					return nil, err
				}
				continue
			}
		}
		return nil, err
	}
}

// LoginDevice runs the complete RFC 8628 Device Code Flow for headless/SSH CLIs.
func (c *Client) LoginDevice(ctx context.Context, onPrompt func(DeviceAuth)) (*AuthResult, error) {
	dev, err := c.StartDeviceLogin(ctx)
	if err != nil {
		return nil, err
	}
	if onPrompt != nil {
		onPrompt(*dev)
	}
	return c.PollDeviceLogin(ctx, dev.DeviceCode, time.Duration(dev.Interval)*time.Second)
}

// LoginCLI runs RFC 8252 loopback browser login using an ephemeral 127.0.0.1:0 server.
func (c *Client) LoginCLI(ctx context.Context, onURL func(authURL string)) (*AuthResult, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	defer ln.Close()

	addr := ln.Addr().(*net.TCPAddr)
	redirectURI := fmt.Sprintf("http://127.0.0.1:%d/callback", addr.Port)

	authReq, err := c.AuthorizationURL(AuthURLOptions{RedirectURI: redirectURI})
	if err != nil {
		return nil, err
	}

	type cbResult struct {
		code string
		err  error
	}
	ch := make(chan cbResult, 1)
	deliver := func(res cbResult) {
		select {
		case ch <- res:
		default:
		}
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/callback", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if errParam := q.Get("error"); errParam != "" {
			http.Error(w, "Sign-in failed: "+errParam, http.StatusBadRequest)
			deliver(cbResult{err: &Error{Code: errParam, Description: q.Get("error_description")}})
			return
		}
		if q.Get("state") != authReq.State {
			http.Error(w, "State mismatch", http.StatusBadRequest)
			deliver(cbResult{err: &Error{Code: "state_mismatch", Description: "OAuth state mismatch"}})
			return
		}
		code := q.Get("code")
		if code == "" {
			http.Error(w, "Missing code", http.StatusBadRequest)
			deliver(cbResult{err: &Error{Code: "missing_code", Description: "Missing authorization code"}})
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte("<h1>Signed in</h1><p>You can close this tab and return to your terminal.</p>"))
		deliver(cbResult{code: code})
	})

	srv := &http.Server{Handler: mux}
	go func() {
		_ = srv.Serve(ln)
	}()
	defer func() {
		shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()

	if onURL != nil {
		onURL(authReq.URL)
	}

	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case res := <-ch:
		if res.err != nil {
			return nil, res.err
		}
		return c.ExchangeCode(ctx, ExchangeCodeParams{
			Code:         res.code,
			CodeVerifier: authReq.CodeVerifier,
			RedirectURI:  redirectURI,
		})
	}
}

func (c *Client) UserInfo(ctx context.Context, accessToken string) (*UserInfo, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.Issuer+"/oauth/userinfo", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/json")
	var info UserInfo
	if err := c.doJSON(req, "userinfo_failed", &info); err != nil {
		return nil, err
	}
	return &info, nil
}

func (c *Client) Revoke(ctx context.Context, token string) error {
	form := url.Values{}
	form.Set("token", token)
	return c.postForm(ctx, "/oauth/revoke", form, "revoke_failed", nil)
}

// LogoutURL builds an OIDC RP-Initiated Logout URL (/oauth/logout) that clears
// Bouncer's remembered browser session cookie and optionally redirects back to PostLogoutRedirectURI.
func (c *Client) LogoutURL(opts LogoutURLOptions) string {
	q := url.Values{}
	q.Set("client_id", c.Origin)
	if opts.PostLogoutRedirectURI != "" {
		q.Set("post_logout_redirect_uri", opts.PostLogoutRedirectURI)
	}
	if opts.IDTokenHint != "" {
		q.Set("id_token_hint", opts.IDTokenHint)
	}
	if opts.State != "" {
		q.Set("state", opts.State)
	}
	return c.Issuer + "/oauth/logout?" + q.Encode()
}

// Logout revokes any provided RefreshToken and/or AccessToken via /oauth/revoke
// and returns the browser /oauth/logout URL to redirect the user to.
func (c *Client) Logout(ctx context.Context, opts LogoutOptions) (string, error) {
	if opts.RefreshToken != "" {
		if err := c.Revoke(ctx, opts.RefreshToken); err != nil {
			return "", err
		}
	}
	if opts.AccessToken != "" && opts.AccessToken != opts.RefreshToken {
		if err := c.Revoke(ctx, opts.AccessToken); err != nil {
			return "", err
		}
	}
	return c.LogoutURL(LogoutURLOptions{
		PostLogoutRedirectURI: opts.PostLogoutRedirectURI,
		IDTokenHint:           opts.IDTokenHint,
		State:                 opts.State,
	}), nil
}

func (c *Client) postToken(ctx context.Context, form url.Values) (*tokenResponse, error) {
	var tok tokenResponse
	if err := c.postForm(ctx, "/oauth/token", form, "token_exchange_failed", &tok); err != nil {
		return nil, err
	}
	return &tok, nil
}

func (c *Client) postForm(ctx context.Context, path string, form url.Values, failCode string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.Issuer+path, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	return c.doJSON(req, failCode, out)
}

// doJSON sends req and decodes a 2xx JSON body into out (if non-nil). Non-2xx responses become
// an *Error carrying the OAuth error code, or failCode when the body has none.
func (c *Client) doJSON(req *http.Request, failCode string, out any) error {
	res, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	if err != nil {
		return err
	}
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return errorFromResponse(res.StatusCode, body, failCode)
	}
	if out == nil || len(body) == 0 {
		return nil
	}
	return json.Unmarshal(body, out)
}

func errorFromResponse(status int, body []byte, failCode string) *Error {
	var oe oauthErrorResponse
	if json.Unmarshal(body, &oe) != nil || oe.Error == "" {
		oe.Error = failCode
	}
	return &Error{Code: oe.Error, Description: oe.ErrorDescription, StatusCode: status}
}

func (c *Client) verifyAndBuild(ctx context.Context, tok *tokenResponse, opts VerifyIDTokenOptions) (*AuthResult, error) {
	claims, err := c.VerifyIDToken(ctx, tok.IDToken, opts)
	if err != nil {
		return nil, err
	}
	return &AuthResult{
		User:         UserFromClaims(claims),
		Claims:       *claims,
		IDToken:      tok.IDToken,
		AccessToken:  tok.AccessToken,
		RefreshToken: tok.RefreshToken,
		ExpiresIn:    tok.ExpiresIn,
		Scope:        tok.Scope,
	}, nil
}

// UserFromClaims maps verified ID-token claims to a User. Role defaults to "member" and Roles to
// [Role]. IsAdmin comes only from the app-level AppRole claim, never from an org role: a user who
// created an org is that org's "admin" but not an admin of the app.
func UserFromClaims(claims *IDTokenClaims) User {
	role := claims.Role
	if role == "" {
		role = "member"
	}
	roles := claims.Roles
	if len(roles) == 0 {
		roles = []string{role}
	}
	perms := claims.Permissions
	if perms == nil {
		perms = []string{}
	}
	appRole := "member"
	if claims.AppRole == "admin" {
		appRole = "admin"
	}
	return User{
		Sub:            claims.Sub,
		Role:           role,
		Roles:          roles,
		Permissions:    perms,
		AppRole:        appRole,
		IsAdmin:        appRole == "admin",
		Waitlisted:     claims.Waitlisted,
		OrgID:          claims.OrgID,
		OrgName:        claims.OrgName,
		FirstName:      claims.GivenName,
		LastName:       claims.FamilyName,
		Name:           claims.Name,
		Username:       claims.PreferredUsername,
		AgeVerified:    claims.AgeVerified,
		MinAgeVerified: claims.MinAgeVerified,
	}
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
