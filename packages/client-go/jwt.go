package bouncer

import (
	"context"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

type jwkKey struct {
	Kty string `json:"kty"`
	Alg string `json:"alg"`
	Use string `json:"use,omitempty"`
	Kid string `json:"kid"`
	Pub string `json:"pub"`
}

type jwksDoc struct {
	Keys []jwkKey `json:"keys"`
}

// signingKey returns the ML-DSA-65 verification key named kid (any when kid is empty).
func (d *jwksDoc) signingKey(kid string) *jwkKey {
	for i := range d.Keys {
		k := &d.Keys[i]
		if k.Alg == PQAlg && k.Use != "enc" && (kid == "" || k.Kid == kid) {
			return k
		}
	}
	return nil
}

// encryptionKey returns Bouncer's ML-KEM-768 policy encryption key.
func (d *jwksDoc) encryptionKey() *jwkKey {
	for i := range d.Keys {
		k := &d.Keys[i]
		if k.Kty == "AKP" && k.Alg == kemAlg && k.Use == "enc" && k.Kid != "" {
			return k
		}
	}
	return nil
}

// IDTokenClaims holds verified ID token claims.
type IDTokenClaims struct {
	Iss        string `json:"iss"`
	Sub        string `json:"sub"`
	Aud        any    `json:"aud"`
	Exp        int64  `json:"exp"`
	Iat        int64  `json:"iat"`
	AuthTime   int64  `json:"auth_time,omitempty"`
	Nonce      string `json:"nonce,omitempty"`
	ClientAuth string `json:"client_auth,omitempty"`
	// AppRole is "admin" or "member" in the app itself, independent of OrgID; Role is the org
	// role whenever OrgID is set, so decide app-wide admin rights from AppRole only.
	AppRole           string   `json:"app_role,omitempty"`
	Role              string   `json:"role"`
	Roles             []string `json:"roles,omitempty"`
	Permissions       []string `json:"permissions,omitempty"`
	Waitlisted        bool     `json:"waitlisted,omitempty"`
	OrgID             string   `json:"org_id,omitempty"`
	OrgName           string   `json:"org_name,omitempty"`
	GivenName         string   `json:"given_name,omitempty"`
	FamilyName        string   `json:"family_name,omitempty"`
	Name              string   `json:"name,omitempty"`
	PreferredUsername string   `json:"preferred_username,omitempty"`
	AgeVerified       bool     `json:"age_verified,omitempty"`
	MinAgeVerified    int      `json:"min_age_verified,omitempty"`
}

type VerifyIDTokenOptions struct {
	// MaxAge, when set, requires auth_time to be present and at most this many seconds old.
	MaxAge *int
}

// AccessTokenClaims holds verified claims from an ML-DSA-65 `at+jwt` access token.
type AccessTokenClaims struct {
	Iss               string   `json:"iss"`
	Sub               string   `json:"sub"`
	Aud               any      `json:"aud"`
	ClientID          string   `json:"client_id"`
	ClientAuth        string   `json:"client_auth,omitempty"`
	Scope             string   `json:"scope"`
	Exp               int64    `json:"exp"`
	Iat               int64    `json:"iat"`
	Jti               string   `json:"jti,omitempty"`
	ActorType         string   `json:"actor_type,omitempty"`
	AppRole           string   `json:"app_role,omitempty"`
	Role              string   `json:"role,omitempty"`
	Roles             []string `json:"roles,omitempty"`
	Permissions       []string `json:"permissions,omitempty"`
	Waitlisted        bool     `json:"waitlisted,omitempty"`
	OrgID             string   `json:"org_id,omitempty"`
	OrgName           string   `json:"org_name,omitempty"`
	GivenName         string   `json:"given_name,omitempty"`
	FamilyName        string   `json:"family_name,omitempty"`
	Name              string   `json:"name,omitempty"`
	PreferredUsername string   `json:"preferred_username,omitempty"`
	AgentName         string   `json:"agent_name,omitempty"`
	AgentKind         string   `json:"agent_kind,omitempty"`
}

type VerifyAccessTokenOptions struct {
	Audience       []string
	Resource       string
	RequiredScopes []string
}

// VerifyIDToken verifies an ML-DSA-65 ID token against the cached JWKS (typ, iss, aud, sub,
// exp, iat, and auth_time when opts.MaxAge is set).
func (c *Client) VerifyIDToken(ctx context.Context, idToken string, opts VerifyIDTokenOptions) (*IDTokenClaims, error) {
	return withJWKSRefresh(ctx, c, func(doc *jwksDoc) (*IDTokenClaims, error) {
		return verifyIDToken(idToken, doc, c.Issuer, c.Origin, opts, c.now())
	})
}

// VerifyAccessToken verifies an ML-DSA-65 `at+jwt` access token against the cached JWKS.
func (c *Client) VerifyAccessToken(ctx context.Context, accessToken string, opts VerifyAccessTokenOptions) (*AccessTokenClaims, error) {
	return withJWKSRefresh(ctx, c, func(doc *jwksDoc) (*AccessTokenClaims, error) {
		return verifyAccessToken(accessToken, doc, c.Issuer, opts, c.now())
	})
}

// withJWKSRefresh runs verify against the cached JWKS, refetching once if the token's kid is unknown.
func withJWKSRefresh[T any](ctx context.Context, c *Client, verify func(*jwksDoc) (T, error)) (T, error) {
	doc, err := c.getJWKS(ctx, false)
	if err != nil {
		var zero T
		return zero, err
	}
	out, err := verify(doc)
	var bErr *Error
	if errors.As(err, &bErr) && bErr.Code == "unknown_kid" {
		if doc, err = c.getJWKS(ctx, true); err != nil {
			var zero T
			return zero, err
		}
		return verify(doc)
	}
	return out, err
}

func (c *Client) getJWKS(ctx context.Context, force bool) (*jwksDoc, error) {
	c.mu.Lock()
	if !force && c.jwksCache != nil && c.now().Sub(c.jwksAt) < c.jwksCacheTTL {
		doc := c.jwksCache
		c.mu.Unlock()
		return doc, nil
	}
	c.mu.Unlock()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.Issuer+"/.well-known/jwks.json", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	var doc jwksDoc
	if err := c.doJSON(req, "jwks_failed", &doc); err != nil {
		return nil, err
	}

	c.mu.Lock()
	c.jwksCache = &doc
	c.jwksAt = c.now()
	c.mu.Unlock()
	return &doc, nil
}

type jwtHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
	Kid string `json:"kid"`
}

// verifyJWS checks an ML-DSA-65 compact JWS against doc and returns its header and payload.
func verifyJWS(token string, doc *jwksDoc) (jwtHeader, []byte, error) {
	var header jwtHeader
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return header, nil, &Error{Code: "invalid_token", Description: "Malformed JWT"}
	}

	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return header, nil, &Error{Code: "invalid_token", Description: "Invalid JWT header encoding"}
	}
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		return header, nil, &Error{Code: "invalid_token", Description: "Invalid JWT header JSON"}
	}
	if header.Alg != PQAlg {
		return header, nil, &Error{Code: "invalid_token", Description: "Unsupported JWT algorithm: " + header.Alg}
	}

	matched := doc.signingKey(header.Kid)
	if matched == nil {
		return header, nil, &Error{Code: "unknown_kid", Description: "Signing key not found in JWKS"}
	}
	if matched.Kty != "AKP" || matched.Pub == "" {
		return header, nil, &Error{Code: "invalid_token", Description: "Unsupported JWK key type (expected AKP/ML-DSA-65)"}
	}
	pubBytes, err := base64.RawURLEncoding.DecodeString(matched.Pub)
	if err != nil {
		return header, nil, &Error{Code: "invalid_token", Description: "Invalid JWK pub encoding"}
	}
	pubKey, err := mldsa.NewPublicKey(mldsa.MLDSA65(), pubBytes)
	if err != nil {
		return header, nil, &Error{Code: "invalid_token", Description: "Invalid ML-DSA-65 public key"}
	}

	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sigBytes) != mldsa.MLDSA65SignatureSize {
		return header, nil, &Error{Code: "invalid_signature", Description: "Invalid ML-DSA-65 signature encoding"}
	}
	if err := mldsa.Verify(pubKey, []byte(parts[0]+"."+parts[1]), sigBytes, nil); err != nil {
		return header, nil, &Error{Code: "invalid_signature", Description: "JWT ML-DSA-65 signature verification failed"}
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return header, nil, &Error{Code: "invalid_token", Description: "Invalid JWT payload encoding"}
	}
	return header, payloadBytes, nil
}

func isAccessTokenTyp(typ string) bool {
	t := strings.ToLower(typ)
	return t == "at+jwt" || t == "application/at+jwt"
}

// checkTimes enforces exp and iat with clockSkew.
func checkTimes(exp, iat int64, now time.Time, what string) error {
	skew := int64(clockSkew / time.Second)
	nowSec := now.Unix()
	if exp+skew < nowSec {
		return &Error{Code: "token_expired", Description: what + " has expired"}
	}
	if iat > 0 && iat-skew > nowSec {
		return &Error{Code: "invalid_token", Description: what + " issued in the future"}
	}
	return nil
}

func verifyIDToken(token string, doc *jwksDoc, issuer, audience string, opts VerifyIDTokenOptions, now time.Time) (*IDTokenClaims, error) {
	header, payloadBytes, err := verifyJWS(token, doc)
	if err != nil {
		return nil, err
	}
	// Bouncer signs access tokens with the same keys; never accept one as an ID token.
	if isAccessTokenTyp(header.Typ) {
		return nil, &Error{Code: "invalid_token", Description: fmt.Sprintf("An access token (typ %q) is not an ID token", header.Typ)}
	}

	var claims IDTokenClaims
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return nil, &Error{Code: "invalid_token", Description: "Invalid JWT payload JSON"}
	}
	if claims.Iss != strings.TrimRight(issuer, "/") {
		return nil, &Error{Code: "invalid_issuer", Description: "ID token issuer mismatch"}
	}
	if !audienceMatches(claims.Aud, audience) {
		return nil, &Error{Code: "invalid_audience", Description: "ID token audience mismatch"}
	}
	if claims.Sub == "" {
		return nil, &Error{Code: "invalid_token", Description: "ID token is missing sub claim"}
	}
	if err := checkTimes(claims.Exp, claims.Iat, now, "ID token"); err != nil {
		return nil, err
	}
	if opts.MaxAge != nil {
		maxAge := time.Duration(*opts.MaxAge)*time.Second + clockSkew
		if claims.AuthTime == 0 || now.Sub(time.Unix(claims.AuthTime, 0)) > maxAge {
			return nil, &Error{Code: "auth_too_old", Description: "Authentication is older than max_age"}
		}
	}
	return &claims, nil
}

func verifyAccessToken(token string, doc *jwksDoc, issuer string, opts VerifyAccessTokenOptions, now time.Time) (*AccessTokenClaims, error) {
	header, payloadBytes, err := verifyJWS(token, doc)
	if err != nil {
		return nil, err
	}
	if !isAccessTokenTyp(header.Typ) {
		return nil, &Error{Code: "invalid_token", Description: fmt.Sprintf("Invalid access token typ %q (expected at+jwt)", header.Typ)}
	}

	var claims AccessTokenClaims
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return nil, &Error{Code: "invalid_token", Description: "Invalid access token payload JSON"}
	}
	if claims.Iss != strings.TrimRight(issuer, "/") {
		return nil, &Error{Code: "invalid_issuer", Description: "Access token issuer mismatch"}
	}

	expectedAuds := append([]string(nil), opts.Audience...)
	if opts.Resource != "" {
		expectedAuds = append(expectedAuds, opts.Resource)
	}
	if len(expectedAuds) == 0 {
		return nil, &Error{Code: "invalid_config", Description: "VerifyAccessToken requires Audience or Resource"}
	}
	audOK := false
	for _, want := range expectedAuds {
		if audienceMatches(claims.Aud, want) {
			audOK = true
			break
		}
	}
	if !audOK {
		return nil, &Error{Code: "invalid_audience", Description: "Access token audience mismatch"}
	}
	if claims.Sub == "" || claims.ClientID == "" {
		return nil, &Error{Code: "invalid_token", Description: "Access token missing sub or client_id"}
	}
	if err := checkTimes(claims.Exp, claims.Iat, now, "Access token"); err != nil {
		return nil, err
	}

	if len(opts.RequiredScopes) > 0 {
		granted := make(map[string]struct{})
		for _, s := range strings.Fields(claims.Scope) {
			granted[s] = struct{}{}
		}
		for _, reqScope := range opts.RequiredScopes {
			if _, ok := granted[reqScope]; !ok {
				return nil, &Error{
					Code:        "insufficient_scope",
					Description: "Access token is missing required scope: " + reqScope,
					StatusCode:  http.StatusForbidden,
				}
			}
		}
	}
	return &claims, nil
}

func audienceMatches(aud any, expected string) bool {
	switch v := aud.(type) {
	case string:
		return v == expected
	case []any:
		for _, item := range v {
			if s, ok := item.(string); ok && s == expected {
				return true
			}
		}
	}
	return false
}
