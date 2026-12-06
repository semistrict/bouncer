package bouncer

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// VerifyAccessTokenOptions names the audience a resource server accepts and the scopes it needs.
type VerifyAccessTokenOptions struct {
	Audience       []string
	Resource       string
	RequiredScopes []string
}

// IntrospectionResult is the RFC 7662 response of POST /oauth/introspect. When Active is
// false, no claims are set.
type IntrospectionResult struct {
	Active    bool   `json:"active"`
	TokenType string `json:"token_type,omitempty"`
	AccessTokenClaims
}

// VerifyAccessToken verifies a Bouncer access token issued for opts.Resource / opts.Audience:
// ML-DSA-65 `at+jwt` tokens offline against the cached JWKS, opaque `bat_...` tokens by
// introspection with this app's app token (which needs OriginKey). Either way it checks iss,
// aud, sub, client_id, exp, iat and opts.RequiredScopes.
func (c *Client) VerifyAccessToken(ctx context.Context, accessToken string, opts VerifyAccessTokenOptions) (*AccessTokenClaims, error) {
	if isJWT(accessToken) {
		return withJWKSRefresh(ctx, c, func(doc *jwksDoc) (*AccessTokenClaims, error) {
			return verifyJWTAccessToken(accessToken, doc, c.Issuer, opts, c.now())
		})
	}
	return c.verifyOpaqueAccessToken(ctx, accessToken, opts)
}

// Introspect asks Bouncer (POST /oauth/introspect, RFC 7662) whether token is active for
// resource, one of this app's own audiences: an RFC 8707 resource URI on its origin, or the
// origin itself for tokens issued to it without one. The call is authenticated with the app
// token (so it needs OriginKey). Works for opaque and JWT access tokens; a revoked token stops
// being active within about a minute.
func (c *Client) Introspect(ctx context.Context, token, resource string) (*IntrospectionResult, error) {
	form := url.Values{}
	form.Set("token", token)
	form.Set("resource", resource)
	var out IntrospectionResult
	err := c.withAppToken(ctx, func(appToken string) error {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.Issuer+"/oauth/introspect", strings.NewReader(form.Encode()))
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+appToken)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Accept", "application/json")
		out = IntrospectionResult{}
		return c.doJSON(req, "introspection_failed", &out)
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// isJWT reports whether token is a JWT rather than an opaque `bat_...` token (base64url has no '.').
func isJWT(token string) bool {
	return strings.Count(token, ".") == 2
}

func (c *Client) verifyOpaqueAccessToken(ctx context.Context, accessToken string, opts VerifyAccessTokenOptions) (*AccessTokenClaims, error) {
	audiences, err := expectedAudiences(opts)
	if err != nil {
		return nil, err
	}
	for _, resource := range audiences {
		res, err := c.Introspect(ctx, accessToken, resource)
		if err != nil {
			return nil, err
		}
		if res.Active {
			perResource := opts
			perResource.Audience, perResource.Resource = nil, resource
			if err := checkAccessTokenClaims(&res.AccessTokenClaims, c.Issuer, perResource, c.now()); err != nil {
				return nil, err
			}
			return &res.AccessTokenClaims, nil
		}
	}
	return nil, &Error{
		Code:        "invalid_token",
		Description: "Access token is not active: unknown, expired, revoked, or issued for another resource",
		StatusCode:  http.StatusUnauthorized,
	}
}

// checkAccessTokenClaims applies the checks every access token's claims must pass, whether they
// came from a verified JWT payload or an introspection response.
func checkAccessTokenClaims(claims *AccessTokenClaims, expectedIssuer string, opts VerifyAccessTokenOptions, now time.Time) error {
	if claims.Iss != strings.TrimRight(expectedIssuer, "/") {
		return &Error{Code: "invalid_issuer", Description: "Access token issuer mismatch"}
	}
	expectedAuds, err := expectedAudiences(opts)
	if err != nil {
		return err
	}
	audOK := false
	for _, want := range expectedAuds {
		if audienceMatches(claims.Aud, want) {
			audOK = true
			break
		}
	}
	if !audOK {
		return &Error{Code: "invalid_audience", Description: "Access token audience mismatch"}
	}
	if claims.Sub == "" || claims.ClientID == "" {
		return &Error{Code: "invalid_token", Description: "Access token missing sub or client_id"}
	}
	if err := checkTimes(claims.Exp, claims.Iat, now, "Access token"); err != nil {
		return err
	}
	return checkRequiredScopes(claims.Scope, opts.RequiredScopes)
}

func expectedAudiences(opts VerifyAccessTokenOptions) ([]string, error) {
	auds := append([]string(nil), opts.Audience...)
	if opts.Resource != "" {
		auds = append(auds, opts.Resource)
	}
	if len(auds) == 0 {
		return nil, &Error{Code: "invalid_config", Description: "VerifyAccessToken requires Audience or Resource"}
	}
	return auds, nil
}

func checkRequiredScopes(scope string, required []string) error {
	granted := make(map[string]struct{})
	for _, s := range strings.Fields(scope) {
		granted[s] = struct{}{}
	}
	for _, reqScope := range required {
		if _, ok := granted[reqScope]; !ok {
			return &Error{
				Code:        "insufficient_scope",
				Description: "Access token is missing required scope: " + reqScope,
				StatusCode:  http.StatusForbidden,
			}
		}
	}
	return nil
}
