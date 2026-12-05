package bouncer

import (
	"bytes"
	"context"
	"crypto/mldsa"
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
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	DefaultIssuer = "https://bouncer.semistrict.com"
	PQAlg         = "ML-DSA-65"
	PQAuthScheme  = "Bouncer-PQ"
	PQSeedPrefix  = "bqs_"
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

type Options struct {
	Origin         string
	RedirectURI    string
	Waitlist       bool
	Admins         []string
	AllowedDomains []string
	// WaitlistMode: "bouncer" (default, Bouncer shows waitlist UI) or "app" (returns waitlisted user to app).
	WaitlistMode    string
	Orgs            bool
	DefaultRole     string
	MultipleRoles   bool
	Roles           map[string][]string
	RequestName     bool
	RequestUsername bool
	MinAge          int
	OfflineAccess   bool
	// Issuer defaults to https://bouncer.semistrict.com
	Issuer       string
	HTTPClient   *http.Client
	JWKSCacheTTL time.Duration
	// OriginKey enables Post-Quantum ML-DSA-65 (`Bouncer-PQ`) origin verification and headless management API calls.
	OriginKey *OriginKeyConfig
}

// OriginKeyConfig configures a Post-Quantum NIST FIPS 204 ML-DSA-65 keypair for authenticating
// headless management requests (`Authorization: Bouncer-PQ <jws>`) and claiming an origin.
type OriginKeyConfig struct {
	Kid                    string
	Seed                   string
	IncludePublicKeyHeader bool
	RequirePQAppAuth       bool
}

// WellKnownPQKey is a public key entry published in `/.well-known/bouncer.json`.
type WellKnownPQKey struct {
	Kid       string `json:"kid"`
	Alg       string `json:"alg"`
	Use       string `json:"use"`
	PublicKey string `json:"public_key"`
}

// OriginKeyPair holds a generated Post-Quantum ML-DSA-65 origin keypair and publication helpers.
type OriginKeyPair struct {
	Alg             string
	Kid             string
	Seed            string
	PublicKey       string
	PublicKeySHA256 string
	WellKnownKey    WellKnownPQKey
	DNSTxtRecord    string
}

// OriginVerificationResult is returned by `POST /api/v1/origin/verify`.
type OriginVerificationResult struct {
	Verified           bool   `json:"verified"`
	Origin             string `json:"origin"`
	AppID              string `json:"app_id"`
	Algorithm          string `json:"algorithm"`
	VerificationMethod string `json:"verification_method"`
	SourceURL          string `json:"source_url"`
	RequirePQAppAuth   bool   `json:"require_pq_app_auth"`
	VerifiedAt         int64  `json:"verified_at"`
	Keys               []struct {
		Kid      string `json:"kid"`
		Alg      string `json:"alg"`
		PkSHA256 string `json:"pk_sha256"`
	} `json:"keys"`
}

// AccessTokenClaims holds verified claims of a Bouncer access token: the payload of an
// ML-DSA-65 `at+jwt`, or the introspection result of an opaque `bat_...` token.
type AccessTokenClaims struct {
	Iss               string   `json:"iss"`
	Sub               string   `json:"sub"`
	Aud               any      `json:"aud"`
	ClientID          string   `json:"client_id"`
	Scope             string   `json:"scope"`
	Exp               int64    `json:"exp"`
	Iat               int64    `json:"iat"`
	Jti               string   `json:"jti,omitempty"`
	ActorType         string   `json:"actor_type,omitempty"`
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
	PolicyHash        string   `json:"policy_hash,omitempty"`
	ConfigID          string   `json:"config_id,omitempty"`
	// AdminHash is present when the user is an admin in the config the token was issued under.
	// Whoever starts a login chooses that config, so trust Role only after ExpectedConfigID, and
	// AdminHash only after ExpectedConfigID or ExpectedAdminHashes.
	AdminHash string `json:"admin_hash,omitempty"`
}

// IntrospectionResult is the RFC 7662 response of POST /oauth/introspect. When Active is
// false, no claims are set.
type IntrospectionResult struct {
	Active    bool   `json:"active"`
	TokenType string `json:"token_type,omitempty"`
	AccessTokenClaims
}

type VerifyAccessTokenOptions struct {
	Audience       []string
	Resource       string
	RequiredScopes []string
	// ExpectedConfigID is your own config_id; the token's config_id must equal it. Use it before
	// trusting Role or Permissions on user tokens.
	ExpectedConfigID string
	// ExpectedAdminHashes are your admins' hashes (HashAdminEmail); a present admin_hash must be
	// one of them. A token without admin_hash still passes, so this does not bind Role: to treat a
	// user as a listed admin, also require AdminHash != "".
	ExpectedAdminHashes []string
}

type PolicyOptions struct {
	Origin         string
	Waitlist       bool
	Admins         []string
	AllowedDomains []string
	WaitlistMode   string
	Orgs           bool
	DefaultRole    string
	MultipleRoles  bool
	Roles          map[string][]string
}

type Policy struct {
	V                   int                 `json:"v"`
	Waitlist            bool                `json:"waitlist"`
	AdminHashes         []string            `json:"admin_hashes"`
	AllowedDomainHashes []string            `json:"allowed_domain_hashes,omitempty"`
	WaitlistMode        string              `json:"waitlist_mode,omitempty"`
	Orgs                bool                `json:"orgs,omitempty"`
	DefaultRole         string              `json:"default_role,omitempty"`
	MultipleRoles       bool                `json:"multiple_roles,omitempty"`
	Roles               map[string][]string `json:"roles,omitempty"`
}

type PolicyCommitment struct {
	V                   int                 `json:"v"`
	Waitlist            bool                `json:"waitlist"`
	AllowedDomainHashes []string            `json:"allowed_domain_hashes,omitempty"`
	WaitlistMode        string              `json:"waitlist_mode,omitempty"`
	Orgs                bool                `json:"orgs,omitempty"`
	DefaultRole         string              `json:"default_role,omitempty"`
	MultipleRoles       bool                `json:"multiple_roles,omitempty"`
	Roles               map[string][]string `json:"roles,omitempty"`
}

type ComputedPolicy struct {
	Policy         Policy
	CanonicalJSON  string
	CommitmentJSON string
	Encoded        string
	PolicyHash     string
}

type User struct {
	Sub            string   `json:"sub"`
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

type IDTokenClaims struct {
	Iss               string   `json:"iss"`
	Sub               string   `json:"sub"`
	Aud               any      `json:"aud"`
	Exp               int64    `json:"exp"`
	Iat               int64    `json:"iat"`
	AuthTime          int64    `json:"auth_time,omitempty"`
	Nonce             string   `json:"nonce,omitempty"`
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
	ConfigID          string   `json:"config_id,omitempty"`
	PolicyHash        string   `json:"policy_hash,omitempty"`
	AdminHash         string   `json:"admin_hash,omitempty"`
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
	ConfigID      string
}

type AuthURLOptions struct {
	RedirectURI    string
	OfflineAccess  *bool
	State          string
	Prompt         string
	LoginHint      string
	MaxAge         *int
	OrganizationID string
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
	ConfigID          string   `json:"config_id,omitempty"`
	PolicyHash        string   `json:"policy_hash,omitempty"`
	AdminHash         string   `json:"admin_hash,omitempty"`
}

type RoleSlugRef struct {
	Slug string `json:"slug"`
}

type Organization struct {
	Object          string         `json:"object"`
	ID              string         `json:"id"`
	Name            string         `json:"name"`
	Slug            string         `json:"slug"`
	Domains         []string       `json:"domains"`
	AutoJoinDomains bool           `json:"auto_join_domains"`
	Metadata        map[string]any `json:"metadata"`
	CreatedAt       int64          `json:"created_at"`
	UpdatedAt       int64          `json:"updated_at"`
}

type OrgMembershipSummary struct {
	Object           string         `json:"object"`
	ID               string         `json:"id"`
	OrganizationID   string         `json:"organization_id"`
	Status           string         `json:"status"`
	Role             RoleSlugRef    `json:"role"`
	Roles            []RoleSlugRef  `json:"roles"`
	Permissions      []string       `json:"permissions,omitempty"`
	CustomAttributes map[string]any `json:"custom_attributes,omitempty"`
}

type UserOrgEntry struct {
	Organization Organization         `json:"organization"`
	Membership   OrgMembershipSummary `json:"membership"`
}

type OrgWithMembership struct {
	Organization
	Membership *OrgMembershipSummary `json:"membership"`
}

type OrgMember struct {
	Object           string         `json:"object"`
	ID               string         `json:"id"`
	OrganizationID   string         `json:"organization_id"`
	UserSub          *string        `json:"user_sub"`
	Status           string         `json:"status"`
	Role             RoleSlugRef    `json:"role"`
	Roles            []RoleSlugRef  `json:"roles"`
	Permissions      []string       `json:"permissions"`
	CustomAttributes map[string]any `json:"custom_attributes"`
	CreatedAt        int64          `json:"created_at"`
	UpdatedAt        int64          `json:"updated_at"`
}

type Role struct {
	Object      string   `json:"object"`
	Slug        string   `json:"slug"`
	Name        string   `json:"name"`
	Description *string  `json:"description,omitempty"`
	Type        string   `json:"type"`
	IsDefault   bool     `json:"is_default,omitempty"`
	Permissions []string `json:"permissions"`
	CreatedAt   int64    `json:"created_at,omitempty"`
	UpdatedAt   int64    `json:"updated_at,omitempty"`
}

type OrgRolesList struct {
	DefaultRole   string `json:"default_role"`
	MultipleRoles bool   `json:"multiple_roles"`
	Roles         []Role `json:"roles"`
}

type OrgInvitation struct {
	Object              string   `json:"object"`
	ID                  string   `json:"id"`
	OrganizationID      string   `json:"organization_id"`
	InvitedHint         string   `json:"invited_hint"`
	RoleSlug            string   `json:"role_slug"`
	RoleSlugs           []string `json:"role_slugs"`
	State               string   `json:"state"`
	AcceptInvitationURL string   `json:"accept_invitation_url,omitempty"`
	ExpiresAt           int64    `json:"expires_at"`
	CreatedAt           int64    `json:"created_at"`
	AcceptedAt          *int64   `json:"accepted_at"`
}

type CreateOrgParams struct {
	Name            string         `json:"name"`
	Slug            string         `json:"slug,omitempty"`
	Domains         []string       `json:"domains,omitempty"`
	AutoJoinDomains bool           `json:"auto_join_domains,omitempty"`
	Metadata        map[string]any `json:"metadata,omitempty"`
}

type UpdateOrgParams struct {
	Name            *string        `json:"name,omitempty"`
	Slug            *string        `json:"slug,omitempty"`
	Domains         []string       `json:"domains,omitempty"`
	AutoJoinDomains *bool          `json:"auto_join_domains,omitempty"`
	Metadata        map[string]any `json:"metadata,omitempty"`
}

type AddOrgMemberParams struct {
	Email            string         `json:"email"`
	RoleSlug         string         `json:"role_slug,omitempty"`
	RoleSlugs        []string       `json:"role_slugs,omitempty"`
	Status           string         `json:"status,omitempty"`
	CustomAttributes map[string]any `json:"custom_attributes,omitempty"`
}

type UpdateOrgMemberParams struct {
	RoleSlug         string         `json:"role_slug,omitempty"`
	RoleSlugs        []string       `json:"role_slugs,omitempty"`
	Status           string         `json:"status,omitempty"`
	CustomAttributes map[string]any `json:"custom_attributes,omitempty"`
}

type UpsertOrgRoleParams struct {
	Slug        string   `json:"slug"`
	Name        string   `json:"name,omitempty"`
	Description string   `json:"description,omitempty"`
	Permissions []string `json:"permissions"`
}

type CreateOrgInvitationParams struct {
	Email         string   `json:"email"`
	RoleSlug      string   `json:"role_slug,omitempty"`
	RoleSlugs     []string `json:"role_slugs,omitempty"`
	ExpiresInDays int      `json:"expires_in_days,omitempty"`
	SendEmail     *bool    `json:"send_email,omitempty"`
}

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
	Origin          string
	RedirectURI     string
	Waitlist        bool
	Admins          []string
	AllowedDomains  []string
	WaitlistMode    string
	Orgs            bool
	DefaultRole     string
	MultipleRoles   bool
	Roles           map[string][]string
	RequestName     bool
	RequestUsername bool
	MinAge          int
	OfflineAccess   bool
	Issuer          string
	OriginKey       *OriginKeyConfig

	policy       ComputedPolicy
	httpClient   *http.Client
	jwksCacheTTL time.Duration

	mu        sync.Mutex
	jwksCache *jwksDoc
	jwksAt    time.Time
	configID  string
}

func sha256Base64URL(input string) string {
	sum := sha256.Sum256([]byte(input))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// HashAdminEmail computes the salted SHA-256 hash of an admin email scoped to origin.
func HashAdminEmail(origin, email string) string {
	normalized := strings.ToLower(strings.TrimSpace(email))
	return sha256Base64URL("bouncer:admin:v1:" + origin + ":" + normalized)
}

// HashAllowedDomain computes the salted SHA-256 hash of an allowed email domain scoped to origin.
func HashAllowedDomain(origin, domain string) string {
	normalized := strings.TrimLeft(strings.ToLower(strings.TrimSpace(domain)), "@")
	return sha256Base64URL("bouncer:domain:v1:" + origin + ":" + normalized)
}

// ComputePolicy computes canonical bouncer_policy and SHA-256 policy_hash.
func ComputePolicy(origin string, waitlist bool, admins []string) ComputedPolicy {
	return ComputePolicyWithOptions(PolicyOptions{
		Origin:   origin,
		Waitlist: waitlist,
		Admins:   admins,
	})
}

// ComputePolicyWithOptions computes canonical bouncer_policy including orgs and RBAC roles.
func ComputePolicyWithOptions(opts PolicyOptions) ComputedPolicy {
	seen := make(map[string]struct{}, len(opts.Admins))
	hashes := make([]string, 0, len(opts.Admins))
	for _, a := range opts.Admins {
		trimmed := strings.ToLower(strings.TrimSpace(a))
		if trimmed == "" {
			continue
		}
		h := HashAdminEmail(opts.Origin, trimmed)
		if _, ok := seen[h]; !ok {
			seen[h] = struct{}{}
			hashes = append(hashes, h)
		}
	}
	sort.Strings(hashes)

	pol := Policy{
		V:           1,
		Waitlist:    opts.Waitlist,
		AdminHashes: hashes,
	}
	if len(opts.AllowedDomains) > 0 {
		domSeen := make(map[string]struct{}, len(opts.AllowedDomains))
		domHashes := make([]string, 0, len(opts.AllowedDomains))
		for _, d := range opts.AllowedDomains {
			clean := strings.TrimLeft(strings.ToLower(strings.TrimSpace(d)), "@")
			if clean == "" {
				continue
			}
			h := HashAllowedDomain(opts.Origin, clean)
			if _, ok := domSeen[h]; !ok {
				domSeen[h] = struct{}{}
				domHashes = append(domHashes, h)
			}
		}
		sort.Strings(domHashes)
		if len(domHashes) > 0 {
			pol.AllowedDomainHashes = domHashes
		}
	}
	if opts.WaitlistMode == "app" {
		pol.WaitlistMode = "app"
	}
	if opts.Orgs {
		pol.Orgs = true
	}
	if def := strings.ToLower(strings.TrimSpace(opts.DefaultRole)); def != "" && def != "member" {
		pol.DefaultRole = def
	}
	if opts.MultipleRoles {
		pol.MultipleRoles = true
	}
	if len(opts.Roles) > 0 {
		canonRoles := make(map[string][]string, len(opts.Roles))
		for rawSlug, rawPerms := range opts.Roles {
			slug := strings.ToLower(strings.TrimSpace(rawSlug))
			if slug == "" {
				continue
			}
			permSeen := make(map[string]struct{}, len(rawPerms))
			perms := make([]string, 0, len(rawPerms))
			for _, rawP := range rawPerms {
				p := strings.ToLower(strings.TrimSpace(rawP))
				if p == "" {
					continue
				}
				if _, ok := permSeen[p]; !ok {
					permSeen[p] = struct{}{}
					perms = append(perms, p)
				}
			}
			sort.Strings(perms)
			canonRoles[slug] = perms
		}
		if len(canonRoles) > 0 {
			pol.Roles = canonRoles
		}
	}

	canonicalBytes, _ := json.Marshal(pol)
	canonical := string(canonicalBytes)
	commitment := PolicyCommitment{
		V:                   pol.V,
		Waitlist:            pol.Waitlist,
		AllowedDomainHashes: pol.AllowedDomainHashes,
		WaitlistMode:        pol.WaitlistMode,
		Orgs:                pol.Orgs,
		DefaultRole:         pol.DefaultRole,
		MultipleRoles:       pol.MultipleRoles,
		Roles:               pol.Roles,
	}
	commitmentBytes, _ := json.Marshal(commitment)
	commitmentStr := string(commitmentBytes)
	return ComputedPolicy{
		Policy:         pol,
		CanonicalJSON:  canonical,
		CommitmentJSON: commitmentStr,
		Encoded:        base64.RawURLEncoding.EncodeToString(canonicalBytes),
		PolicyHash:     sha256Base64URL(commitmentStr),
	}
}

func normalizeOrigin(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	u, err := url.Parse(trimmed)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", &Error{Code: "invalid_config", Description: fmt.Sprintf("invalid origin URL: %q", raw)}
	}
	origin := u.Scheme + "://" + u.Host
	if origin != trimmed {
		return "", &Error{
			Code:        "invalid_config",
			Description: fmt.Sprintf("origin must not contain path or trailing slash (use %q)", origin),
		}
	}
	return origin, nil
}

func New(opts Options) (*Client, error) {
	origin, err := normalizeOrigin(opts.Origin)
	if err != nil {
		return nil, err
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

	admins := append([]string(nil), opts.Admins...)
	pol := ComputePolicyWithOptions(PolicyOptions{
		Origin:         origin,
		Waitlist:       opts.Waitlist,
		Admins:         admins,
		AllowedDomains: opts.AllowedDomains,
		WaitlistMode:   opts.WaitlistMode,
		Orgs:           opts.Orgs,
		DefaultRole:    opts.DefaultRole,
		MultipleRoles:  opts.MultipleRoles,
		Roles:          opts.Roles,
	})

	if opts.MinAge < 0 || opts.MinAge > 120 {
		return nil, &Error{Code: "invalid_config", Description: "MinAge must be between 1 and 120"}
	}

	return &Client{
		Origin:          origin,
		RedirectURI:     opts.RedirectURI,
		Waitlist:        opts.Waitlist,
		Admins:          admins,
		AllowedDomains:  append([]string(nil), opts.AllowedDomains...),
		WaitlistMode:    opts.WaitlistMode,
		Orgs:            opts.Orgs,
		DefaultRole:     opts.DefaultRole,
		MultipleRoles:   opts.MultipleRoles,
		Roles:           opts.Roles,
		RequestName:     opts.RequestName,
		RequestUsername: opts.RequestUsername,
		MinAge:          opts.MinAge,
		OfflineAccess:   opts.OfflineAccess,
		Issuer:          issuer,
		OriginKey:       opts.OriginKey,
		policy:          pol,
		httpClient:      httpClient,
		jwksCacheTTL:    ttl,
	}, nil
}

// ConfigID registers this client's configuration via POST /oauth/config and caches the returned config_id in memory.
func (c *Client) ConfigID(ctx context.Context) (string, error) {
	c.mu.Lock()
	if c.configID != "" {
		id := c.configID
		c.mu.Unlock()
		return id, nil
	}
	c.mu.Unlock()

	payload := map[string]any{
		"origin":   c.Origin,
		"waitlist": c.Waitlist,
	}
	if c.WaitlistMode == "app" {
		payload["waitlist_mode"] = "app"
	}
	if len(c.Admins) > 0 {
		payload["admins"] = c.Admins
	}
	if len(c.AllowedDomains) > 0 {
		payload["allowed_domains"] = c.AllowedDomains
	}
	if c.Orgs {
		payload["orgs"] = true
	}
	if c.DefaultRole != "" && c.DefaultRole != "member" {
		payload["default_role"] = c.DefaultRole
	}
	if c.MultipleRoles {
		payload["multiple_roles"] = true
	}
	if len(c.Roles) > 0 {
		payload["roles"] = c.Roles
	}
	if c.RequestName {
		payload["request_name"] = true
	}
	if c.RequestUsername {
		payload["request_username"] = true
	}
	if c.MinAge > 0 {
		payload["min_age"] = c.MinAge
	}

	raw, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.Issuer+"/oauth/config", bytes.NewReader(raw))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	res, err := c.httpClient.Do(req)
	if err != nil {
		return "", err
	}
	defer res.Body.Close()

	body, err := io.ReadAll(res.Body)
	if err != nil {
		return "", err
	}
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		var oe oauthErrorResponse
		_ = json.Unmarshal(body, &oe)
		code := oe.Error
		if code == "" {
			code = "config_failed"
		}
		return "", &Error{Code: code, Description: oe.ErrorDescription, StatusCode: res.StatusCode}
	}

	var out struct {
		ConfigID string `json:"config_id"`
	}
	if err := json.Unmarshal(body, &out); err != nil || out.ConfigID == "" {
		return "", &Error{Code: "config_failed", Description: "Missing config_id in response", StatusCode: res.StatusCode}
	}

	c.mu.Lock()
	c.configID = out.ConfigID
	c.mu.Unlock()
	return out.ConfigID, nil
}

func (c *Client) Policy() ComputedPolicy {
	return c.policy
}

func randomBase64URL(byteLen int) (string, error) {
	b := make([]byte, byteLen)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func (c *Client) AuthorizationURL(opts AuthURLOptions) (AuthorizationURLResult, error) {
	return c.AuthorizationURLWithContext(context.Background(), opts)
}

func (c *Client) AuthorizationURLWithContext(ctx context.Context, opts AuthURLOptions) (AuthorizationURLResult, error) {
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

	configID, err := c.ConfigID(ctx)
	if err != nil {
		return AuthorizationURLResult{}, err
	}

	verifier, err := randomBase64URL(48)
	if err != nil {
		return AuthorizationURLResult{}, err
	}
	challenge := sha256Base64URL(verifier)

	state := opts.State
	if state == "" {
		state, err = randomBase64URL(24)
		if err != nil {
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
	q.Set("config_id", configID)
	if opts.Prompt != "" {
		q.Set("prompt", opts.Prompt)
	}
	if opts.LoginHint != "" {
		q.Set("login_hint", opts.LoginHint)
	}
	if opts.MaxAge != nil {
		q.Set("max_age", fmt.Sprintf("%d", *opts.MaxAge))
	}
	if opts.OrganizationID != "" {
		q.Set("organization_id", opts.OrganizationID)
	}

	return AuthorizationURLResult{
		URL:           c.Issuer + "/oauth/authorize?" + q.Encode(),
		State:         state,
		CodeVerifier:  verifier,
		CodeChallenge: challenge,
		ConfigID:      configID,
	}, nil
}

func (c *Client) ExchangeCode(ctx context.Context, code, codeVerifier, redirectURI string) (*AuthResult, error) {
	if redirectURI == "" {
		redirectURI = c.RedirectURI
	}
	if redirectURI == "" {
		return nil, &Error{Code: "missing_redirect_uri", Description: "redirectURI is required"}
	}

	configID, err := c.ConfigID(ctx)
	if err != nil {
		return nil, err
	}

	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", redirectURI)
	form.Set("client_id", c.Origin)
	form.Set("code_verifier", codeVerifier)

	tok, err := c.postToken(ctx, form)
	if err != nil {
		return nil, err
	}
	return c.verifyAndBuild(ctx, tok, configID)
}

func (c *Client) Refresh(ctx context.Context, refreshToken string) (*AuthResult, error) {
	return c.RefreshWithOrg(ctx, refreshToken, "")
}

// RefreshWithOrg rotates a refresh token against this client's current config_id and optionally switches orgs.
func (c *Client) RefreshWithOrg(ctx context.Context, refreshToken, organizationID string) (*AuthResult, error) {
	configID, err := c.ConfigID(ctx)
	if err != nil {
		return nil, err
	}

	form := url.Values{}
	form.Set("grant_type", "refresh_token")
	form.Set("refresh_token", refreshToken)
	form.Set("client_id", c.Origin)
	form.Set("config_id", configID)
	if organizationID != "" {
		form.Set("organization_id", organizationID)
	}

	tok, err := c.postToken(ctx, form)
	if err != nil {
		return nil, err
	}
	return c.verifyAndBuild(ctx, tok, configID)
}

func (c *Client) StartDeviceLogin(ctx context.Context) (*DeviceAuth, error) {
	configID, err := c.ConfigID(ctx)
	if err != nil {
		return nil, err
	}
	scope := "openid offline_access"
	form := url.Values{}
	form.Set("client_id", c.Origin)
	form.Set("scope", scope)
	form.Set("config_id", configID)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.Issuer+"/oauth/device_authorization", strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	res, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()

	body, err := io.ReadAll(res.Body)
	if err != nil {
		return nil, err
	}
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		var oe oauthErrorResponse
		_ = json.Unmarshal(body, &oe)
		code := oe.Error
		if code == "" {
			code = "device_authorization_failed"
		}
		return nil, &Error{Code: code, Description: oe.ErrorDescription, StatusCode: res.StatusCode}
	}

	var out DeviceAuth
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, err
	}
	if out.Interval <= 0 {
		out.Interval = 2
	}
	return &out, nil
}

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
			configID, cerr := c.ConfigID(ctx)
			if cerr != nil {
				return nil, cerr
			}
			return c.verifyAndBuild(ctx, tok, configID)
		}
		var bErr *Error
		if errors.As(err, &bErr) {
			if bErr.Code == "authorization_pending" {
				if err := sleepCtx(ctx, interval); err != nil {
					return nil, err
				}
				continue
			}
			if bErr.Code == "slow_down" {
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

// LoginCLI runs RFC 8252 localhost loopback browser login using an ephemeral 127.0.0.1:0 server.
func (c *Client) LoginCLI(ctx context.Context, onURL func(authURL string)) (*AuthResult, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	defer ln.Close()

	addr := ln.Addr().(*net.TCPAddr)
	redirectURI := fmt.Sprintf("http://127.0.0.1:%d/callback", addr.Port)

	authReq, err := c.AuthorizationURLWithContext(ctx, AuthURLOptions{RedirectURI: redirectURI})
	if err != nil {
		return nil, err
	}

	type cbResult struct {
		code string
		err  error
	}
	ch := make(chan cbResult, 1)

	mux := http.NewServeMux()
	mux.HandleFunc("/callback", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if errParam := q.Get("error"); errParam != "" {
			desc := q.Get("error_description")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = fmt.Fprintf(w, "Sign-in failed: %s", errParam)
			select {
			case ch <- cbResult{err: &Error{Code: errParam, Description: desc}}:
			default:
			}
			return
		}
		if q.Get("state") != authReq.State {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte("State mismatch"))
			select {
			case ch <- cbResult{err: &Error{Code: "state_mismatch", Description: "OAuth state mismatch"}}:
			default:
			}
			return
		}
		code := q.Get("code")
		if code == "" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte("Missing code"))
			select {
			case ch <- cbResult{err: &Error{Code: "missing_code", Description: "Missing authorization code"}}:
			default:
			}
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte("<h1>Signed in</h1><p>You can close this tab and return to your terminal.</p>"))
		select {
		case ch <- cbResult{code: code}:
		default:
		}
	})

	srv := &http.Server{Handler: mux}
	go func() {
		_ = srv.Serve(ln)
	}()
	defer func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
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
		return c.ExchangeCode(ctx, res.code, authReq.CodeVerifier, redirectURI)
	}
}

func (c *Client) UserInfo(ctx context.Context, accessToken string) (*UserInfo, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.Issuer+"/oauth/userinfo", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/json")

	res, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()

	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return nil, &Error{Code: "userinfo_failed", Description: "Failed to fetch userinfo", StatusCode: res.StatusCode}
	}
	var info UserInfo
	if err := json.NewDecoder(res.Body).Decode(&info); err != nil {
		return nil, err
	}
	return &info, nil
}

func (c *Client) Revoke(ctx context.Context, token string) error {
	form := url.Values{}
	form.Set("token", token)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.Issuer+"/oauth/revoke", strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	res, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return &Error{Code: "revoke_failed", Description: "Failed to revoke token", StatusCode: res.StatusCode}
	}
	return nil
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

// ---------------------------------------------------------------------------
// Organizations, Memberships, Roles & Invitations API
// ---------------------------------------------------------------------------

func (c *Client) apiJSON(ctx context.Context, accessToken, method, path string, reqBody any, out any) error {
	var bodyBytes []byte
	var bodyReader io.Reader
	if reqBody != nil {
		b, err := json.Marshal(reqBody)
		if err != nil {
			return err
		}
		bodyBytes = b
		bodyReader = bytes.NewReader(b)
	}
	fullURL := c.Issuer + path
	req, err := http.NewRequestWithContext(ctx, method, fullURL, bodyReader)
	if err != nil {
		return err
	}
	if accessToken != "" {
		req.Header.Set("Authorization", "Bearer "+accessToken)
	} else if c.OriginKey != nil {
		pqToken, err := SignAppAuthToken(SignAppAuthTokenParams{
			Origin:                 c.Origin,
			Issuer:                 c.Issuer,
			Kid:                    c.OriginKey.Kid,
			Seed:                   c.OriginKey.Seed,
			Method:                 method,
			URL:                    fullURL,
			Body:                   bodyBytes,
			IncludePublicKeyHeader: c.OriginKey.IncludePublicKeyHeader,
		})
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", PQAuthScheme+" "+pqToken)
	} else {
		return &Error{
			Code:        "unauthorized",
			Description: "Provide either a Bearer accessToken or configure OriginKey (ML-DSA-65) on Client",
		}
	}
	req.Header.Set("Accept", "application/json")
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()

	raw, err := io.ReadAll(res.Body)
	if err != nil {
		return err
	}
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		var oe oauthErrorResponse
		_ = json.Unmarshal(raw, &oe)
		code := oe.Error
		if code == "" {
			code = "api_error"
		}
		return &Error{Code: code, Description: oe.ErrorDescription, StatusCode: res.StatusCode}
	}
	if out != nil && len(raw) > 0 {
		return json.Unmarshal(raw, out)
	}
	return nil
}

func (c *Client) ListOrgs(ctx context.Context, accessToken string) ([]UserOrgEntry, error) {
	var resp struct {
		Data []UserOrgEntry `json:"data"`
	}
	if err := c.apiJSON(ctx, accessToken, http.MethodGet, "/api/v1/orgs", nil, &resp); err != nil {
		return nil, err
	}
	return resp.Data, nil
}

func (c *Client) CreateOrg(ctx context.Context, accessToken string, params CreateOrgParams) (*OrgWithMembership, error) {
	var out OrgWithMembership
	if err := c.apiJSON(ctx, accessToken, http.MethodPost, "/api/v1/orgs", params, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) GetOrg(ctx context.Context, accessToken, orgID string) (*OrgWithMembership, error) {
	var out OrgWithMembership
	if err := c.apiJSON(ctx, accessToken, http.MethodGet, "/api/v1/orgs/"+url.PathEscape(orgID), nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) UpdateOrg(ctx context.Context, accessToken, orgID string, params UpdateOrgParams) (*Organization, error) {
	var out Organization
	if err := c.apiJSON(ctx, accessToken, http.MethodPatch, "/api/v1/orgs/"+url.PathEscape(orgID), params, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) DeleteOrg(ctx context.Context, accessToken, orgID string) error {
	return c.apiJSON(ctx, accessToken, http.MethodDelete, "/api/v1/orgs/"+url.PathEscape(orgID), nil, nil)
}

func (c *Client) ListOrgMembers(ctx context.Context, accessToken, orgID string) ([]OrgMember, error) {
	var resp struct {
		Data []OrgMember `json:"data"`
	}
	if err := c.apiJSON(ctx, accessToken, http.MethodGet, "/api/v1/orgs/"+url.PathEscape(orgID)+"/members", nil, &resp); err != nil {
		return nil, err
	}
	return resp.Data, nil
}

func (c *Client) AddOrgMember(ctx context.Context, accessToken, orgID string, params AddOrgMemberParams) (*OrgMember, error) {
	var out OrgMember
	if err := c.apiJSON(ctx, accessToken, http.MethodPost, "/api/v1/orgs/"+url.PathEscape(orgID)+"/members", params, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) UpdateOrgMember(ctx context.Context, accessToken, orgID, memberID string, params UpdateOrgMemberParams) (*OrgMember, error) {
	var out OrgMember
	path := "/api/v1/orgs/" + url.PathEscape(orgID) + "/members/" + url.PathEscape(memberID)
	if err := c.apiJSON(ctx, accessToken, http.MethodPatch, path, params, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) RemoveOrgMember(ctx context.Context, accessToken, orgID, memberID string) error {
	path := "/api/v1/orgs/" + url.PathEscape(orgID) + "/members/" + url.PathEscape(memberID)
	return c.apiJSON(ctx, accessToken, http.MethodDelete, path, nil, nil)
}

func (c *Client) ListOrgRoles(ctx context.Context, accessToken, orgID string) (*OrgRolesList, error) {
	var out OrgRolesList
	if err := c.apiJSON(ctx, accessToken, http.MethodGet, "/api/v1/orgs/"+url.PathEscape(orgID)+"/roles", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) UpsertOrgRole(ctx context.Context, accessToken, orgID string, params UpsertOrgRoleParams) (*Role, error) {
	var out Role
	if err := c.apiJSON(ctx, accessToken, http.MethodPost, "/api/v1/orgs/"+url.PathEscape(orgID)+"/roles", params, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) DeleteOrgRole(ctx context.Context, accessToken, orgID, slug string) error {
	path := "/api/v1/orgs/" + url.PathEscape(orgID) + "/roles/" + url.PathEscape(slug)
	return c.apiJSON(ctx, accessToken, http.MethodDelete, path, nil, nil)
}

func (c *Client) ListOrgInvitations(ctx context.Context, accessToken, orgID string) ([]OrgInvitation, error) {
	var resp struct {
		Data []OrgInvitation `json:"data"`
	}
	if err := c.apiJSON(ctx, accessToken, http.MethodGet, "/api/v1/orgs/"+url.PathEscape(orgID)+"/invitations", nil, &resp); err != nil {
		return nil, err
	}
	return resp.Data, nil
}

func (c *Client) CreateOrgInvitation(ctx context.Context, accessToken, orgID string, params CreateOrgInvitationParams) (*OrgInvitation, error) {
	var out OrgInvitation
	if err := c.apiJSON(ctx, accessToken, http.MethodPost, "/api/v1/orgs/"+url.PathEscape(orgID)+"/invitations", params, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) RevokeOrgInvitation(ctx context.Context, accessToken, orgID, invitationID string) error {
	path := "/api/v1/orgs/" + url.PathEscape(orgID) + "/invitations/" + url.PathEscape(invitationID)
	return c.apiJSON(ctx, accessToken, http.MethodDelete, path, nil, nil)
}

// ---------------------------------------------------------------------------
// Post-Quantum (NIST FIPS 204 ML-DSA-65) Origin Claiming & `Bouncer-PQ` Auth
// ---------------------------------------------------------------------------

func decodePQSeed(raw string) ([]byte, error) {
	trimmed := strings.TrimSpace(raw)
	if strings.HasPrefix(trimmed, PQSeedPrefix) {
		trimmed = strings.TrimPrefix(trimmed, PQSeedPrefix)
	}
	seed, err := base64.RawURLEncoding.DecodeString(trimmed)
	if err != nil || len(seed) != mldsa.PrivateKeySize {
		return nil, &Error{
			Code:        "invalid_config",
			Description: fmt.Sprintf("ML-DSA-65 seed must decode to exactly %d bytes", mldsa.PrivateKeySize),
		}
	}
	return seed, nil
}

// GenerateOriginKeyPair generates a new Post-Quantum NIST FIPS 204 ML-DSA-65 keypair.
func GenerateOriginKeyPair(kid string) (*OriginKeyPair, error) {
	seed := make([]byte, mldsa.PrivateKeySize)
	if _, err := io.ReadFull(rand.Reader, seed); err != nil {
		return nil, err
	}
	return DeriveOriginKeyPair(PQSeedPrefix+base64.RawURLEncoding.EncodeToString(seed), kid)
}

// DeriveOriginKeyPair deterministically derives an ML-DSA-65 origin keypair from a 32-byte `bqs_...` seed.
func DeriveOriginKeyPair(seedStr, kid string) (*OriginKeyPair, error) {
	seed, err := decodePQSeed(seedStr)
	if err != nil {
		return nil, err
	}
	sk, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
	if err != nil {
		return nil, err
	}
	pubBytes := sk.PublicKey().Bytes()
	pubB64 := base64.RawURLEncoding.EncodeToString(pubBytes)
	pubSum := sha256.Sum256(pubBytes)
	pubSHA := base64.RawURLEncoding.EncodeToString(pubSum[:])
	resolvedKid := strings.TrimSpace(kid)
	if resolvedKid == "" {
		resolvedKid = "pq_" + pubSHA[:12]
	}
	return &OriginKeyPair{
		Alg:             PQAlg,
		Kid:             resolvedKid,
		Seed:            PQSeedPrefix + base64.RawURLEncoding.EncodeToString(seed),
		PublicKey:       pubB64,
		PublicKeySHA256: pubSHA,
		WellKnownKey: WellKnownPQKey{
			Kid:       resolvedKid,
			Alg:       PQAlg,
			Use:       "sig",
			PublicKey: pubB64,
		},
		DNSTxtRecord: fmt.Sprintf("v=bouncer1; alg=%s; kid=%s; pk_sha256=%s", PQAlg, resolvedKid, pubSHA),
	}, nil
}

type SignAppAuthTokenParams struct {
	Origin                 string
	Issuer                 string
	Kid                    string
	Seed                   string
	Method                 string
	URL                    string
	Body                   []byte
	ActSub                 string
	IncludePublicKeyHeader bool
	TTLSec                 int64
}

// SignAppAuthToken signs a short-lived, single-use, request-bound NIST FIPS 204 ML-DSA-65
// assertion (`Authorization: Bouncer-PQ <token>`) binding HTTP method (`htm`), URL (`htu`), and body SHA-256 (`bh`).
func SignAppAuthToken(params SignAppAuthTokenParams) (string, error) {
	seed, err := decodePQSeed(params.Seed)
	if err != nil {
		return "", err
	}
	sk, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
	if err != nil {
		return "", err
	}
	parsedURL, err := url.Parse(params.URL)
	if err != nil || parsedURL.Scheme == "" || parsedURL.Host == "" {
		return "", &Error{Code: "invalid_config", Description: "invalid URL for SignAppAuthToken"}
	}
	htu := parsedURL.Scheme + "://" + parsedURL.Host + parsedURL.Path
	issuer := strings.TrimRight(params.Issuer, "/")
	if issuer == "" {
		issuer = DefaultIssuer
	}
	ttl := params.TTLSec
	if ttl <= 0 || ttl > 120 {
		ttl = 60
	}
	jti, err := randomBase64URL(18)
	if err != nil {
		return "", err
	}
	bodySum := sha256.Sum256(params.Body)
	bh := base64.RawURLEncoding.EncodeToString(bodySum[:])
	now := time.Now().Unix()

	header := map[string]any{
		"alg": PQAlg,
		"typ": "bouncer-app-auth+jwt",
		"kid": params.Kid,
	}
	if params.IncludePublicKeyHeader {
		header["pk"] = base64.RawURLEncoding.EncodeToString(sk.PublicKey().Bytes())
	}
	payload := map[string]any{
		"iss": params.Origin,
		"aud": issuer,
		"iat": now,
		"exp": now + ttl,
		"jti": jti,
		"htm": strings.ToUpper(params.Method),
		"htu": htu,
		"bh":  bh,
	}
	if params.ActSub != "" {
		payload["act_sub"] = params.ActSub
	}

	hBytes, err := json.Marshal(header)
	if err != nil {
		return "", err
	}
	pBytes, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	signingInput := base64.RawURLEncoding.EncodeToString(hBytes) + "." + base64.RawURLEncoding.EncodeToString(pBytes)
	sig, err := sk.Sign(nil, []byte(signingInput), nil)
	if err != nil {
		return "", err
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// WellKnownBouncerJSON builds the JSON document to serve at `https://<origin>/.well-known/bouncer.json`.
func (c *Client) WellKnownBouncerJSON() (map[string]any, error) {
	keys := []WellKnownPQKey{}
	if c.OriginKey != nil {
		kp, err := DeriveOriginKeyPair(c.OriginKey.Seed, c.OriginKey.Kid)
		if err != nil {
			return nil, err
		}
		keys = append(keys, kp.WellKnownKey)
	}
	doc := map[string]any{
		"version": 1,
		"issuer":  c.Issuer,
		"keys":    keys,
	}
	if c.OriginKey != nil && c.OriginKey.RequirePQAppAuth {
		doc["require_pq_app_auth"] = true
	}
	if c.Orgs {
		doc["orgs"] = true
	}
	if c.DefaultRole != "" && c.DefaultRole != "member" {
		doc["default_role"] = c.DefaultRole
	}
	if c.MultipleRoles {
		doc["multiple_roles"] = true
	}
	if len(c.Roles) > 0 {
		doc["roles"] = c.Roles
	}
	return doc, nil
}

// VerifyOrigin cryptographically claims and verifies this origin with Bouncer using ML-DSA-65.
func (c *Client) VerifyOrigin(ctx context.Context) (*OriginVerificationResult, error) {
	if c.OriginKey == nil {
		return nil, &Error{
			Code:        "invalid_config",
			Description: "OriginKey (ML-DSA-65) must be configured on Client to call VerifyOrigin",
		}
	}
	var out OriginVerificationResult
	if err := c.apiJSON(ctx, "", http.MethodPost, "/api/v1/origin/verify", map[string]any{}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// VerifyIDToken verifies a Post-Quantum ML-DSA-65 ID token JWT against cached JWKS (iss, aud, exp).
func (c *Client) VerifyIDToken(ctx context.Context, idToken string) (*IDTokenClaims, error) {
	return c.verifyIDTokenWithConfig(ctx, idToken, "")
}

// Introspect asks Bouncer (POST /oauth/introspect, RFC 7662) whether token is active for
// resource: your RFC 8707 resource URI, or your origin for tokens issued without one. Works for
// opaque and JWT access tokens; a revoked token stops being active within about a minute.
func (c *Client) Introspect(ctx context.Context, token, resource string) (*IntrospectionResult, error) {
	form := url.Values{}
	form.Set("token", token)
	form.Set("resource", resource)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.Issuer+"/oauth/introspect", strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	res, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	if err != nil {
		return nil, err
	}
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		var oe oauthErrorResponse
		_ = json.Unmarshal(body, &oe)
		code := oe.Error
		if code == "" {
			code = "introspection_failed"
		}
		return nil, &Error{Code: code, Description: oe.ErrorDescription, StatusCode: res.StatusCode}
	}
	var out IntrospectionResult
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// canonicalOrigin returns raw's origin as Bouncer writes it (lowercase scheme and host, no
// default port), or false if raw is not an absolute http(s) URL.
func canonicalOrigin(raw string) (string, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return "", false
	}
	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Hostname())
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if port := u.Port(); port != "" && !(scheme == "https" && port == "443") && !(scheme == "http" && port == "80") {
		host += ":" + port
	}
	return scheme + "://" + host, true
}

// isSameOriginClientToken reports whether an origin client (client_id is an exact origin)
// obtained this token for an audience on that same origin. Its roles then come from whatever
// config_id the authorization request named, so they are trustworthy only under the app's own
// config. Tokens for another origin's resource carry the policy that resource publishes.
func isSameOriginClientToken(claims *AccessTokenClaims) bool {
	clientOrigin, ok := canonicalOrigin(claims.ClientID)
	if !ok || clientOrigin != claims.ClientID {
		return false
	}
	var auds []string
	switch v := claims.Aud.(type) {
	case string:
		auds = []string{v}
	case []any:
		for _, a := range v {
			if s, ok := a.(string); ok {
				auds = append(auds, s)
			}
		}
	}
	for _, aud := range auds {
		if o, ok := canonicalOrigin(aud); ok && o == clientOrigin {
			return true
		}
	}
	return false
}

// isJWT reports whether token is a JWT rather than an opaque `bat_...` token (base64url has no '.').
func isJWT(token string) bool {
	return strings.Count(token, ".") == 2
}

// VerifyAccessToken verifies a Bouncer access token issued for opts.Resource / opts.Audience:
// ML-DSA-65 `at+jwt` tokens offline against cached JWKS, opaque tokens by introspection.
// A token an origin client obtained for its own origin must also carry this client's config_id
// (whatever opts.ExpectedConfigID says), since its roles come from the config_id named in the
// authorization request, which anyone can choose.
func (c *Client) VerifyAccessToken(ctx context.Context, accessToken string, opts VerifyAccessTokenOptions) (*AccessTokenClaims, error) {
	var claims *AccessTokenClaims
	var err error
	if isJWT(accessToken) {
		claims, err = c.verifyJWTAccessToken(ctx, accessToken, opts)
	} else {
		claims, err = c.verifyOpaqueAccessToken(ctx, accessToken, opts)
	}
	if err != nil {
		return nil, err
	}
	if isSameOriginClientToken(claims) {
		configID, err := c.ConfigID(ctx)
		if err != nil {
			return nil, err
		}
		if claims.ConfigID != configID {
			return nil, &Error{
				Code:        "config_mismatch",
				Description: fmt.Sprintf("Access token config_id mismatch: expected %q, got %q (refresh to pick up a new config)", configID, claims.ConfigID),
			}
		}
	}
	return claims, nil
}

func (c *Client) verifyJWTAccessToken(ctx context.Context, accessToken string, opts VerifyAccessTokenOptions) (*AccessTokenClaims, error) {
	doc, err := c.getJWKS(ctx, false)
	if err != nil {
		return nil, err
	}
	claims, err := verifyMLDSA65AccessToken(accessToken, doc, c.Issuer, opts, time.Now())
	if err != nil {
		var bErr *Error
		if errors.As(err, &bErr) && bErr.Code == "unknown_kid" {
			doc, err = c.getJWKS(ctx, true)
			if err != nil {
				return nil, err
			}
			return verifyMLDSA65AccessToken(accessToken, doc, c.Issuer, opts, time.Now())
		}
		return nil, err
	}
	return claims, nil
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
			if err := checkAccessTokenClaims(&res.AccessTokenClaims, c.Issuer, perResource, time.Now()); err != nil {
				return nil, err
			}
			return &res.AccessTokenClaims, nil
		}
	}
	return nil, &Error{
		Code:        "invalid_token",
		Description: "Access token is not active: unknown, expired, revoked, or issued for another resource",
		StatusCode:  401,
	}
}

func (c *Client) verifyIDTokenWithConfig(ctx context.Context, idToken, expectedConfigID string) (*IDTokenClaims, error) {
	doc, err := c.getJWKS(ctx, false)
	if err != nil {
		return nil, err
	}
	claims, err := verifyMLDSA65JWT(idToken, doc, c.Issuer, c.Origin, expectedConfigID, time.Now())
	if err != nil {
		var bErr *Error
		if errors.As(err, &bErr) && bErr.Code == "unknown_kid" {
			doc, err = c.getJWKS(ctx, true)
			if err != nil {
				return nil, err
			}
			return verifyMLDSA65JWT(idToken, doc, c.Issuer, c.Origin, expectedConfigID, time.Now())
		}
		return nil, err
	}
	return claims, nil
}

func (c *Client) postToken(ctx context.Context, form url.Values) (*tokenResponse, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.Issuer+"/oauth/token", strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	res, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()

	body, err := io.ReadAll(res.Body)
	if err != nil {
		return nil, err
	}
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		var oe oauthErrorResponse
		_ = json.Unmarshal(body, &oe)
		code := oe.Error
		if code == "" {
			code = "token_exchange_failed"
		}
		return nil, &Error{Code: code, Description: oe.ErrorDescription, StatusCode: res.StatusCode}
	}

	var tok tokenResponse
	if err := json.Unmarshal(body, &tok); err != nil {
		return nil, err
	}
	return &tok, nil
}

func (c *Client) verifyAndBuild(ctx context.Context, tok *tokenResponse, expectedConfigID string) (*AuthResult, error) {
	claims, err := c.verifyIDTokenWithConfig(ctx, tok.IDToken, expectedConfigID)
	if err != nil {
		return nil, err
	}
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
	isAdmin := role == "admin"
	for _, r := range roles {
		if r == "admin" {
			isAdmin = true
			break
		}
	}
	if c.MinAge > 0 && (!claims.AgeVerified || claims.MinAgeVerified < c.MinAge) {
		return nil, &Error{
			Code:        "age_not_verified",
			Description: fmt.Sprintf("ID token did not verify required minimum age (%d+)", c.MinAge),
		}
	}
	return &AuthResult{
		User: User{
			Sub:            claims.Sub,
			Role:           role,
			Roles:          roles,
			Permissions:    perms,
			IsAdmin:        isAdmin,
			Waitlisted:     claims.Waitlisted,
			OrgID:          claims.OrgID,
			OrgName:        claims.OrgName,
			FirstName:      claims.GivenName,
			LastName:       claims.FamilyName,
			Name:           claims.Name,
			Username:       claims.PreferredUsername,
			AgeVerified:    claims.AgeVerified,
			MinAgeVerified: claims.MinAgeVerified,
		},
		Claims:       *claims,
		IDToken:      tok.IDToken,
		AccessToken:  tok.AccessToken,
		RefreshToken: tok.RefreshToken,
		ExpiresIn:    tok.ExpiresIn,
		Scope:        tok.Scope,
	}, nil
}

func (c *Client) getJWKS(ctx context.Context, force bool) (*jwksDoc, error) {
	c.mu.Lock()
	if !force && c.jwksCache != nil && time.Since(c.jwksAt) < c.jwksCacheTTL {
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

	res, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return nil, &Error{Code: "jwks_failed", Description: "Failed to fetch JWKS", StatusCode: res.StatusCode}
	}
	var doc jwksDoc
	if err := json.NewDecoder(res.Body).Decode(&doc); err != nil {
		return nil, err
	}

	c.mu.Lock()
	c.jwksCache = &doc
	c.jwksAt = time.Now()
	c.mu.Unlock()
	return &doc, nil
}

func verifyMLDSA65Signature(token string, doc *jwksDoc) (header struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
	Kid string `json:"kid"`
}, payloadBytes []byte, err error) {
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

	var matched *jwkKey
	for i := range doc.Keys {
		k := &doc.Keys[i]
		if header.Kid == "" || k.Kid == header.Kid {
			matched = k
			break
		}
	}
	if matched == nil {
		return header, nil, &Error{Code: "unknown_kid", Description: "Signing key not found in JWKS"}
	}
	if matched.Kty != "AKP" || matched.Alg != PQAlg || matched.Pub == "" {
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

	payloadBytes, err = base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return header, nil, &Error{Code: "invalid_token", Description: "Invalid JWT payload encoding"}
	}
	return header, payloadBytes, nil
}

func verifyMLDSA65JWT(
	token string,
	doc *jwksDoc,
	expectedIssuer string,
	expectedAudience string,
	expectedConfigID string,
	now time.Time,
) (*IDTokenClaims, error) {
	_, payloadBytes, err := verifyMLDSA65Signature(token, doc)
	if err != nil {
		return nil, err
	}

	var claims IDTokenClaims
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return nil, &Error{Code: "invalid_token", Description: "Invalid JWT payload JSON"}
	}

	if claims.Iss != strings.TrimRight(expectedIssuer, "/") {
		return nil, &Error{Code: "invalid_issuer", Description: "ID token issuer mismatch"}
	}
	if !audienceMatches(claims.Aud, expectedAudience) {
		return nil, &Error{Code: "invalid_audience", Description: "ID token audience mismatch"}
	}
	if expectedConfigID != "" && claims.ConfigID != expectedConfigID {
		return nil, &Error{
			Code:        "config_mismatch",
			Description: fmt.Sprintf("ID token config_id mismatch: expected %q, got %q", expectedConfigID, claims.ConfigID),
		}
	}

	nowSec := now.Unix()
	const skew = 60
	if claims.Exp+skew < nowSec {
		return nil, &Error{Code: "token_expired", Description: "ID token has expired"}
	}
	if claims.Iat > 0 && claims.Iat-skew > nowSec {
		return nil, &Error{Code: "invalid_token", Description: "ID token issued in the future"}
	}

	return &claims, nil
}

func verifyMLDSA65AccessToken(
	token string,
	doc *jwksDoc,
	expectedIssuer string,
	opts VerifyAccessTokenOptions,
	now time.Time,
) (*AccessTokenClaims, error) {
	header, payloadBytes, err := verifyMLDSA65Signature(token, doc)
	if err != nil {
		return nil, err
	}

	normTyp := strings.ToLower(header.Typ)
	if normTyp != "at+jwt" && normTyp != "application/at+jwt" {
		return nil, &Error{Code: "invalid_token", Description: fmt.Sprintf("Invalid access token typ %q (expected at+jwt)", header.Typ)}
	}

	var claims AccessTokenClaims
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return nil, &Error{Code: "invalid_token", Description: "Invalid access token payload JSON"}
	}
	if err := checkAccessTokenClaims(&claims, expectedIssuer, opts, now); err != nil {
		return nil, err
	}
	return &claims, nil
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
	if opts.ExpectedConfigID != "" && claims.ConfigID != opts.ExpectedConfigID {
		return &Error{
			Code:        "config_mismatch",
			Description: fmt.Sprintf("Access token config_id mismatch: expected %q, got %q", opts.ExpectedConfigID, claims.ConfigID),
		}
	}
	if opts.ExpectedAdminHashes != nil && claims.AdminHash != "" && !slices.Contains(opts.ExpectedAdminHashes, claims.AdminHash) {
		return &Error{Code: "policy_mismatch", Description: "Access token admin_hash is not in this client's configured admins list"}
	}

	nowSec := now.Unix()
	const skew = 60
	if claims.Exp+skew < nowSec {
		return &Error{Code: "token_expired", Description: "Access token has expired"}
	}
	if claims.Iat > 0 && claims.Iat-skew > nowSec {
		return &Error{Code: "invalid_token", Description: "Access token issued in the future"}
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
				StatusCode:  403,
			}
		}
	}
	return nil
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
