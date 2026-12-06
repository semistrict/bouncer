package bouncer

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// appTokenRefreshMargin is how long before expiry a cached app token is replaced.
const appTokenRefreshMargin = 60 * time.Second

// appTokenCall is an in-flight app token request that concurrent callers share.
type appTokenCall struct {
	done  chan struct{}
	token string
	err   error
}

// AppToken returns an app token (`bapp_…`) for the management API, obtained with the
// client_credentials grant and a client assertion. It is cached until shortly before it expires;
// concurrent callers share one request, and failures are not cached.
func (c *Client) AppToken(ctx context.Context) (string, error) {
	if c.signer == nil {
		return "", errRequiresOriginKey("AppToken")
	}
	for {
		c.appTokenMu.Lock()
		if c.appToken != "" && c.now().Before(c.appTokenExpires) {
			tok := c.appToken
			c.appTokenMu.Unlock()
			return tok, nil
		}
		if call := c.appTokenCall; call != nil {
			c.appTokenMu.Unlock()
			select {
			case <-call.done:
			case <-ctx.Done():
				return "", ctx.Err()
			}
			// The caller that issued the request gave up; try again with our own context.
			if isContextErr(call.err) && ctx.Err() == nil {
				continue
			}
			return call.token, call.err
		}
		call := &appTokenCall{done: make(chan struct{})}
		c.appTokenCall = call
		c.appTokenMu.Unlock()

		tok, expires, err := c.fetchAppToken(ctx)

		c.appTokenMu.Lock()
		c.appTokenCall = nil
		if err == nil {
			c.appToken, c.appTokenExpires = tok, expires
		}
		call.token, call.err = tok, err
		close(call.done)
		c.appTokenMu.Unlock()
		return tok, err
	}
}

func isContextErr(err error) bool {
	return errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}

// invalidateAppToken drops tok from the cache if it is still the cached token.
func (c *Client) invalidateAppToken(tok string) {
	c.appTokenMu.Lock()
	if c.appToken == tok {
		c.appToken = ""
	}
	c.appTokenMu.Unlock()
}

func (c *Client) fetchAppToken(ctx context.Context) (string, time.Time, error) {
	form := url.Values{}
	form.Set("grant_type", "client_credentials")
	if err := c.setClientAuth(form); err != nil {
		return "", time.Time{}, err
	}
	issuedAt := c.now()
	tok, err := c.postToken(ctx, form)
	if err != nil {
		return "", time.Time{}, err
	}
	if tok.AccessToken == "" || tok.ExpiresIn <= 0 {
		return "", time.Time{}, &Error{Code: "token_exchange_failed", Description: "client_credentials response lacks access_token or expires_in"}
	}
	expires := issuedAt.Add(time.Duration(tok.ExpiresIn)*time.Second - appTokenRefreshMargin)
	return tok.AccessToken, expires, nil
}

// ActSubHeader names the user a management call acts for.
const ActSubHeader = "Bouncer-Act-Sub"

// CallOption configures one management API call.
type CallOption func(*callOptions)

type callOptions struct {
	actSub    string
	hasActSub bool
}

// ActingUser makes a management call act for the user with this (pairwise) sub instead of as
// the app itself. Bouncer then applies that user's memberships and roles.
func ActingUser(sub string) CallOption {
	return func(o *callOptions) { o.actSub, o.hasActSub = sub, true }
}

// apiJSON calls the management API with the app token, retrying once with a fresh token on 401.
func (c *Client) apiJSON(ctx context.Context, method, path string, reqBody any, out any, opts []CallOption) error {
	var co callOptions
	for _, opt := range opts {
		opt(&co)
	}
	// An empty sub (e.g. a missing session subject) must never fall back to acting as the app.
	if co.hasActSub && strings.TrimSpace(co.actSub) == "" {
		return &Error{Code: "invalid_request", Description: "ActingUser needs a non-empty pairwise sub"}
	}
	var body []byte
	if reqBody != nil {
		b, err := json.Marshal(reqBody)
		if err != nil {
			return err
		}
		body = b
	}
	return c.withAppToken(ctx, func(tok string) error {
		var bodyReader io.Reader
		if body != nil {
			bodyReader = bytes.NewReader(body)
		}
		req, err := http.NewRequestWithContext(ctx, method, c.Issuer+path, bodyReader)
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Accept", "application/json")
		if co.hasActSub {
			req.Header.Set(ActSubHeader, co.actSub)
		}
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		return c.doJSON(req, "api_error", out)
	})
}

// withAppToken runs call with the cached app token, and once more with a fresh one if Bouncer
// rejects it with 401 (revoked, or its signing kid was unpublished).
func (c *Client) withAppToken(ctx context.Context, call func(appToken string) error) error {
	for attempt := 0; ; attempt++ {
		tok, err := c.AppToken(ctx)
		if err != nil {
			return err
		}
		err = call(tok)
		var bErr *Error
		if attempt == 0 && errors.As(err, &bErr) && bErr.StatusCode == http.StatusUnauthorized {
			c.invalidateAppToken(tok)
			continue
		}
		return err
	}
}

// ---------------------------------------------------------------------------
// Organizations, Memberships, Roles & Invitations (management API, app token)
// ---------------------------------------------------------------------------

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

// OrgWithMembership is an organization and, when the API reports one, a membership in it.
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
	// AdminEmail, when set, is added as the organization's first admin.
	AdminEmail string `json:"admin_email,omitempty"`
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

func orgPath(orgID string, rest ...string) string {
	p := "/api/v1/orgs/" + url.PathEscape(orgID)
	for _, seg := range rest {
		p += "/" + url.PathEscape(seg)
	}
	return p
}

// apiCall runs one management API call and decodes its response into a new T.
func apiCall[T any](ctx context.Context, c *Client, method, path string, body any, opts []CallOption) (*T, error) {
	var out T
	if err := c.apiJSON(ctx, method, path, body, &out, opts); err != nil {
		return nil, err
	}
	return &out, nil
}

// apiList runs a management API list call and returns its data array.
func apiList[T any](ctx context.Context, c *Client, path string, opts []CallOption) ([]T, error) {
	resp, err := apiCall[struct {
		Data []T `json:"data"`
	}](ctx, c, http.MethodGet, path, nil, opts)
	if err != nil {
		return nil, err
	}
	return resp.Data, nil
}

// UserOrgEntry is one organization in ListOrgs.
type UserOrgEntry struct {
	Organization Organization `json:"organization"`
	// Membership is the acting user's (see ActingUser); nil when the call acts as the app.
	Membership *OrgMembershipSummary `json:"membership"`
}

// ListOrgs lists the app's organizations.
func (c *Client) ListOrgs(ctx context.Context, opts ...CallOption) ([]UserOrgEntry, error) {
	return apiList[UserOrgEntry](ctx, c, "/api/v1/orgs", opts)
}

func (c *Client) CreateOrg(ctx context.Context, params CreateOrgParams, opts ...CallOption) (*OrgWithMembership, error) {
	return apiCall[OrgWithMembership](ctx, c, http.MethodPost, "/api/v1/orgs", params, opts)
}

func (c *Client) GetOrg(ctx context.Context, orgID string, opts ...CallOption) (*OrgWithMembership, error) {
	return apiCall[OrgWithMembership](ctx, c, http.MethodGet, orgPath(orgID), nil, opts)
}

func (c *Client) UpdateOrg(ctx context.Context, orgID string, params UpdateOrgParams, opts ...CallOption) (*Organization, error) {
	return apiCall[Organization](ctx, c, http.MethodPatch, orgPath(orgID), params, opts)
}

func (c *Client) DeleteOrg(ctx context.Context, orgID string, opts ...CallOption) error {
	return c.apiJSON(ctx, http.MethodDelete, orgPath(orgID), nil, nil, opts)
}

func (c *Client) ListOrgMembers(ctx context.Context, orgID string, opts ...CallOption) ([]OrgMember, error) {
	return apiList[OrgMember](ctx, c, orgPath(orgID, "members"), opts)
}

func (c *Client) AddOrgMember(ctx context.Context, orgID string, params AddOrgMemberParams, opts ...CallOption) (*OrgMember, error) {
	return apiCall[OrgMember](ctx, c, http.MethodPost, orgPath(orgID, "members"), params, opts)
}

func (c *Client) UpdateOrgMember(ctx context.Context, orgID, memberID string, params UpdateOrgMemberParams, opts ...CallOption) (*OrgMember, error) {
	return apiCall[OrgMember](ctx, c, http.MethodPatch, orgPath(orgID, "members", memberID), params, opts)
}

func (c *Client) RemoveOrgMember(ctx context.Context, orgID, memberID string, opts ...CallOption) error {
	return c.apiJSON(ctx, http.MethodDelete, orgPath(orgID, "members", memberID), nil, nil, opts)
}

func (c *Client) ListOrgRoles(ctx context.Context, orgID string, opts ...CallOption) (*OrgRolesList, error) {
	return apiCall[OrgRolesList](ctx, c, http.MethodGet, orgPath(orgID, "roles"), nil, opts)
}

func (c *Client) UpsertOrgRole(ctx context.Context, orgID string, params UpsertOrgRoleParams, opts ...CallOption) (*Role, error) {
	return apiCall[Role](ctx, c, http.MethodPost, orgPath(orgID, "roles"), params, opts)
}

func (c *Client) DeleteOrgRole(ctx context.Context, orgID, slug string, opts ...CallOption) error {
	return c.apiJSON(ctx, http.MethodDelete, orgPath(orgID, "roles", slug), nil, nil, opts)
}

func (c *Client) ListOrgInvitations(ctx context.Context, orgID string, opts ...CallOption) ([]OrgInvitation, error) {
	return apiList[OrgInvitation](ctx, c, orgPath(orgID, "invitations"), opts)
}

func (c *Client) CreateOrgInvitation(ctx context.Context, orgID string, params CreateOrgInvitationParams, opts ...CallOption) (*OrgInvitation, error) {
	return apiCall[OrgInvitation](ctx, c, http.MethodPost, orgPath(orgID, "invitations"), params, opts)
}

func (c *Client) RevokeOrgInvitation(ctx context.Context, orgID, invitationID string, opts ...CallOption) error {
	return c.apiJSON(ctx, http.MethodDelete, orgPath(orgID, "invitations", invitationID), nil, nil, opts)
}
