package bouncer

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
)

const (
	// PolicyVersion is the version ("v") of the policy plaintext this SDK writes.
	PolicyVersion = 1

	// PolicySealAlg is the sealed-policy algorithm: ML-KEM-768 encapsulation, HKDF-SHA256,
	// AES-256-GCM.
	PolicySealAlg = "ML-KEM-768+A256GCM"

	// PolicySealInfoPrefix prefixes the origin in the HKDF info of a sealed policy.
	PolicySealInfoPrefix = "bouncer-policy-v1:"

	// WellKnownPath is where an app serves its WellKnownDocument.
	WellKnownPath = "/.well-known/bouncer.json"

	// wellKnownCacheControl lets Bouncer cache bouncer.json for five minutes.
	wellKnownCacheControl = "public, max-age=300"

	kemAlg = "ML-KEM-768"
)

// Policy is the app's policy, the plaintext of SealedPolicy. Its JSON always carries
// "v": PolicyVersion; zero-valued fields are omitted (they mean off / empty / default).
type Policy struct {
	Name            string              `json:"name,omitempty"`
	Waitlist        bool                `json:"waitlist,omitempty"`
	WaitlistMode    string              `json:"waitlist_mode,omitempty"`
	Admins          []string            `json:"admins,omitempty"`
	AllowedDomains  []string            `json:"allowed_domains,omitempty"`
	Orgs            bool                `json:"orgs,omitempty"`
	DefaultRole     string              `json:"default_role,omitempty"`
	MultipleRoles   bool                `json:"multiple_roles,omitempty"`
	Roles           map[string][]string `json:"roles,omitempty"`
	RequestName     bool                `json:"request_name,omitempty"`
	RequestUsername bool                `json:"request_username,omitempty"`
	MinAge          int                 `json:"min_age,omitempty"`
	NativeClients   bool                `json:"native_clients,omitempty"`
	// AccessTokenFormat is "jwt" to opt this origin's resources and agents out of opaque access
	// tokens; empty (or "opaque") keeps the default.
	AccessTokenFormat string `json:"access_token_format,omitempty"`
}

func (p Policy) MarshalJSON() ([]byte, error) {
	type fields Policy // drops this method, so Marshal below does not recurse
	return json.Marshal(struct {
		V int `json:"v"`
		fields
	}{PolicyVersion, fields(p)})
}

// SealedPolicy is a policy encrypted to Bouncer's ML-KEM-768 key for one origin.
type SealedPolicy struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	EK  string `json:"ek"`
	IV  string `json:"iv"`
	CT  string `json:"ct"`
}

// WellKnownDocument is the app's /.well-known/bouncer.json.
type WellKnownDocument struct {
	Origin string         `json:"origin"`
	Keys   []WellKnownKey `json:"keys"`
	Policy *SealedPolicy  `json:"policy,omitempty"`
}

// policySealKey derives the AES-256 key that binds a sealed policy to origin.
func policySealKey(sharedSecret []byte, origin string) ([]byte, error) {
	return hkdf.Key(sha256.New, sharedSecret, nil, PolicySealInfoPrefix+origin, 32)
}

// SealPolicy encrypts policy for origin to Bouncer's ML-KEM-768 encryption key ek, whose JWKS
// kid is kid. The origin is bound into both the key derivation and the AAD, so the result does
// not open for any other origin.
func SealPolicy(policy Policy, origin, kid string, ek *mlkem.EncapsulationKey768) (*SealedPolicy, error) {
	plaintext, err := json.Marshal(policy)
	if err != nil {
		return nil, err
	}
	sharedSecret, kemCiphertext := ek.Encapsulate()
	key, err := policySealKey(sharedSecret, origin)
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
	iv := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, iv); err != nil {
		return nil, err
	}
	b64 := base64.RawURLEncoding.EncodeToString
	return &SealedPolicy{
		Alg: PolicySealAlg,
		Kid: kid,
		EK:  b64(kemCiphertext),
		IV:  b64(iv),
		CT:  b64(gcm.Seal(nil, iv, plaintext, []byte(origin))),
	}, nil
}

// WellKnownBouncerJSON builds this app's /.well-known/bouncer.json: its origin, its public key,
// and its policy sealed to the encryption key in Bouncer's JWKS. The sealed policy is reused
// until that key's kid changes.
func (c *Client) WellKnownBouncerJSON(ctx context.Context) (*WellKnownDocument, error) {
	if c.signer == nil {
		return nil, errRequiresOriginKey("WellKnownBouncerJSON")
	}
	sealed, err := c.sealedPolicy(ctx)
	if err != nil {
		return nil, err
	}
	return &WellKnownDocument{
		Origin: c.Origin,
		Keys:   []WellKnownKey{c.signer.wellKnownKey()},
		Policy: sealed,
	}, nil
}

func (c *Client) sealedPolicy(ctx context.Context) (*SealedPolicy, error) {
	doc, err := c.getJWKS(ctx, false)
	if err != nil {
		return nil, err
	}
	jwk := doc.encryptionKey()
	if jwk == nil {
		return nil, &Error{Code: "jwks_failed", Description: "Bouncer's JWKS has no ML-KEM-768 encryption key"}
	}

	c.sealMu.Lock()
	defer c.sealMu.Unlock()
	if c.sealed != nil && c.sealed.Kid == jwk.Kid {
		return c.sealed, nil
	}
	pub, err := base64.RawURLEncoding.DecodeString(jwk.Pub)
	if err != nil {
		return nil, &Error{Code: "jwks_failed", Description: "Invalid ML-KEM-768 key encoding in JWKS"}
	}
	ek, err := mlkem.NewEncapsulationKey768(pub)
	if err != nil {
		return nil, &Error{Code: "jwks_failed", Description: "Invalid ML-KEM-768 key in JWKS"}
	}
	sealed, err := SealPolicy(c.policy, c.Origin, jwk.Kid, ek)
	if err != nil {
		return nil, err
	}
	c.sealed = sealed
	return sealed, nil
}

func (c *Client) wellKnownBody(ctx context.Context) ([]byte, error) {
	doc, err := c.WellKnownBouncerJSON(ctx)
	if err != nil {
		return nil, err
	}
	return json.Marshal(doc)
}

// WellKnownHandler serves WellKnownBouncerJSON. A client without OriginKey, or a failure to
// seal the policy, answers 500 (logged with slog) rather than publishing an incomplete document. Mount it at
// WellKnownPath on the app's origin.
func (c *Client) WellKnownHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		body, err := c.wellKnownBody(r.Context())
		if err != nil {
			slog.ErrorContext(r.Context(), "bouncer: cannot serve "+WellKnownPath, "err", err)
			w.Header().Set("Cache-Control", "no-store")
			http.Error(w, "bouncer.json unavailable", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", wellKnownCacheControl)
		if r.Method == http.MethodHead {
			return
		}
		if _, err := w.Write(body); err != nil {
			slog.DebugContext(r.Context(), "bouncer: writing "+WellKnownPath, "err", err)
		}
	})
}
