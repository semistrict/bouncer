package bouncer

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"
)

const (
	// PQSeedPrefix marks an encoded ML-DSA-65 seed ("bqs_" + base64url of 32 bytes).
	PQSeedPrefix = "bqs_"

	// ClientAssertionType is the RFC 7523 client_assertion_type for JWT client assertions.
	ClientAssertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"

	// clientAssertionTTL is how long a client assertion is valid (the server allows at most 120 s).
	clientAssertionTTL = 60 * time.Second
)

// OriginKey is the web app's FIPS 204 ML-DSA-65 signing key. Its public half is published in
// /.well-known/bouncer.json; only the app holds Seed.
type OriginKey struct {
	// Seed is the 32-byte ML-DSA-65 seed, base64url, optionally prefixed with "bqs_".
	Seed string
	// Kid is the key's id in bouncer.json. Empty derives "pq_" + the first 12 characters of the
	// base64url SHA-256 of the public key.
	Kid string
}

// WellKnownKey is a public key entry in /.well-known/bouncer.json.
type WellKnownKey struct {
	Kid       string `json:"kid"`
	Alg       string `json:"alg"`
	Use       string `json:"use"`
	PublicKey string `json:"public_key"`
}

// OriginKeyPair is a generated or derived ML-DSA-65 origin key with its publication forms.
type OriginKeyPair struct {
	Key             OriginKey // Seed is "bqs_"-prefixed; Kid is resolved
	PublicKey       string    // base64url, 1952 bytes
	PublicKeySHA256 string    // base64url
	WellKnownKey    WellKnownKey
}

func decodePQSeed(raw string) ([]byte, error) {
	trimmed := strings.TrimPrefix(strings.TrimSpace(raw), PQSeedPrefix)
	seed, err := base64.RawURLEncoding.DecodeString(trimmed)
	if err != nil || len(seed) != mldsa.PrivateKeySize {
		return nil, &Error{
			Code:        "invalid_config",
			Description: fmt.Sprintf("ML-DSA-65 seed must decode to exactly %d bytes", mldsa.PrivateKeySize),
		}
	}
	return seed, nil
}

// GenerateOriginKeyPair generates a new ML-DSA-65 origin key. An empty kid is derived from the public key.
func GenerateOriginKeyPair(kid string) (*OriginKeyPair, error) {
	seed := make([]byte, mldsa.PrivateKeySize)
	if _, err := io.ReadFull(rand.Reader, seed); err != nil {
		return nil, err
	}
	return DeriveOriginKeyPair(OriginKey{Seed: base64.RawURLEncoding.EncodeToString(seed), Kid: kid})
}

// DeriveOriginKeyPair deterministically expands an origin key's seed into its public key.
func DeriveOriginKeyPair(key OriginKey) (*OriginKeyPair, error) {
	s, err := newOriginSigner(key)
	if err != nil {
		return nil, err
	}
	pub := s.key.PublicKey().Bytes()
	pubB64 := base64.RawURLEncoding.EncodeToString(pub)
	return &OriginKeyPair{
		Key:             OriginKey{Seed: PQSeedPrefix + base64.RawURLEncoding.EncodeToString(s.key.Bytes()), Kid: s.kid},
		PublicKey:       pubB64,
		PublicKeySHA256: s.pubSHA256,
		WellKnownKey:    s.wellKnownKey(),
	}, nil
}

// originSigner is a parsed OriginKey.
type originSigner struct {
	key       *mldsa.PrivateKey
	kid       string
	pubSHA256 string
}

func newOriginSigner(key OriginKey) (*originSigner, error) {
	seed, err := decodePQSeed(key.Seed)
	if err != nil {
		return nil, err
	}
	sk, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(sk.PublicKey().Bytes())
	pubSHA := base64.RawURLEncoding.EncodeToString(sum[:])
	kid := strings.TrimSpace(key.Kid)
	if kid == "" {
		kid = "pq_" + pubSHA[:12]
	}
	return &originSigner{key: sk, kid: kid, pubSHA256: pubSHA}, nil
}

func (s *originSigner) wellKnownKey() WellKnownKey {
	return WellKnownKey{
		Kid:       s.kid,
		Alg:       PQAlg,
		Use:       "sig",
		PublicKey: base64.RawURLEncoding.EncodeToString(s.key.PublicKey().Bytes()),
	}
}

// ClientAssertionClaims is the payload of an RFC 7523 client assertion.
type ClientAssertionClaims struct {
	Iss string `json:"iss"`
	Sub string `json:"sub"`
	Aud string `json:"aud"`
	Iat int64  `json:"iat"`
	Exp int64  `json:"exp"`
	Jti string `json:"jti"`
}

// SignClientAssertion signs the RFC 7523 client assertion proving the app is origin, for one
// token request at issuer + "/oauth/token". It is valid for 60 seconds from now.
func SignClientAssertion(key OriginKey, origin, issuer string, now time.Time) (string, error) {
	s, err := newOriginSigner(key)
	if err != nil {
		return "", err
	}
	return s.signClientAssertion(origin, strings.TrimRight(issuer, "/"), now)
}

func (s *originSigner) signClientAssertion(origin, issuer string, now time.Time) (string, error) {
	jti, err := randomBase64URL(18)
	if err != nil {
		return "", err
	}
	header := struct {
		Alg string `json:"alg"`
		Typ string `json:"typ"`
		Kid string `json:"kid"`
	}{PQAlg, "JWT", s.kid}
	claims := ClientAssertionClaims{
		Iss: origin,
		Sub: origin,
		Aud: issuer + "/oauth/token",
		Iat: now.Unix(),
		Exp: now.Add(clientAssertionTTL).Unix(),
		Jti: jti,
	}
	hBytes, err := json.Marshal(header)
	if err != nil {
		return "", err
	}
	pBytes, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	signingInput := base64.RawURLEncoding.EncodeToString(hBytes) + "." + base64.RawURLEncoding.EncodeToString(pBytes)
	sig, err := s.key.Sign(nil, []byte(signingInput), nil)
	if err != nil {
		return "", err
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}
