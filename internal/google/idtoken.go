// Package google completes the Google login of a desktop app: it exchanges the
// authorization code for an ID token and verifies the token.
package google

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	tokenURL = "https://oauth2.googleapis.com/token"
	certsURL = "https://www.googleapis.com/oauth2/v3/certs"

	maxCertsSize = 1 << 20
	minKeyBits   = 2048
	// A token can name any key ID, so an unknown one must not cause a request
	// to Google every time.
	minFetchInterval = time.Minute
)

var issuers = []string{"https://accounts.google.com", "accounts.google.com"}

// ErrUnavailable means that Google gave no usable answer, which says nothing
// about the user.
var ErrUnavailable = errors.New("google login is unavailable")

// Client talks to Google as one OAuth client. New sets every field for real
// use. Tests replace them to use an issuer of their own.
type Client struct {
	ClientID   string // Also the expected audience of an ID token
	SecretFile string // Read for every exchange, so that it can be replaced
	TokenURL   string
	CertsURL   string
	HTTP       *http.Client
	Now        func() time.Time

	mu        sync.Mutex
	keys      map[string]*rsa.PublicKey
	expires   time.Time
	lastFetch time.Time
}

// New returns a client for the OAuth client with this ID, whose secret is in
// secretFile.
func New(clientID, secretFile string) *Client {
	return &Client{
		ClientID:   clientID,
		SecretFile: secretFile,
		TokenURL:   tokenURL,
		CertsURL:   certsURL,
		HTTP: &http.Client{
			Timeout: 10 * time.Second,
			// The secret must go to the addresses above and the keys must come from
			// them, and nowhere else.
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return errors.New("unexpected redirect")
			},
		},
		Now: time.Now,
	}
}

// Verify checks the signature, issuer, audience, expiry, nonce and
// email_verified of an ID token and returns its email address. The error wraps
// ErrUnavailable when the token could not be checked.
func (c *Client) Verify(ctx context.Context, token, nonce string) (string, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return "", errors.New("token does not have three parts")
	}
	var header struct {
		Alg  string         `json:"alg"`
		Kid  string         `json:"kid"`
		Crit jsontext.Value `json:"crit"`
	}
	if err := decodePart(parts[0], &header); err != nil {
		return "", err
	}
	if header.Alg != "RS256" || header.Kid == "" || header.Crit != nil {
		return "", errors.New("unsupported token header")
	}
	sig, err := base64.RawURLEncoding.Strict().DecodeString(parts[2])
	if err != nil {
		return "", errors.New("malformed signature")
	}
	key, err := c.key(ctx, header.Kid)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], sig); err != nil {
		return "", errors.New("signature does not verify")
	}

	var claims struct {
		Issuer        string `json:"iss"`
		Audience      string `json:"aud"`
		Expiry        int64  `json:"exp"`
		Nonce         string `json:"nonce"`
		Email         string `json:"email"`
		EmailVerified bool   `json:"email_verified"`
	}
	if err := decodePart(parts[1], &claims); err != nil {
		return "", err
	}
	switch {
	case !slices.Contains(issuers, claims.Issuer):
		return "", errors.New("wrong issuer")
	case c.ClientID == "" || claims.Audience != c.ClientID:
		return "", errors.New("wrong audience")
	case c.Now().Unix() >= claims.Expiry:
		return "", errors.New("token has expired")
	case nonce == "" || subtle.ConstantTimeCompare([]byte(claims.Nonce), []byte(nonce)) != 1:
		return "", errors.New("wrong nonce")
	case !claims.EmailVerified:
		return "", errors.New("email is not verified")
	case claims.Email == "":
		return "", errors.New("token has no email")
	}
	return claims.Email, nil
}

func decodePart(part string, v any) error {
	b, err := base64.RawURLEncoding.Strict().DecodeString(part)
	if err != nil || json.Unmarshal(b, v) != nil {
		// The JSON error could quote the token.
		return errors.New("malformed token")
	}
	return nil
}

// key returns the signing key with the given ID and fetches Google's keys when
// the cached ones have expired or do not include it.
func (c *Client) key(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.Now()
	fresh := now.Before(c.expires)
	if k := c.keys[kid]; k != nil && fresh {
		return k, nil
	}
	if fresh && now.Sub(c.lastFetch) < minFetchInterval {
		return nil, errors.New("unknown signing key")
	}
	keys, maxAge, err := c.fetch(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	c.keys, c.lastFetch, c.expires = keys, now, now.Add(max(maxAge, minFetchInterval))
	if k := keys[kid]; k != nil {
		return k, nil
	}
	return nil, errors.New("unknown signing key")
}

func (c *Client) fetch(ctx context.Context) (map[string]*rsa.PublicKey, time.Duration, error) {
	// A caller that disconnects must not stop a fetch that others wait for. The
	// client has its own timeout.
	req, err := http.NewRequestWithContext(context.WithoutCancel(ctx), http.MethodGet, c.CertsURL, nil)
	if err != nil {
		return nil, 0, err
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, 0, fmt.Errorf("status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxCertsSize))
	if err != nil {
		return nil, 0, err
	}
	keys, err := parseKeys(body)
	return keys, maxAge(resp.Header.Get("Cache-Control")), err
}

func parseKeys(body []byte) (map[string]*rsa.PublicKey, error) {
	var set struct {
		Keys []struct {
			Kty string `json:"kty"`
			Alg string `json:"alg"`
			Use string `json:"use"`
			Kid string `json:"kid"`
			N   string `json:"n"`
			E   string `json:"e"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(body, &set); err != nil {
		return nil, err
	}
	keys := map[string]*rsa.PublicKey{}
	for _, k := range set.Keys {
		if k.Kty != "RSA" || k.Alg != "RS256" || k.Use != "sig" || k.Kid == "" {
			continue
		}
		n, errN := base64.RawURLEncoding.DecodeString(k.N)
		e, errE := base64.RawURLEncoding.DecodeString(k.E)
		if err := errors.Join(errN, errE); err != nil {
			return nil, err
		}
		pk := &rsa.PublicKey{N: new(big.Int).SetBytes(n)}
		exp := new(big.Int).SetBytes(e)
		if pk.N.BitLen() < minKeyBits || exp.BitLen() > 31 {
			return nil, errors.New("unsupported RSA key")
		}
		pk.E = int(exp.Int64())
		keys[k.Kid] = pk
	}
	if len(keys) == 0 {
		return nil, errors.New("no usable keys")
	}
	return keys, nil
}

func maxAge(cacheControl string) time.Duration {
	for d := range strings.SplitSeq(cacheControl, ",") {
		if s, ok := strings.CutPrefix(strings.TrimSpace(d), "max-age="); ok {
			if n, err := strconv.ParseUint(s, 10, 32); err == nil {
				return min(time.Duration(n)*time.Second, 24*time.Hour)
			}
		}
	}
	return 0
}
