package google_test

import (
	"errors"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/hylswind/tender-enclave/internal/google"
	"github.com/hylswind/tender-enclave/internal/google/googletest"
)

func newIssuer(t *testing.T) *googletest.Issuer {
	i := googletest.New()
	t.Cleanup(i.Close)
	return i
}

func TestNewUsesGoogle(t *testing.T) {
	c := google.New("id", "file")
	if c.CertsURL != "https://www.googleapis.com/oauth2/v3/certs" || c.TokenURL != "https://oauth2.googleapis.com/token" {
		t.Errorf("uses %s and %s", c.CertsURL, c.TokenURL)
	}
}

func TestVerify(t *testing.T) {
	issuer := newIssuer(t)
	now := time.Unix(1800000000, 0)
	c := issuer.Client(func() time.Time { return now })
	good := googletest.Claims("user@example.com", "nonce", now)
	header := map[string]any{"alg": "RS256", "kid": issuer.KeyID}
	with := func(m map[string]any, k string, val any) map[string]any {
		m = maps.Clone(m)
		m[k] = val
		if val == nil {
			delete(m, k)
		}
		return m
	}

	valid := issuer.Sign(header, good)
	for name, token := range map[string]string{
		"full issuer":  valid,
		"short issuer": issuer.Sign(header, with(good, "iss", "accounts.google.com")),
	} {
		if email, err := c.Verify(t.Context(), token, "nonce"); err != nil || email != "user@example.com" {
			t.Errorf("%s: %q, %v", name, email, err)
		}
	}

	parts := strings.Split(valid, ".")
	other := strings.Split(issuer.Sign(header, with(good, "email", "other@example.com")), ".")
	bad := map[string]string{
		"empty":           "",
		"two parts":       parts[0] + "." + parts[1],
		"four parts":      valid + ".",
		"no signature":    parts[0] + "." + parts[1] + ".",
		"swapped payload": parts[0] + "." + other[1] + "." + parts[2],
		"alg none":        issuer.Sign(with(header, "alg", "none"), good),
		"alg HS256":       issuer.Sign(with(header, "alg", "HS256"), good),
		"crit":            issuer.Sign(with(header, "crit", []string{"x"}), good),
		"no kid":          issuer.Sign(with(header, "kid", nil), good),
		"unknown kid":     issuer.Sign(with(header, "kid", "key-2"), good),
		"foreign key":     newIssuer(t).Sign(header, good),
	}
	for name, claim := range map[string][2]any{
		"wrong issuer":          {"iss", "https://accounts.example.com"},
		"no issuer":             {"iss", nil},
		"wrong audience":        {"aud", "another-client"},
		"audience list":         {"aud", []string{googletest.ClientID, "another-client"}},
		"no audience":           {"aud", nil},
		"expired":               {"exp", now.Unix()},
		"no expiry":             {"exp", nil},
		"wrong nonce":           {"nonce", "other"},
		"no nonce":              {"nonce", nil},
		"unverified email":      {"email_verified", false},
		"no email_verified":     {"email_verified", nil},
		"email_verified string": {"email_verified", "true"},
		"no email":              {"email", nil},
	} {
		bad[name] = issuer.Sign(header, with(good, claim[0].(string), claim[1]))
	}
	for name, token := range bad {
		if _, err := c.Verify(t.Context(), token, "nonce"); err == nil || errors.Is(err, google.ErrUnavailable) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := c.Verify(t.Context(), issuer.Sign(header, with(good, "nonce", nil)), ""); err == nil {
		t.Error("accepted an empty nonce")
	}
}

func TestKeyCache(t *testing.T) {
	issuer := newIssuer(t)
	now := time.Unix(1800000000, 0)
	c := issuer.Client(func() time.Time { return now })
	check := func(kid string, wantOK bool, wantFetches int32) {
		t.Helper()
		token := issuer.Sign(map[string]any{"alg": "RS256", "kid": kid}, googletest.Claims("a@example.com", "n", now))
		if _, err := c.Verify(t.Context(), token, "n"); (err == nil) != wantOK {
			t.Errorf("%s: %v", kid, err)
		}
		if n := issuer.Fetches.Load(); n != wantFetches {
			t.Errorf("%d fetches, want %d", n, wantFetches)
		}
	}
	check("key-1", true, 1)
	check("key-1", true, 1)
	check("key-2", false, 1) // Too soon to ask again.
	now = now.Add(2 * time.Minute)
	check("key-2", false, 2)
	issuer.KeyID = "key-2" // Google rotates its key.
	now = now.Add(2 * time.Minute)
	check("key-2", true, 3)
	check("key-1", false, 3)
	now = now.Add(2 * time.Hour)
	check("key-2", true, 4)
}

func TestUnavailable(t *testing.T) {
	issuer := newIssuer(t)
	c := issuer.Client(time.Now)
	issuer.Status.Store(503)
	token := issuer.Token("a@example.com", "n", time.Now())
	if _, err := c.Verify(t.Context(), token, "n"); !errors.Is(err, google.ErrUnavailable) {
		t.Errorf("got %v", err)
	}
	issuer.Status.Store(0)
	if _, err := c.Verify(t.Context(), token, "n"); err != nil {
		t.Error(err)
	}
}
