package google_test

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hylswind/tender-enclave/internal/google"
	"github.com/hylswind/tender-enclave/internal/google/googletest"
)

const redirect = "http://127.0.0.1:50000"

var codeVerifier = strings.Repeat("v", 43)

func TestExchange(t *testing.T) {
	issuer := newIssuer(t)
	c := issuer.Client(time.Now)
	login := googletest.Login{Challenge: googletest.Challenge(codeVerifier), RedirectURI: redirect, IDToken: "the token"}

	code := issuer.Code(login)
	if token, err := c.Exchange(t.Context(), code, codeVerifier, redirect); err != nil || token != "the token" {
		t.Fatalf("%q, %v", token, err)
	}
	for name, args := range map[string][3]string{
		"used code":          {code, codeVerifier, redirect},
		"unknown code":       {"4/x", codeVerifier, redirect},
		"another verifier":   {issuer.Code(login), strings.Repeat("w", 43), redirect},
		"another redirect":   {issuer.Code(login), codeVerifier, "http://127.0.0.1:50001"},
		"special characters": {"a&client_secret=b", codeVerifier, redirect},
	} {
		if _, err := c.Exchange(t.Context(), args[0], args[1], args[2]); !errors.Is(err, google.ErrBadCode) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestExchangeUnavailable(t *testing.T) {
	issuer := newIssuer(t)
	c := issuer.Client(time.Now)
	login := googletest.Login{Challenge: googletest.Challenge(codeVerifier), RedirectURI: redirect, IDToken: "the token"}
	code := issuer.Code(login)
	unavailable := func(name, reason string) {
		t.Helper()
		_, err := c.Exchange(t.Context(), code, codeVerifier, redirect)
		if !errors.Is(err, google.ErrUnavailable) || !strings.Contains(err.Error(), reason) {
			t.Errorf("%s: %v", name, err)
		}
		for _, value := range []string{code, codeVerifier, "wrong-secret", googletest.ClientSecret} {
			if err != nil && strings.Contains(err.Error(), value) {
				t.Errorf("%s: the error holds a confidential value", name)
			}
		}
	}
	// A redirect with status 307 would send the secret on.
	for _, status := range []int32{307, 500} {
		issuer.TokenStatus.Store(status)
		unavailable("no answer", "")
	}
	issuer.TokenStatus.Store(0)

	right := c.SecretFile
	c.SecretFile = filepath.Join(t.TempDir(), "secret")
	unavailable("missing secret", "client secret")
	for content, reason := range map[string]string{" \n": "is empty", "wrong-secret": "invalid_client"} {
		if err := os.WriteFile(c.SecretFile, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		unavailable("bad secret", reason)
	}
	// A corrected file works without a restart, and the code was not used up.
	b, err := os.ReadFile(right)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(c.SecretFile, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Exchange(t.Context(), code, codeVerifier, redirect); err != nil {
		t.Error(err)
	}

	issuer.Close()
	unavailable("no connection", "")
}
