// Package googletest plays Google: it issues authorization codes and ID tokens.
// For tests only.
package googletest

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json/v2"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hylswind/tender-enclave/internal/google"
)

const (
	ClientID     = "test-client.apps.googleusercontent.com"
	ClientSecret = "test-secret"
)

// Issuer serves its public key and the token endpoint over TLS.
type Issuer struct {
	KeyID       string
	Fetches     atomic.Int32
	Status      atomic.Int32 // Of the key endpoint, 200 when zero
	TokenStatus atomic.Int32 // Of the token endpoint, which works when zero

	mu     sync.Mutex
	logins map[string]Login // By authorization code
	secret string           // File with ClientSecret

	key    *rsa.PrivateKey
	server *httptest.Server
}

// Login is what a user agreed to in the browser.
type Login struct {
	Challenge   string // The PKCE code challenge
	RedirectURI string
	IDToken     string // What the token endpoint answers
}

// New starts an issuer. It runs until Close.
func New() *Issuer {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	file, err := os.CreateTemp("", "googletest-secret-")
	if err != nil {
		panic(err)
	}
	if _, err := file.WriteString(ClientSecret + "\n"); err != nil {
		panic(err)
	}
	file.Close()
	i := &Issuer{KeyID: "key-1", key: key, logins: map[string]Login{}, secret: file.Name()}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /token", i.token)
	mux.HandleFunc("GET /certs", func(w http.ResponseWriter, _ *http.Request) {
		i.Fetches.Add(1)
		w.Header().Set("Cache-Control", "public, max-age=3600, must-revalidate")
		if s := int(i.Status.Load()); s != 0 {
			w.WriteHeader(s)
		}
		fmt.Fprintf(w, `{"keys":[{"kty":"RSA","alg":"RS256","use":"sig","kid":%q,"n":%q,"e":"AQAB"}]}`,
			i.KeyID, base64.RawURLEncoding.EncodeToString(key.N.Bytes()))
	})
	i.server = httptest.NewTLSServer(mux)
	return i
}

func (i *Issuer) Close() {
	i.server.Close()
	os.Remove(i.secret)
}

// Client returns a client that trusts this issuer in place of Google.
func (i *Issuer) Client(now func() time.Time) *google.Client {
	c := google.New(ClientID, i.secret)
	c.TokenURL, c.CertsURL = i.server.URL+"/token", i.server.URL+"/certs"
	// Keep the refusal of redirects.
	c.HTTP.Transport, c.Now = i.server.Client().Transport, now
	return c
}

// Code returns an authorization code for a login. It works once.
func (i *Issuer) Code(l Login) string {
	code := "4/" + rand.Text()
	i.mu.Lock()
	defer i.mu.Unlock()
	i.logins[code] = l
	return code
}

// Challenge returns the PKCE code challenge of a verifier.
func Challenge(verifier string) string {
	h := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

func (i *Issuer) token(w http.ResponseWriter, r *http.Request) {
	fail := func(status int, code string) {
		w.WriteHeader(status)
		fmt.Fprintf(w, `{"error":%q,"error_description":"Refused."}`, code)
	}
	if s := int(i.TokenStatus.Load()); s != 0 {
		w.Header().Set("Location", "/elsewhere") // For a redirect status
		w.WriteHeader(s)
		return
	}
	if r.PostFormValue("client_id") != ClientID || r.PostFormValue("client_secret") != ClientSecret {
		fail(http.StatusUnauthorized, "invalid_client")
		return
	}
	code := r.PostFormValue("code")
	i.mu.Lock()
	l, ok := i.logins[code]
	delete(i.logins, code)
	i.mu.Unlock()
	switch {
	case r.PostFormValue("grant_type") != "authorization_code":
		fail(http.StatusBadRequest, "unsupported_grant_type")
	case !ok || Challenge(r.PostFormValue("code_verifier")) != l.Challenge:
		fail(http.StatusBadRequest, "invalid_grant")
	case r.PostFormValue("redirect_uri") != l.RedirectURI:
		fail(http.StatusBadRequest, "redirect_uri_mismatch")
	default:
		json.MarshalWrite(w, map[string]any{"access_token": "unused", "expires_in": 3599, "token_type": "Bearer", "id_token": l.IDToken})
	}
}

// Claims returns the claims of a valid token.
func Claims(email, nonce string, now time.Time) map[string]any {
	return map[string]any{
		"iss": "https://accounts.google.com", "aud": ClientID, "azp": ClientID, "sub": "1",
		"iat": now.Unix(), "exp": now.Unix() + 3600,
		"nonce": nonce, "email": email, "email_verified": true,
	}
}

// Sign returns a token with the given header and claims.
func (i *Issuer) Sign(header, claims map[string]any) string {
	enc := func(v any) string {
		b, err := json.Marshal(v)
		if err != nil {
			panic(err)
		}
		return base64.RawURLEncoding.EncodeToString(b)
	}
	signed := enc(header) + "." + enc(claims)
	digest := sha256.Sum256([]byte(signed))
	sig, err := rsa.SignPKCS1v15(nil, i.key, crypto.SHA256, digest[:])
	if err != nil {
		panic(err)
	}
	return signed + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// Token returns a valid ID token.
func (i *Issuer) Token(email, nonce string, now time.Time) string {
	return i.Sign(map[string]any{"alg": "RS256", "typ": "JWT", "kid": i.KeyID}, Claims(email, nonce, now))
}
