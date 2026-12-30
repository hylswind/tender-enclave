// Package googletest issues ID tokens in place of Google. For tests only.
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
	"sync/atomic"
	"time"

	"github.com/hylswind/tender-enclave/internal/google"
)

const ClientID = "test-client.apps.googleusercontent.com"

// Issuer serves its public key over TLS and signs tokens with it.
type Issuer struct {
	KeyID   string
	Fetches atomic.Int32
	Status  atomic.Int32 // Of the key endpoint, 200 when zero

	key    *rsa.PrivateKey
	server *httptest.Server
}

// New starts an issuer. It runs until Close.
func New() *Issuer {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	i := &Issuer{KeyID: "key-1", key: key}
	i.server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		i.Fetches.Add(1)
		w.Header().Set("Cache-Control", "public, max-age=3600, must-revalidate")
		if s := int(i.Status.Load()); s != 0 {
			w.WriteHeader(s)
		}
		fmt.Fprintf(w, `{"keys":[{"kty":"RSA","alg":"RS256","use":"sig","kid":%q,"n":%q,"e":"AQAB"}]}`,
			i.KeyID, base64.RawURLEncoding.EncodeToString(key.N.Bytes()))
	}))
	return i
}

func (i *Issuer) Close() { i.server.Close() }

// Verifier returns a verifier that trusts this issuer in place of Google.
func (i *Issuer) Verifier(now func() time.Time) *google.Verifier {
	v := google.New(ClientID)
	v.CertsURL, v.Client, v.Now = i.server.URL, i.server.Client(), now
	return v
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

// Token returns a valid token.
func (i *Issuer) Token(email, nonce string, now time.Time) string {
	return i.Sign(map[string]any{"alg": "RS256", "typ": "JWT", "kid": i.KeyID}, Claims(email, nonce, now))
}
