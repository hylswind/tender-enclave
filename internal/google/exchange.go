package google

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
)

const maxTokenReplySize = 1 << 20

// ErrBadCode means that Google rejects the authorization code: it is wrong, used
// or expired, or does not belong to the verifier or the redirect URI.
var ErrBadCode = errors.New("google rejects the authorization code")

var errorCode = regexp.MustCompile(`\A[a-z_]{1,40}\z`)

// Secret reads the client secret. The error never holds the content of the file.
func (c *Client) Secret() (string, error) {
	b, err := os.ReadFile(c.SecretFile)
	if err != nil {
		return "", err
	}
	secret := strings.TrimSpace(string(b))
	if secret == "" {
		return "", fmt.Errorf("%s is empty", c.SecretFile)
	}
	return secret, nil
}

// Exchange trades an authorization code for an ID token, which the caller must
// still pass to Verify. The error wraps ErrBadCode or ErrUnavailable, and holds
// none of the values sent or received except Google's error code.
func (c *Client) Exchange(ctx context.Context, code, codeVerifier, redirectURI string) (string, error) {
	unavailable := func(err error) (string, error) { return "", fmt.Errorf("%w: %w", ErrUnavailable, err) }
	secret, err := c.Secret()
	if err != nil {
		return unavailable(fmt.Errorf("client secret: %w", err))
	}
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {c.ClientID},
		"client_secret": {secret},
		"code":          {code},
		"code_verifier": {codeVerifier},
		"redirect_uri":  {redirectURI},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return unavailable(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return unavailable(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxTokenReplySize))
	if err != nil {
		return unavailable(err)
	}
	var reply struct {
		IDToken string `json:"id_token"`
		Error   string `json:"error"`
	}
	if json.Unmarshal(body, &reply) != nil {
		// The JSON error could quote the reply.
		return unavailable(fmt.Errorf("unreadable token reply with status %d", resp.StatusCode))
	}
	switch {
	case resp.StatusCode == http.StatusOK && reply.IDToken != "":
		return reply.IDToken, nil
	case reply.Error == "invalid_grant", reply.Error == "redirect_uri_mismatch":
		return "", ErrBadCode
	case errorCode.MatchString(reply.Error):
		// Such as invalid_client, for a wrong client ID or secret.
		return unavailable(fmt.Errorf("token reply %s with status %d", reply.Error, resp.StatusCode))
	}
	return unavailable(fmt.Errorf("token reply without an ID token, with status %d", resp.StatusCode))
}
