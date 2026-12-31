package protocol

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

// Limits, counted in Unicode code points for text.
const (
	MaxTitle       = 200
	MaxDescription = 10000
	MaxMessage     = 10000
	MaxAwardBatch  = 100
)

// Tags is the fixed tag list, in display order. protocol/tags.json holds the same
// list with its groups.
var Tags = []string{
	"Software development", "Cloud and hosting", "Information security", "Data and AI", "Hardware",
	"Consulting", "Legal", "Finance and accounting", "Human resources", "Translation",
	"Advertising and marketing", "Graphic and UI design", "Video production", "Event planning",
	"Raw materials", "Components", "Contract manufacturing", "Packaging and printing", "Office supplies",
	"Construction and renovation", "Equipment maintenance", "Logistics and transport", "Cleaning and security",
	"Other",
}

var (
	idPattern       = regexp.MustCompile(`\A[0-9a-f]{32}\z`)
	pricePattern    = regexp.MustCompile(`\A(0|[1-9][0-9]{0,14})(\.[0-9]{1,4})?\z`)
	currencyPattern = regexp.MustCompile(`\A[A-Z]{3}\z`)

	codePattern         = regexp.MustCompile(`\A[!-~]{1,512}\z`)
	codeVerifierPattern = regexp.MustCompile(`\A[A-Za-z0-9._~-]{43,128}\z`)
	redirectURIPattern  = regexp.MustCompile(`\Ahttp://127\.0\.0\.1:[1-9][0-9]{0,4}\z`)
)

func ValidateID(s string) error {
	if !idPattern.MatchString(s) {
		return errors.New("id is not 32 lowercase hex characters")
	}
	return nil
}

func ValidateEmail(s string) error {
	if len(s) == 0 || len(s) > emailSize || !strings.Contains(s, "@") {
		return errors.New("invalid email")
	}
	for i := range len(s) {
		if s[i] <= 0x20 || s[i] >= 0x7f {
			return errors.New("email is not printable ASCII")
		}
	}
	return nil
}

func ValidatePrice(s string) error {
	if !pricePattern.MatchString(s) {
		return errors.New("invalid price")
	}
	return nil
}

func ValidateCurrency(s string) error {
	if !currencyPattern.MatchString(s) {
		return errors.New("invalid currency")
	}
	return nil
}

func validateCode(s string) error {
	if !codePattern.MatchString(s) {
		return errors.New("invalid code")
	}
	return nil
}

func validateCodeVerifier(s string) error {
	if !codeVerifierPattern.MatchString(s) {
		return errors.New("invalid code_verifier")
	}
	return nil
}

func validateRedirectURI(s string) error {
	if !redirectURIPattern.MatchString(s) {
		return errors.New("redirect_uri is not a port of 127.0.0.1")
	}
	return nil
}

func validateText(name, s string, max int) error {
	switch {
	case !utf8.ValidString(s):
		return fmt.Errorf("%s is not valid UTF-8", name)
	case strings.Trim(s, " \t\r\n") == "":
		return fmt.Errorf("%s is empty", name)
	case utf8.RuneCountInString(s) > max:
		return fmt.Errorf("%s is longer than %d characters", name, max)
	case strings.ContainsRune(s, 0): // PostgreSQL text cannot hold U+0000.
		return fmt.Errorf("%s contains U+0000", name)
	}
	return nil
}

func ValidateTitle(s string) error {
	if strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return errors.New("title contains a control character")
	}
	return validateText("title", s, MaxTitle)
}

func ValidateDescription(s string) error {
	return validateText("description", s, MaxDescription)
}

func ValidateMessage(s string) error { return validateText("message", s, MaxMessage) }

func ValidateTags(tags []string) error {
	if len(tags) == 0 {
		return errors.New("no tags")
	}
	for i, t := range tags {
		if !slices.Contains(Tags, t) {
			return errors.New("unknown tag")
		}
		if slices.Contains(tags[:i], t) {
			return errors.New("duplicate tag")
		}
	}
	return nil
}
