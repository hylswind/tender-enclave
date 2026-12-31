// Package protocol implements the byte formats shared by the enclave service,
// the operator service and the desktop apps. protocol/PROTOCOL.md at the root of
// the repository is the specification, and protocol/vectors holds the test
// vectors. The package uses only the standard library.
package protocol

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json/v2"
	"errors"
	"fmt"
)

// Operations carried by a sealed call.
const (
	OpRegister      = "register"
	OpCreateRequest = "create_request"
	OpSubmitTender  = "submit_tender"
	OpAward         = "award"
)

// Error codes. The first two are plain errors of POST /invoke. The others are
// only ever sent inside a sealed response.
const (
	ErrBadRequest    = "bad_request"
	ErrBadSealedCall = "bad_sealed_call"

	ErrBadCall           = "bad_call"
	ErrBadCertificate    = "bad_certificate"
	ErrBadSignature      = "bad_signature"
	ErrWrongRole         = "wrong_role"
	ErrBadCode           = "bad_code"
	ErrBadIDToken        = "bad_id_token"
	ErrGoogleUnavailable = "google_unavailable"
	ErrBadRecord         = "bad_record"
	ErrOuterMismatch     = "outer_mismatch"
	ErrBadParams         = "bad_params"
	ErrExpiryOutOfRange  = "expiry_out_of_range"
	ErrRequestExpired    = "request_expired"
	ErrAlreadyTendered   = "already_tendered"
	ErrNotOwner          = "not_owner"
	ErrRetentionEnded    = "retention_ended"
	ErrTenderMismatch    = "tender_mismatch"
	ErrInternal          = "internal"
)

// Domain separation strings.
const (
	ctxCertificate = "tender/v1/certificate"
	ctxRecord      = "tender/v1/record"
	ctxCall        = "tender/v1/call"

	InfoCall            = "tender/v1/call"
	InfoSealedForBuyer  = "tender/v1/sealed_for_buyer"
	InfoSealedForSeller = "tender/v1/sealed_for_seller"
	InfoSealedContact   = "tender/v1/sealed_contact"
	exportResponse      = "tender/v1/response"
)

const (
	emailSize = 254
	// RegisterInnerSize is the padded size of the inner register call.
	RegisterInnerSize = 8192
	// ErrorResponseSize is the padded size of every sealed error response.
	ErrorResponseSize = 256
	nonceSize         = 12
)

// Bytes is a binary value. In JSON it is an unpadded base64url string.
type Bytes []byte

func (b Bytes) String() string { return base64.RawURLEncoding.EncodeToString(b) }

func (b Bytes) MarshalText() ([]byte, error) { return []byte(b.String()), nil }

func (b *Bytes) UnmarshalText(text []byte) error {
	v, err := DecodeBytes(string(text))
	*b = v
	return err
}

// DecodeBytes decodes unpadded base64url. It rejects padding, line breaks and
// non-zero trailing bits, so each value has exactly one encoding.
func DecodeBytes(s string) (Bytes, error) {
	v, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil {
		return nil, err
	}
	if Bytes(v).String() != s { // The decoder skips \r and \n.
		return nil, errors.New("invalid base64url")
	}
	return v, nil
}

// Hash returns the SHA-256 hash of b.
func Hash(b []byte) Bytes {
	h := sha256.Sum256(b)
	return h[:]
}

// Pad returns len(data) as a 32 bit big-endian integer, then data, then zeros
// up to size. It fails when data does not fit, and never truncates.
func Pad(data []byte, size int) ([]byte, error) {
	if len(data) > size-4 {
		return nil, fmt.Errorf("%d bytes do not fit in a frame of %d", len(data), size)
	}
	out := make([]byte, size)
	binary.BigEndian.PutUint32(out, uint32(len(data)))
	copy(out[4:], data)
	return out, nil
}

// Unpad reverses Pad and rejects non-zero padding.
func Unpad(frame []byte) ([]byte, error) {
	if len(frame) < 4 {
		return nil, errors.New("frame too short")
	}
	n := uint64(binary.BigEndian.Uint32(frame))
	body := frame[4:]
	if n > uint64(len(body)) {
		return nil, errors.New("frame length out of range")
	}
	if !allZero(body[n:]) {
		return nil, errors.New("non-zero padding")
	}
	return body[:n], nil
}

func allZero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}

// EncodeEmail returns the fixed 254 byte form of an email address.
func EncodeEmail(email string) ([]byte, error) {
	if err := ValidateEmail(email); err != nil {
		return nil, err
	}
	out := make([]byte, emailSize)
	copy(out, email)
	return out, nil
}

// DecodeEmail reverses EncodeEmail.
func DecodeEmail(field []byte) (string, error) {
	if len(field) != emailSize {
		return "", errors.New("invalid email field size")
	}
	n := len(field)
	for n > 0 && field[n-1] == 0 {
		n--
	}
	email := string(field[:n])
	return email, ValidateEmail(email)
}

// unmarshalStrict decodes JSON, rejecting unknown members, duplicate members
// and invalid UTF-8.
func unmarshalStrict(data []byte, v any) error {
	return json.Unmarshal(data, v, json.RejectUnknownMembers(true))
}
