package protocol

import (
	"crypto/hpke"
	"crypto/mldsa"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
)

// Outer holds the unsealed header fields of a sealed call that reach the
// enclave service.
type Outer struct {
	RequestID   string   `json:"request_id,omitzero"`
	SellerEmail string   `json:"seller_email,omitzero"`
	TenderIDs   []string `json:"tender_ids,omitzero"`
}

// InvokeRequest is the body of POST /invoke.
type InvokeRequest struct {
	Op      string   `json:"op"`
	Outer   Outer    `json:"outer"`
	Sealed  Bytes    `json:"sealed"`
	Records []Record `json:"records"`
}

// InvokeReply is the success body of POST /invoke.
type InvokeReply struct {
	SealedResponse Bytes    `json:"sealed_response"`
	Writes         []Record `json:"writes"`
}

// ErrorReply is the body of a plain error of POST /invoke.
type ErrorReply struct {
	Error string `json:"error"`
}

// InnerCall is the JSON inside a sealed call.
type InnerCall struct {
	Op          string         `json:"op"`
	CallID      string         `json:"call_id"`
	Certificate Bytes          `json:"certificate,omitzero"`
	Params      jsontext.Value `json:"params"`
}

// RegisterParams holds the result of a Google login in place of an ID token. The
// enclave service gets the ID token from Google itself.
type RegisterParams struct {
	Role             *Role  `json:"role"`
	Code             string `json:"code"`
	CodeVerifier     string `json:"code_verifier"`
	RedirectURI      string `json:"redirect_uri"`
	KEMPublicKey     Bytes  `json:"kem_public_key"`
	SigningPublicKey Bytes  `json:"signing_public_key"`
}

type CreateRequestParams struct {
	RequestID   string   `json:"request_id"`
	Title       string   `json:"title"`
	Description string   `json:"description"`
	Tags        []string `json:"tags"`
	ExpiresAt   int64    `json:"expires_at"`
}

type SubmitTenderParams struct {
	RequestID string `json:"request_id"`
	Price     string `json:"price"`
	Currency  string `json:"currency"`
	Message   string `json:"message"`
}

type AwardParams struct {
	RequestID string   `json:"request_id"`
	TenderIDs []string `json:"tender_ids"`
}

// Validate checks formats only. Clock and permission checks belong to the
// enclave service.
func (p *RegisterParams) Validate() error {
	if p.Role == nil || (*p.Role != RoleBuyer && *p.Role != RoleSeller) {
		return errors.New("invalid role")
	}
	if err := errors.Join(validateCode(p.Code), validateCodeVerifier(p.CodeVerifier), validateRedirectURI(p.RedirectURI)); err != nil {
		return err
	}
	if _, err := ParseKEMPublicKey(p.KEMPublicKey); err != nil {
		return err
	}
	_, err := ParseSigningPublicKey(p.SigningPublicKey)
	return err
}

func (p *CreateRequestParams) Validate() error {
	return errors.Join(ValidateID(p.RequestID), ValidateTitle(p.Title),
		ValidateDescription(p.Description), ValidateTags(p.Tags))
}

func (p *SubmitTenderParams) Validate() error {
	return errors.Join(ValidateID(p.RequestID), ValidatePrice(p.Price),
		ValidateCurrency(p.Currency), ValidateMessage(p.Message))
}

func (p *AwardParams) Validate() error {
	if err := ValidateID(p.RequestID); err != nil {
		return err
	}
	if len(p.TenderIDs) == 0 || len(p.TenderIDs) > MaxAwardBatch {
		return errors.New("invalid number of tender ids")
	}
	seen := map[string]bool{}
	for _, id := range p.TenderIDs {
		if err := ValidateID(id); err != nil {
			return err
		}
		if seen[id] {
			return errors.New("duplicate tender id")
		}
		seen[id] = true
	}
	return nil
}

const (
	frameRegister = 0
	frameSigned   = 1
)

// Session is an opened sealed call on the enclave side. It can seal a response
// even when the call inside turns out to be invalid.
type Session struct {
	plaintext   []byte
	responseKey []byte
}

// OpenCall opens a sealed call.
func OpenCall(enclave hpke.PrivateKey, sealed []byte) (*Session, error) {
	if len(sealed) < encSize {
		return nil, errors.New("sealed call too short")
	}
	r, err := hpke.NewRecipient(sealed[:encSize], enclave, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(InfoCall))
	if err != nil {
		return nil, err
	}
	pt, err := r.Open(nil, sealed[encSize:])
	if err != nil {
		return nil, err
	}
	key, err := r.Export(exportResponse, 32)
	if err != nil {
		return nil, err
	}
	return &Session{plaintext: pt, responseKey: key}, nil
}

// CallError is a rejected call and the code to report for it.
type CallError struct {
	Code string
	Err  error
}

func (e *CallError) Error() string { return e.Code + ": " + e.Err.Error() }
func (e *CallError) Unwrap() error { return e.Err }

// Verify parses the call inside the session and authenticates it. The returned
// certificate is nil for a register call, whose Google login the caller must
// still check. Errors are of type *CallError.
func (s *Session) Verify(enclave *mldsa.PublicKey) (*InnerCall, *Certificate, error) {
	fail := func(code string, err error) (*InnerCall, *Certificate, error) {
		return nil, nil, &CallError{code, err}
	}
	if len(s.plaintext) == 0 {
		return fail(ErrBadCall, errors.New("empty call"))
	}
	kind, body := s.plaintext[0], s.plaintext[1:]
	var inner, sig []byte
	switch kind {
	case frameRegister:
		if len(body) != RegisterInnerSize {
			return fail(ErrBadCall, errors.New("invalid register size"))
		}
		var err error
		if inner, err = Unpad(body); err != nil {
			return fail(ErrBadCall, err)
		}
	case frameSigned:
		if len(body) < SignatureSize {
			return fail(ErrBadCall, errors.New("call too short"))
		}
		sig, inner = body[:SignatureSize], body[SignatureSize:]
	default:
		return fail(ErrBadCall, errors.New("unknown frame"))
	}
	var call InnerCall
	if err := unmarshalStrict(inner, &call); err != nil {
		return fail(ErrBadCall, err)
	}
	if err := ValidateID(call.CallID); err != nil {
		return fail(ErrBadCall, err)
	}
	if (kind == frameRegister) != (call.Op == OpRegister) {
		return fail(ErrBadCall, errors.New("operation does not match frame"))
	}
	if kind == frameRegister {
		if call.Certificate != nil {
			return fail(ErrBadCall, errors.New("register carries a certificate"))
		}
		return &call, nil, nil
	}
	cert, err := VerifyCertificate(enclave, call.Certificate)
	if err != nil {
		return fail(ErrBadCertificate, err)
	}
	pk, err := ParseSigningPublicKey(cert.SigningPublicKey)
	if err != nil {
		return fail(ErrBadCertificate, err)
	}
	if err := verify(pk, ctxCall, inner, sig); err != nil {
		return fail(ErrBadSignature, err)
	}
	return &call, cert, nil
}

// DecodeParams strictly decodes the params of a call and validates them.
func DecodeParams(call *InnerCall, params interface{ Validate() error }) error {
	if err := unmarshalStrict(call.Params, params); err != nil {
		return &CallError{ErrBadParams, err}
	}
	if err := params.Validate(); err != nil {
		return &CallError{ErrBadParams, err}
	}
	return nil
}

// Response is the JSON inside a sealed response.
type Response struct {
	OK     bool           `json:"ok"`
	Result jsontext.Value `json:"result,omitzero"`
	Error  string         `json:"error,omitzero"`
}

// SealResult seals a success response.
func (s *Session) SealResult(result any) (Bytes, error) {
	raw, err := json.Marshal(result)
	if err != nil {
		return nil, err
	}
	b, err := json.Marshal(Response{OK: true, Result: raw})
	if err != nil {
		return nil, err
	}
	return s.seal(b, len(b)+4)
}

// SealError seals an error response. All error responses have the same size,
// so the operator cannot tell the codes apart.
func (s *Session) SealError(code string) (Bytes, error) {
	b, err := json.Marshal(Response{Error: code})
	if err != nil {
		return nil, err
	}
	return s.seal(b, ErrorResponseSize)
}

func (s *Session) seal(b []byte, size int) (Bytes, error) {
	frame, err := Pad(b, size)
	if err != nil {
		return nil, err
	}
	return aesSeal(s.responseKey, frame, nil)
}

// Results of the four operations.
type (
	RegisterResult struct {
		Certificate Bytes `json:"certificate"`
	}
	CreateRequestResult struct {
		Request Record `json:"request"`
	}
	SubmitTenderResult struct {
		Tender Record `json:"tender"`
	}
	AwardResult struct {
		Awards []Bytes `json:"awards"`
	}
)

// ClientCall is a sealed call on the sending side. It serves tests of the Go
// services.
type ClientCall struct {
	Sealed      Bytes
	responseKey []byte
}

// SealCall builds, signs and seals a call. For OpRegister, user and certificate
// are nil.
func SealCall(enclave hpke.PublicKey, op, callID string, params any, user *mldsa.PrivateKey, certificate []byte) (*ClientCall, error) {
	raw, err := json.Marshal(params)
	if err != nil {
		return nil, err
	}
	inner, err := json.Marshal(InnerCall{Op: op, CallID: callID, Certificate: certificate, Params: raw})
	if err != nil {
		return nil, err
	}
	var pt []byte
	if op == OpRegister {
		frame, err := Pad(inner, RegisterInnerSize)
		if err != nil {
			return nil, err
		}
		pt = append([]byte{frameRegister}, frame...)
	} else {
		sig, err := sign(user, ctxCall, inner)
		if err != nil {
			return nil, err
		}
		pt = append(append([]byte{frameSigned}, sig...), inner...)
	}
	return sealFrame(enclave, pt)
}

func sealFrame(enclave hpke.PublicKey, pt []byte) (*ClientCall, error) {
	enc, s, err := hpke.NewSender(enclave, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(InfoCall))
	if err != nil {
		return nil, err
	}
	ct, err := s.Seal(nil, pt)
	if err != nil {
		return nil, err
	}
	key, err := s.Export(exportResponse, 32)
	if err != nil {
		return nil, err
	}
	return &ClientCall{Sealed: append(enc, ct...), responseKey: key}, nil
}

// OpenResponse opens the sealed response to this call.
func (c *ClientCall) OpenResponse(sealed []byte) (*Response, error) {
	return openResponse(c.responseKey, sealed)
}

func openResponse(key, sealed []byte) (*Response, error) {
	frame, err := aesOpen(key, sealed, nil)
	if err != nil {
		return nil, err
	}
	b, err := Unpad(frame)
	if err != nil {
		return nil, err
	}
	var r Response
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, err
	}
	return &r, nil
}
