// Package enclave implements the enclave service: the four operations behind
// POST /invoke and the key material they use. protocol/PROTOCOL.md at the root
// of the repository specifies the interface.
//
// Everything the operator service hands over is untrusted. Nothing here may
// write a confidential value, or the code of a sealed error, to a log.
package enclave

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"log"
	"slices"
	"time"

	"github.com/hylswind/tender-enclave/internal/google"
	"github.com/hylswind/tender-enclave/pkg/protocol"
)

// MaxLifetime is the longest time from now until a new request expires.
const MaxLifetime = 30 * 24 * time.Hour

// Service handles sealed calls. It keeps no application data.
type Service struct {
	Keys   *Keys
	Google *google.Client
	// Retention is how long after its expiry a request still accepts awards.
	Retention time.Duration
	Now       func() time.Time
}

var errSealedCall = errors.New("sealed call does not open")

func reject(code, reason string) error {
	return &protocol.CallError{Code: code, Err: errors.New(reason)}
}

// Invoke handles one call. An error means that there is no key to seal a
// response with. Every other failure is reported inside the sealed response.
func (s *Service) Invoke(ctx context.Context, req *protocol.InvokeRequest) (*protocol.InvokeReply, error) {
	session, err := protocol.OpenCall(s.Keys.KEM, req.Sealed)
	if err != nil {
		return nil, errSealedCall
	}
	result, writes, err := s.call(ctx, session, req)
	var sealed protocol.Bytes
	if err == nil {
		sealed, err = session.SealResult(result)
	}
	if err != nil {
		code := protocol.ErrInternal
		if e, ok := errors.AsType[*protocol.CallError](err); ok {
			code = e.Code
		}
		writes = nil
		if sealed, err = session.SealError(code); err != nil {
			return nil, err
		}
	}
	return &protocol.InvokeReply{SealedResponse: sealed, Writes: writes}, nil
}

func (s *Service) call(ctx context.Context, session *protocol.Session, req *protocol.InvokeRequest) (any, []protocol.Record, error) {
	call, cert, err := session.Verify(s.Keys.Signing.PublicKey())
	if err != nil {
		return nil, nil, err
	}
	switch call.Op {
	case protocol.OpRegister:
		return s.register(ctx, call, req)
	case protocol.OpCreateRequest:
		return s.createRequest(call, cert, req)
	case protocol.OpSubmitTender:
		return s.submitTender(call, cert, req)
	case protocol.OpAward:
		return s.award(call, cert, req)
	}
	return nil, nil, reject(protocol.ErrBadCall, "unknown operation")
}

func (s *Service) register(ctx context.Context, call *protocol.InnerCall, req *protocol.InvokeRequest) (any, []protocol.Record, error) {
	var p protocol.RegisterParams
	if err := protocol.DecodeParams(call, &p); err != nil {
		return nil, nil, err
	}
	if len(req.Records) != 0 {
		return nil, nil, reject(protocol.ErrBadRecord, "unexpected record")
	}
	if err := checkOuter(req, call.Op, protocol.Outer{}); err != nil {
		return nil, nil, err
	}
	email, err := s.googleEmail(ctx, &p)
	if err != nil {
		return nil, nil, err
	}
	cert, err := protocol.IssueCertificate(s.Keys.Signing, protocol.Certificate{
		Role: *p.Role, IssuedAt: s.Now().Unix(), Email: email,
		KEMPublicKey: p.KEMPublicKey, SigningPublicKey: p.SigningPublicKey,
	})
	return protocol.RegisterResult{Certificate: cert}, nil, err
}

// googleEmail completes the Google login in p. The nonce in the ID token ties the
// login to the keys in p, so nobody can use it with keys of their own.
func (s *Service) googleEmail(ctx context.Context, p *protocol.RegisterParams) (string, error) {
	var email string
	token, err := s.Google.Exchange(ctx, p.Code, p.CodeVerifier, p.RedirectURI)
	if err == nil {
		email, err = s.Google.Verify(ctx, token, protocol.GoogleNonce(p.KEMPublicKey, p.SigningPublicKey))
	}
	if err == nil {
		err = protocol.ValidateEmail(email)
	}
	switch {
	case err == nil:
		return email, nil
	case errors.Is(err, google.ErrUnavailable):
		log.Print(err)
		return "", &protocol.CallError{Code: protocol.ErrGoogleUnavailable, Err: err}
	case errors.Is(err, google.ErrBadCode):
		return "", &protocol.CallError{Code: protocol.ErrBadCode, Err: err}
	}
	return "", &protocol.CallError{Code: protocol.ErrBadIDToken, Err: err}
}

func (s *Service) createRequest(call *protocol.InnerCall, cert *protocol.Certificate, req *protocol.InvokeRequest) (any, []protocol.Record, error) {
	var p protocol.CreateRequestParams
	if err := decode(call, cert, protocol.RoleBuyer, &p); err != nil {
		return nil, nil, err
	}
	if len(req.Records) != 0 {
		return nil, nil, reject(protocol.ErrBadRecord, "unexpected record")
	}
	if err := checkOuter(req, call.Op, protocol.Outer{}); err != nil {
		return nil, nil, err
	}
	now := s.Now().Unix()
	if p.ExpiresAt <= now || p.ExpiresAt > now+seconds(MaxLifetime) {
		return nil, nil, reject(protocol.ErrExpiryOutOfRange, "expires_at is out of range")
	}
	r, err := protocol.NewRequestRecord(s.Keys.Signing, s.Keys.Storage, protocol.RequestPublic{
		RequestID: p.RequestID, Title: p.Title, Description: p.Description, Tags: p.Tags,
		CreatedAt: now, ExpiresAt: p.ExpiresAt,
	}, protocol.Owner{Email: cert.Email, KEMPublicKey: cert.KEMPublicKey, SigningPublicKey: cert.SigningPublicKey})
	if err != nil {
		return nil, nil, err
	}
	return protocol.CreateRequestResult{Request: protocol.Record{
		PublicBytes: r.PublicBytes, EnclaveSig: r.EnclaveSig,
	}}, []protocol.Record{*r}, nil
}

func (s *Service) submitTender(call *protocol.InnerCall, cert *protocol.Certificate, req *protocol.InvokeRequest) (any, []protocol.Record, error) {
	var p protocol.SubmitTenderParams
	if err := decode(call, cert, protocol.RoleSeller, &p); err != nil {
		return nil, nil, err
	}
	records, err := s.openRecords(req.Records, p.RequestID)
	if err != nil {
		return nil, nil, err
	}
	// A seller is an email with a KEM key, so new keys make a new seller. The key
	// alone is not enough, because it is public and anyone can register it.
	for _, t := range records.tenders {
		if t.RequestID != p.RequestID || t.SellerEmail != cert.Email || !bytes.Equal(t.SellerKEMPublicKey, cert.KEMPublicKey) {
			return nil, nil, reject(protocol.ErrBadRecord, "tender of another request or seller")
		}
	}
	if err := checkOuter(req, call.Op, protocol.Outer{RequestID: p.RequestID, SellerEmail: cert.Email}); err != nil {
		return nil, nil, err
	}
	now := s.Now().Unix()
	if now >= records.request.ExpiresAt {
		return nil, nil, reject(protocol.ErrRequestExpired, "request has expired")
	}
	if len(records.tenders) != 0 {
		return nil, nil, reject(protocol.ErrAlreadyTendered, "seller already has a tender")
	}
	r, err := protocol.NewTenderRecord(s.Keys.Signing, records.owner.KEMPublicKey, cert.KEMPublicKey, now, protocol.TenderContent{
		TenderID: hex.EncodeToString(random(16)), RequestID: p.RequestID, SellerEmail: cert.Email,
		Price: p.Price, Currency: p.Currency, Message: p.Message,
	})
	if err != nil {
		return nil, nil, err
	}
	return protocol.SubmitTenderResult{Tender: protocol.Record{
		PublicBytes: r.PublicBytes, EnclaveSig: r.EnclaveSig, SealedForSeller: r.SealedForSeller,
	}}, []protocol.Record{*r}, nil
}

func (s *Service) award(call *protocol.InnerCall, cert *protocol.Certificate, req *protocol.InvokeRequest) (any, []protocol.Record, error) {
	var p protocol.AwardParams
	if err := decode(call, cert, protocol.RoleBuyer, &p); err != nil {
		return nil, nil, err
	}
	records, err := s.openRecords(req.Records, p.RequestID)
	if err != nil {
		return nil, nil, err
	}
	for id := range records.tenders {
		if !slices.Contains(p.TenderIDs, id) {
			return nil, nil, reject(protocol.ErrBadRecord, "tender that the call does not name")
		}
	}
	if err := checkOuter(req, call.Op, protocol.Outer{RequestID: p.RequestID, TenderIDs: p.TenderIDs}); err != nil {
		return nil, nil, err
	}
	if !bytes.Equal(cert.SigningPublicKey, records.owner.SigningPublicKey) {
		return nil, nil, reject(protocol.ErrNotOwner, "caller does not own the request")
	}
	now := s.Now().Unix()
	if now >= records.request.ExpiresAt+seconds(s.Retention) {
		return nil, nil, reject(protocol.ErrRetentionEnded, "retention has ended")
	}
	result := protocol.AwardResult{}
	var writes []protocol.Record
	for _, id := range p.TenderIDs {
		t := records.tenders[id]
		if t == nil || t.RequestID != p.RequestID {
			return nil, nil, reject(protocol.ErrTenderMismatch, "named tender is missing or belongs to another request")
		}
		r, err := protocol.NewAwardRecord(s.Keys.Signing, t, records.owner.Email, now)
		if err != nil {
			return nil, nil, err
		}
		result.Awards = append(result.Awards, r.PublicBytes)
		writes = append(writes, *r)
	}
	return result, writes, nil
}

// decode checks the role of the caller and decodes the parameters.
func decode(call *protocol.InnerCall, cert *protocol.Certificate, role protocol.Role, params interface{ Validate() error }) error {
	if cert.Role != role {
		return reject(protocol.ErrWrongRole, "operation belongs to the other role")
	}
	return protocol.DecodeParams(call, params)
}

// checkOuter compares the unsealed header with the values from inside the
// sealed call.
func checkOuter(req *protocol.InvokeRequest, op string, want protocol.Outer) error {
	if req.Op != op || req.Outer.RequestID != want.RequestID || req.Outer.SellerEmail != want.SellerEmail ||
		!slices.Equal(req.Outer.TenderIDs, want.TenderIDs) {
		return reject(protocol.ErrOuterMismatch, "outer header differs from the sealed call")
	}
	return nil
}

// records holds verified records.
type records struct {
	request *protocol.RequestPublic
	owner   *protocol.Owner
	tenders map[string]*protocol.TenderPublic // By tender ID
}

// openRecords verifies the signature and the sealed parts of every record. They
// must be the request with the given ID and any number of distinct tenders,
// whose IDs the caller still has to compare.
func (s *Service) openRecords(in []protocol.Record, requestID string) (*records, error) {
	pk := s.Keys.Signing.PublicKey()
	out := &records{tenders: map[string]*protocol.TenderPublic{}}
	var sealedOwner []byte
	for i := range in {
		r := &in[i]
		// The type member is unsigned, so the signed type decides.
		if p, err := protocol.VerifyRequest(pk, r); err == nil {
			if out.request != nil || r.SealedOwner == nil {
				return nil, reject(protocol.ErrBadRecord, "second request or missing sealed part")
			}
			out.request, sealedOwner = p, r.SealedOwner
		} else if t, err := protocol.VerifyTender(pk, r); err == nil {
			if out.tenders[t.TenderID] != nil || r.SealedForBuyer == nil || r.SealedForSeller == nil {
				return nil, reject(protocol.ErrBadRecord, "repeated tender or missing sealed part")
			}
			out.tenders[t.TenderID] = t
		} else {
			return nil, reject(protocol.ErrBadRecord, "record does not verify")
		}
	}
	if out.request == nil || out.request.RequestID != requestID {
		return nil, reject(protocol.ErrBadRecord, "request is missing")
	}
	var err error
	if out.owner, err = protocol.OpenOwner(s.Keys.Storage, out.request, sealedOwner); err != nil {
		return nil, reject(protocol.ErrBadRecord, "sealed_owner does not open")
	}
	return out, nil
}

func seconds(d time.Duration) int64 { return int64(d / time.Second) }
