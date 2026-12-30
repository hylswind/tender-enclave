// Command interop plays the enclave service with fresh random keys, for a live
// test against another implementation of the protocol. It reads one JSON command
// per line on standard input and writes one JSON reply per line. It checks no ID
// token, applies no rules and stores nothing. For tests only.
package main

import (
	"bufio"
	"crypto/hpke"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"log"
	"os"

	"github.com/hylswind/tender-enclave/pkg/protocol"
)

type command struct {
	Sealed protocol.Bytes `json:"sealed"`
}

type reply struct {
	KEMPublicKey     protocol.Bytes   `json:"kem_public_key,omitzero"`
	SigningPublicKey protocol.Bytes   `json:"signing_public_key,omitzero"`
	SealedResponse   protocol.Bytes   `json:"sealed_response,omitzero"`
	Written          *protocol.Record `json:"written,omitzero"`
	Error            string           `json:"error,omitzero"`
}

type server struct {
	kem        hpke.PrivateKey
	sign       *mldsa.PrivateKey
	storageKey []byte
	email      map[protocol.Role]string
	request    *protocol.Record
	tender     *protocol.Record
}

func main() {
	kem, err := hpke.MLKEM768().GenerateKey()
	if err != nil {
		log.Fatal(err)
	}
	sign, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		log.Fatal(err)
	}
	s := &server{kem: kem, sign: sign, storageKey: random(32), email: map[protocol.Role]string{
		protocol.RoleBuyer: "buyer@example.com", protocol.RoleSeller: "seller@example.com",
	}}
	send(reply{KEMPublicKey: kem.PublicKey().Bytes(), SigningPublicKey: sign.PublicKey().Bytes()})
	in := bufio.NewReader(os.Stdin)
	for {
		line, err := in.ReadBytes('\n')
		if err != nil {
			return
		}
		var c command
		if err := json.Unmarshal(line, &c); err != nil {
			log.Fatal(err)
		}
		r, err := s.handle(c)
		if err != nil {
			r = reply{Error: err.Error()}
		}
		send(r)
	}
}

func random(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

func send(r reply) {
	b, err := json.Marshal(r)
	if err != nil {
		log.Fatal(err)
	}
	os.Stdout.Write(append(b, '\n'))
}

func (s *server) handle(c command) (reply, error) {
	session, err := protocol.OpenCall(s.kem, c.Sealed)
	if err != nil {
		return reply{}, err
	}
	result, written, err := s.call(session)
	if err != nil {
		return reply{}, err
	}
	sealed, err := session.SealResult(result)
	return reply{SealedResponse: sealed, Written: written}, err
}

func (s *server) call(session *protocol.Session) (any, *protocol.Record, error) {
	call, cert, err := session.Verify(s.sign.PublicKey())
	if err != nil {
		return nil, nil, err
	}
	switch call.Op {
	case protocol.OpRegister:
		var p protocol.RegisterParams
		if err := protocol.DecodeParams(call, &p); err != nil {
			return nil, nil, err
		}
		b, err := protocol.IssueCertificate(s.sign, protocol.Certificate{
			Role: *p.Role, IssuedAt: 1800000000, Email: s.email[*p.Role],
			KEMPublicKey: p.KEMPublicKey, SigningPublicKey: p.SigningPublicKey,
		})
		return protocol.RegisterResult{Certificate: b}, nil, err
	case protocol.OpCreateRequest:
		var p protocol.CreateRequestParams
		if err := protocol.DecodeParams(call, &p); err != nil {
			return nil, nil, err
		}
		s.request, err = protocol.NewRequestRecord(s.sign, s.storageKey, protocol.RequestPublic{
			RequestID: p.RequestID, Title: p.Title, Description: p.Description, Tags: p.Tags,
			CreatedAt: 1800000000, ExpiresAt: p.ExpiresAt,
		}, protocol.Owner{Email: cert.Email, KEMPublicKey: cert.KEMPublicKey, SigningPublicKey: cert.SigningPublicKey})
		if err != nil {
			return nil, nil, err
		}
		return protocol.CreateRequestResult{Request: protocol.Record{
			PublicBytes: s.request.PublicBytes, EnclaveSig: s.request.EnclaveSig,
		}}, s.request, nil
	case protocol.OpSubmitTender:
		var p protocol.SubmitTenderParams
		if err := protocol.DecodeParams(call, &p); err != nil {
			return nil, nil, err
		}
		req, err := protocol.VerifyRequest(s.sign.PublicKey(), s.request)
		if err != nil {
			return nil, nil, err
		}
		owner, err := protocol.OpenOwner(s.storageKey, req, s.request.SealedOwner)
		if err != nil {
			return nil, nil, err
		}
		s.tender, err = protocol.NewTenderRecord(s.sign, owner.KEMPublicKey, cert.KEMPublicKey, 1800000001, protocol.TenderContent{
			TenderID: hex.EncodeToString(random(16)), RequestID: p.RequestID, SellerEmail: cert.Email,
			Price: p.Price, Currency: p.Currency, Message: p.Message,
		})
		if err != nil {
			return nil, nil, err
		}
		return protocol.SubmitTenderResult{Tender: protocol.Record{
			PublicBytes: s.tender.PublicBytes, EnclaveSig: s.tender.EnclaveSig, SealedForSeller: s.tender.SealedForSeller,
		}}, s.tender, nil
	case protocol.OpAward:
		var p protocol.AwardParams
		if err := protocol.DecodeParams(call, &p); err != nil {
			return nil, nil, err
		}
		tender, err := protocol.VerifyTender(s.sign.PublicKey(), s.tender)
		if err != nil {
			return nil, nil, err
		}
		award, err := protocol.NewAwardRecord(s.sign, tender, cert.Email, 1800000002)
		if err != nil {
			return nil, nil, err
		}
		return protocol.AwardResult{Awards: []protocol.Bytes{award.PublicBytes}}, award, nil
	}
	return nil, nil, errors.New("unknown operation")
}
