// Command vectors regenerates the files that the Go side contributes to
// protocol/vectors. README.md lists the steps in order.
package main

import (
	"crypto/sha256"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"log"
	"os"
	"path/filepath"

	"github.com/hylswind/tender-enclave/pkg/protocol"
)

const (
	issuedAt  = 1800000000
	expiresAt = issuedAt + 14*24*3600
	requestID = "00112233445566778899aabbccddeeff"
	tenderID  = "ffeeddccbbaa99887766554433221100"
)

// Keys mirrors vectors/keys.json.
type Keys struct {
	Note       string         `json:"note"`
	StorageKey protocol.Bytes `json:"storage_key"`
	Enclave    KeyPair        `json:"enclave"`
	Buyer      KeyPair        `json:"buyer"`
	Seller     KeyPair        `json:"seller"`
}

type KeyPair struct {
	KEMSeed          protocol.Bytes `json:"kem_seed"`
	SigningSeed      protocol.Bytes `json:"signing_seed"`
	KEMPublicKey     protocol.Bytes `json:"kem_public_key"`
	SigningPublicKey protocol.Bytes `json:"signing_public_key"`
	Email            string         `json:"email,omitzero"`
	GoogleNonce      string         `json:"google_nonce,omitzero"`
	Certificate      protocol.Bytes `json:"certificate,omitzero"`
}

func main() {
	if len(os.Args) != 3 {
		log.Fatal("usage: vectors keys|records <vectors directory>")
	}
	dir := os.Args[2]
	switch os.Args[1] {
	case "keys":
		write(dir, "keys.json", makeKeys())
	case "records":
		write(dir, "from-go.json", makeRecords(dir))
	default:
		log.Fatal("unknown step")
	}
}

func must[T any](v T, err error) T {
	if err != nil {
		log.Fatal(err)
	}
	return v
}

func write(dir, name string, v any) {
	b := must(json.Marshal(v, jsontext.WithIndent("  ")))
	if err := os.WriteFile(filepath.Join(dir, name), append(b, '\n'), 0o644); err != nil {
		log.Fatal(err)
	}
}

func read(dir, name string, v any) {
	if err := json.Unmarshal(must(os.ReadFile(filepath.Join(dir, name))), v); err != nil {
		log.Fatal(err)
	}
}

// seed derives a test seed from a label, so nobody mistakes it for a secret.
func seed(label string, n int) protocol.Bytes {
	a := sha256.Sum256([]byte("tender test vector " + label + " 1"))
	b := sha256.Sum256([]byte("tender test vector " + label + " 2"))
	return append(a[:], b[:]...)[:n]
}

func pair(name string) KeyPair {
	k := KeyPair{KEMSeed: seed(name+" kem", 64), SigningSeed: seed(name+" signing", 32)}
	k.KEMPublicKey = must(protocol.ParseKEMPrivateKey(k.KEMSeed)).PublicKey().Bytes()
	k.SigningPublicKey = must(protocol.ParseSigningPrivateKey(k.SigningSeed)).PublicKey().Bytes()
	return k
}

func makeKeys() Keys {
	k := Keys{
		Note:       "Public test values derived from fixed labels. Never use them outside tests.",
		StorageKey: seed("storage", 32),
		Enclave:    pair("enclave"), Buyer: pair("buyer"), Seller: pair("seller"),
	}
	k.Buyer.Email, k.Seller.Email = "buyer@example.com", "seller.with.a.longer.address@example.com"
	enclave := must(protocol.ParseSigningPrivateKey(k.Enclave.SigningSeed))
	for role, u := range []*KeyPair{&k.Buyer, &k.Seller} {
		u.GoogleNonce = protocol.GoogleNonce(u.KEMPublicKey, u.SigningPublicKey)
		u.Certificate = must(protocol.IssueCertificate(enclave, protocol.Certificate{
			Role: protocol.Role(role), IssuedAt: issuedAt, Email: u.Email,
			KEMPublicKey: u.KEMPublicKey, SigningPublicKey: u.SigningPublicKey,
		}))
	}
	return k
}

type hpkeVector struct {
	Info      string         `json:"info"`
	Plaintext protocol.Bytes `json:"plaintext"`
	Sealed    protocol.Bytes `json:"sealed"`
}

type responseVector struct {
	Op             string         `json:"op"`
	SealedResponse protocol.Bytes `json:"sealed_response"`
	Response       jsontext.Value `json:"response"`
}

type fromGo struct {
	Note        string                 `json:"note"`
	HPKEToBuyer hpkeVector             `json:"hpke_to_buyer"`
	Request     *protocol.Record       `json:"request"`
	Tender      *protocol.Record       `json:"tender"`
	Award       *protocol.Record       `json:"award"`
	Content     protocol.TenderContent `json:"tender_content"`
	BuyerEmail  string                 `json:"buyer_email"`
	Responses   []responseVector       `json:"responses"`
}

func makeRecords(dir string) fromGo {
	var k Keys
	read(dir, "keys.json", &k)
	var js struct {
		Calls []struct {
			Op     string         `json:"op"`
			Sealed protocol.Bytes `json:"sealed"`
		} `json:"calls"`
	}
	read(dir, "from-js.json", &js)
	enclave := must(protocol.ParseSigningPrivateKey(k.Enclave.SigningSeed))
	enclaveKEM := must(protocol.ParseKEMPrivateKey(k.Enclave.KEMSeed))

	out := fromGo{Note: "Produced by the Go implementation.", BuyerEmail: k.Buyer.Email}
	plaintext := []byte("sealed by Go")
	out.HPKEToBuyer = hpkeVector{"tender/v1/test", plaintext,
		must(protocol.HPKESeal(must(protocol.ParseKEMPublicKey(k.Buyer.KEMPublicKey)), "tender/v1/test", plaintext))}
	out.Request = must(protocol.NewRequestRecord(enclave, k.StorageKey, protocol.RequestPublic{
		RequestID: requestID, Title: "Website redesign 網站改版 <&>", Description: "Line 1\nLine 2 \U0001f4c4",
		Tags: []string{"Software development", "Graphic and UI design"}, CreatedAt: issuedAt, ExpiresAt: expiresAt,
	}, protocol.Owner{Email: k.Buyer.Email, KEMPublicKey: k.Buyer.KEMPublicKey, SigningPublicKey: k.Buyer.SigningPublicKey}))
	out.Content = protocol.TenderContent{
		TenderID: tenderID, RequestID: requestID, SellerEmail: k.Seller.Email,
		Price: "480000", Currency: "TWD", Message: "六週完成。 Six weeks <&>.",
	}
	out.Tender = must(protocol.NewTenderRecord(enclave, k.Buyer.KEMPublicKey, k.Seller.KEMPublicKey, issuedAt+60, out.Content))
	tender := must(protocol.VerifyTender(enclave.PublicKey(), out.Tender))
	out.Award = must(protocol.NewAwardRecord(enclave, tender, k.Buyer.Email, issuedAt+120))

	strip := func(r protocol.Record) protocol.Record {
		r.Type, r.SealedOwner, r.SealedForBuyer = "", nil, nil
		return r
	}
	results := map[string]any{
		protocol.OpRegister:      protocol.RegisterResult{Certificate: k.Buyer.Certificate},
		protocol.OpCreateRequest: protocol.CreateRequestResult{Request: strip(*out.Request)},
		protocol.OpSubmitTender:  protocol.SubmitTenderResult{Tender: strip(*out.Tender)},
	}
	for _, c := range js.Calls {
		s := must(protocol.OpenCall(enclaveKEM, c.Sealed))
		v := responseVector{Op: c.Op}
		if r, ok := results[c.Op]; ok {
			v.SealedResponse = must(s.SealResult(r))
			v.Response = must(json.Marshal(protocol.Response{OK: true, Result: must(json.Marshal(r))}))
		} else {
			v.SealedResponse = must(s.SealError(protocol.ErrNotOwner))
			v.Response = must(json.Marshal(protocol.Response{Error: protocol.ErrNotOwner}))
		}
		out.Responses = append(out.Responses, v)
	}
	return out
}
