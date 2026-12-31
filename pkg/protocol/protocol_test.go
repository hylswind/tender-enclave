package protocol

import (
	"bytes"
	"crypto/hpke"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
)

type keyPair struct {
	KEMSeed          Bytes  `json:"kem_seed"`
	SigningSeed      Bytes  `json:"signing_seed"`
	KEMPublicKey     Bytes  `json:"kem_public_key"`
	SigningPublicKey Bytes  `json:"signing_public_key"`
	Email            string `json:"email"`
	GoogleNonce      string `json:"google_nonce"`
	Certificate      Bytes  `json:"certificate"`
}

type keySet struct {
	StorageKey Bytes `json:"storage_key"`
	Enclave    keyPair
	Buyer      keyPair
	Seller     keyPair
}

type jsVectors struct {
	HPKE struct {
		Info          string
		Plaintext     Bytes
		Sealed        Bytes
		ExportContext string `json:"export_context"`
		Exported      Bytes
	} `json:"hpke_to_enclave"`
	Calls []struct {
		Op          string
		Outer       Outer
		Sealed      Bytes
		Inner       string
		ResponseKey Bytes `json:"response_key"`
	}
}

type goVectors struct {
	HPKE struct {
		Info      string
		Plaintext Bytes
		Sealed    Bytes
	} `json:"hpke_to_buyer"`
	Request, Tender, Award Record
	Content                TenderContent `json:"tender_content"`
	BuyerEmail             string        `json:"buyer_email"`
	Responses              []struct {
		Op             string
		SealedResponse Bytes `json:"sealed_response"`
		Response       jsontext.Value
	}
}

func load[T any](t *testing.T, name string) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(ok(os.ReadFile("../../protocol/vectors/"+name))(t), &v, json.MatchCaseInsensitiveNames(true)); err != nil {
		t.Fatal(err)
	}
	return v
}

// ok unwraps a (value, error) pair: ok(f())(t).
func ok[T any](v T, err error) func(*testing.T) T {
	return func(t *testing.T) T {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
}

func flip(b []byte, i int) Bytes {
	c := bytes.Clone(b)
	c[i] ^= 1
	return c
}

func TestKeysAndCertificates(t *testing.T) {
	k := load[keySet](t, "keys.json")
	enclave := ok(ParseSigningPublicKey(k.Enclave.SigningPublicKey))(t)
	for role, u := range []keyPair{k.Buyer, k.Seller} {
		if got := ok(ParseKEMPrivateKey(u.KEMSeed))(t).PublicKey().Bytes(); !bytes.Equal(got, u.KEMPublicKey) {
			t.Error("KEM public key differs")
		}
		if got := ok(ParseSigningPrivateKey(u.SigningSeed))(t).PublicKey().Bytes(); !bytes.Equal(got, u.SigningPublicKey) {
			t.Error("signing public key differs")
		}
		if got := GoogleNonce(u.KEMPublicKey, u.SigningPublicKey); got != u.GoogleNonce {
			t.Error("nonce differs")
		}
		c := ok(VerifyCertificate(enclave, u.Certificate))(t)
		if c.Role != Role(role) || c.Email != u.Email || c.IssuedAt != 1800000000 ||
			!bytes.Equal(c.KEMPublicKey, u.KEMPublicKey) || !bytes.Equal(c.SigningPublicKey, u.SigningPublicKey) {
			t.Errorf("unexpected certificate: %d %q", c.Role, c.Email)
		}
		if len(u.Certificate) != 6709 {
			t.Errorf("certificate is %d bytes", len(u.Certificate))
		}
		for _, i := range []int{0, 1, 9, 10, 300, 2000, 3399, 3400, 6708} {
			if _, err := VerifyCertificate(enclave, flip(u.Certificate, i)); err == nil {
				t.Errorf("accepted a certificate with byte %d changed", i)
			}
		}
	}
}

func TestOpenFromJS(t *testing.T) {
	k, js := load[keySet](t, "keys.json"), load[jsVectors](t, "from-js.json")
	kem := ok(ParseKEMPrivateKey(k.Enclave.KEMSeed))(t)

	r := ok(hpke.NewRecipient(js.HPKE.Sealed[:encSize], kem, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(js.HPKE.Info)))(t)
	if got := ok(r.Open(nil, js.HPKE.Sealed[encSize:]))(t); !bytes.Equal(got, js.HPKE.Plaintext) {
		t.Error("plaintext differs")
	}
	if got := ok(r.Export(js.HPKE.ExportContext, len(js.HPKE.Exported)))(t); !bytes.Equal(got, js.HPKE.Exported) {
		t.Error("exported secret differs")
	}
	if _, err := HPKEOpen(kem, "tender/v1/other", js.HPKE.Sealed); err == nil {
		t.Error("opened with a different info")
	}

}

func TestCallsFromJS(t *testing.T) {
	k, js := load[keySet](t, "keys.json"), load[jsVectors](t, "from-js.json")
	kem := ok(ParseKEMPrivateKey(k.Enclave.KEMSeed))(t)
	enclave := ok(ParseSigningPublicKey(k.Enclave.SigningPublicKey))(t)
	if len(js.Calls) != 4 {
		t.Fatalf("%d calls", len(js.Calls))
	}
	for _, v := range js.Calls {
		t.Run(v.Op, func(t *testing.T) {
			s := ok(OpenCall(kem, v.Sealed))(t)
			if !bytes.Equal(s.responseKey, v.ResponseKey) {
				t.Error("response key differs")
			}
			call, cert, err := s.Verify(enclave)
			if err != nil {
				t.Fatal(err)
			}
			if call.Op != v.Op {
				t.Errorf("op is %q", call.Op)
			}
			var want InnerCall
			if err := unmarshalStrict([]byte(v.Inner), &want); err != nil || !reflect.DeepEqual(*call, want) {
				t.Errorf("inner call differs: %v", err)
			}
			switch v.Op {
			case OpRegister:
				var p RegisterParams
				if err := DecodeParams(call, &p); err != nil || *p.Role != RoleBuyer || p.Code != "4/authorization-code" ||
					p.CodeVerifier != strings.Repeat("v", 43) || p.RedirectURI != "http://127.0.0.1:50000" ||
					!bytes.Equal(p.KEMPublicKey, k.Buyer.KEMPublicKey) || !bytes.Equal(p.SigningPublicKey, k.Buyer.SigningPublicKey) {
					t.Errorf("unexpected params: %v", err)
				}
				if cert != nil {
					t.Error("register returned a certificate")
				}
				if len(v.Sealed) != encSize+1+RegisterInnerSize+16 {
					t.Errorf("sealed register is %d bytes", len(v.Sealed))
				}
			case OpCreateRequest:
				var p CreateRequestParams
				if err := DecodeParams(call, &p); err != nil || p.Title != "Website redesign 網站改版 <&>" || p.ExpiresAt != 1801209600 || cert.Email != k.Buyer.Email {
					t.Errorf("unexpected params: %v", err)
				}
			case OpSubmitTender:
				var p SubmitTenderParams
				if err := DecodeParams(call, &p); err != nil || p.RequestID != v.Outer.RequestID || cert.Email != v.Outer.SellerEmail || p.Price != "480000" {
					t.Errorf("unexpected params: %v", err)
				}
			case OpAward:
				var p AwardParams
				if err := DecodeParams(call, &p); err != nil || p.RequestID != v.Outer.RequestID || !slices.Equal(p.TenderIDs, v.Outer.TenderIDs) {
					t.Errorf("unexpected params: %v", err)
				}
			}
			for _, i := range []int{0, encSize - 1, encSize, len(v.Sealed) - 1} {
				if _, err := OpenCall(kem, flip(v.Sealed, i)); err == nil {
					t.Errorf("opened a call with byte %d changed", i)
				}
			}
			// Bytes changed inside the seal, as a dishonest client could do.
			last := len(s.plaintext) - 1
			bad := &Session{plaintext: flip(s.plaintext, last)}
			if v.Op != OpRegister {
				bad.plaintext = bytes.Replace(s.plaintext, []byte(call.CallID), []byte(strings.Repeat("0", 32)), 1)
			}
			if _, _, err := bad.Verify(enclave); err == nil {
				t.Error("accepted a changed inner call")
			}
		})
	}
}

func TestResponses(t *testing.T) {
	k, js, g := load[keySet](t, "keys.json"), load[jsVectors](t, "from-js.json"), load[goVectors](t, "from-go.json")
	kem := ok(ParseKEMPrivateKey(k.Enclave.KEMSeed))(t)
	for i, v := range g.Responses {
		var want Response
		if err := v.Response.Compact(); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(v.Response, &want); err != nil {
			t.Fatal(err)
		}
		if got := ok(openResponse(js.Calls[i].ResponseKey, v.SealedResponse))(t); !reflect.DeepEqual(*got, want) {
			t.Errorf("%s: response differs", v.Op)
		}
	}
	// The same call answered twice exports the same key, so nonces must differ.
	a := ok(ok(OpenCall(kem, js.Calls[0].Sealed))(t).SealError(ErrNotOwner))(t)
	b := ok(ok(OpenCall(kem, js.Calls[0].Sealed))(t).SealError(ErrBadIDToken))(t)
	if bytes.Equal(a[:nonceSize], b[:nonceSize]) {
		t.Error("nonce reused")
	}
	if len(a) != len(b) {
		t.Error("error responses differ in size")
	}
}

func TestRecords(t *testing.T) {
	k, g := load[keySet](t, "keys.json"), load[goVectors](t, "from-go.json")
	enclave := ok(ParseSigningPublicKey(k.Enclave.SigningPublicKey))(t)
	buyer, seller := ok(ParseKEMPrivateKey(k.Buyer.KEMSeed))(t), ok(ParseKEMPrivateKey(k.Seller.KEMSeed))(t)

	if got := ok(HPKEOpen(buyer, g.HPKE.Info, g.HPKE.Sealed))(t); !bytes.Equal(got, g.HPKE.Plaintext) {
		t.Error("plaintext differs")
	}
	req := ok(VerifyRequest(enclave, &g.Request))(t)
	owner := ok(OpenOwner(k.StorageKey, req, g.Request.SealedOwner))(t)
	if owner.Email != k.Buyer.Email || !bytes.Equal(owner.SigningPublicKey, k.Buyer.SigningPublicKey) || !bytes.Equal(owner.KEMPublicKey, k.Buyer.KEMPublicKey) {
		t.Error("owner differs")
	}
	other := *req
	other.RequestID = strings.Repeat("0", 32)
	if _, err := OpenOwner(k.StorageKey, &other, g.Request.SealedOwner); err == nil {
		t.Error("sealed_owner opened under another request")
	}

	ok(VerifyTender(enclave, &g.Tender))(t)
	for _, pt := range [][]byte{
		ok(HPKEOpen(buyer, InfoSealedForBuyer, g.Tender.SealedForBuyer))(t),
		ok(HPKEOpen(seller, InfoSealedForSeller, g.Tender.SealedForSeller))(t),
	} {
		var c TenderContent
		if err := unmarshalStrict(pt, &c); err != nil || c != g.Content {
			t.Errorf("tender content differs: %v", err)
		}
	}
	ok(VerifyAward(enclave, &g.Award))(t)
	if got := ok(DecodeEmail(ok(HPKEOpen(seller, InfoSealedContact, g.Award.SealedContact))(t)))(t); got != g.BuyerEmail {
		t.Error("contact differs")
	}

	// A valid signature over another record type, a changed public part and a
	// swapped sealed part are all rejected.
	if _, err := VerifyTender(enclave, &g.Award); err == nil {
		t.Error("award accepted as a tender")
	}
	bad := g.Tender
	bad.PublicBytes = flip(bad.PublicBytes, 20)
	if _, err := VerifyTender(enclave, &bad); err == nil {
		t.Error("changed public part accepted")
	}
	bad = g.Tender
	bad.SealedForBuyer = bad.SealedForSeller
	if _, err := VerifyTender(enclave, &bad); err == nil {
		t.Error("swapped sealed part accepted")
	}
}

// Sizes must not depend on the length of an email or on the role.
func TestFixedSizes(t *testing.T) {
	k, g := load[keySet](t, "keys.json"), load[goVectors](t, "from-go.json")
	enclave := ok(ParseSigningPrivateKey(k.Enclave.SigningSeed))(t)
	enclaveKEM := ok(ParseKEMPublicKey(k.Enclave.KEMPublicKey))(t)
	tender := ok(VerifyTender(enclave.PublicKey(), &g.Tender))(t)
	sizes := map[[4]int]bool{}
	for i, email := range []string{"a@b.co", strings.Repeat("x", 242) + "@example.com"} {
		role := Role(i)
		cert := ok(IssueCertificate(enclave, Certificate{role, 1, email, k.Buyer.KEMPublicKey, k.Buyer.SigningPublicKey}))(t)
		reg := ok(SealCall(enclaveKEM, OpRegister, strings.Repeat("0", 32), RegisterParams{&role, strings.Repeat("c", 1+len(email)), "", "", k.Buyer.KEMPublicKey, k.Buyer.SigningPublicKey}, nil, nil))(t)
		req := ok(NewRequestRecord(enclave, k.StorageKey, RequestPublic{RequestID: tender.RequestID}, Owner{email, k.Buyer.KEMPublicKey, k.Buyer.SigningPublicKey}))(t)
		award := ok(NewAwardRecord(enclave, tender, email, 1))(t)
		sizes[[4]int{len(cert), len(reg.Sealed), len(req.SealedOwner), len(award.SealedContact)}] = true
	}
	if len(sizes) != 1 {
		t.Errorf("sizes differ: %v", sizes)
	}
	role := RoleBuyer
	if _, err := SealCall(enclaveKEM, OpRegister, strings.Repeat("0", 32), RegisterParams{&role, strings.Repeat("c", 8192), "", "", nil, nil}, nil, nil); err == nil {
		t.Error("oversized register call accepted")
	}
}

func TestRegisterParams(t *testing.T) {
	k := load[keySet](t, "keys.json")
	role := RoleBuyer
	verifier := strings.Repeat("v", 43)
	for _, c := range []struct {
		code, verifier, redirect string
		valid                    bool
	}{
		{"4/0A-b_c", verifier, "http://127.0.0.1:1", true},
		{strings.Repeat("c", 512), strings.Repeat("a-._~", 25), "http://127.0.0.1:65535", true},
		{"", verifier, "http://127.0.0.1:1", false},
		{"a b", verifier, "http://127.0.0.1:1", false},
		{strings.Repeat("c", 513), verifier, "http://127.0.0.1:1", false},
		{"c", verifier[1:], "http://127.0.0.1:1", false},
		{"c", strings.Repeat("v", 129), "http://127.0.0.1:1", false},
		{"c", verifier + "+", "http://127.0.0.1:1", false},
		{"c", verifier, "http://127.0.0.1", false},
		{"c", verifier, "http://127.0.0.1:1/", false},
		{"c", verifier, "http://localhost:1", false},
		{"c", verifier, "https://example.com", false},
	} {
		p := RegisterParams{&role, c.code, c.verifier, c.redirect, k.Buyer.KEMPublicKey, k.Buyer.SigningPublicKey}
		if err := p.Validate(); (err == nil) != c.valid {
			t.Errorf("%.20q %.50q %q: %v", c.code, c.verifier, c.redirect, err)
		}
	}
}

func TestVerifyRejects(t *testing.T) {
	k := load[keySet](t, "keys.json")
	kem := ok(ParseKEMPrivateKey(k.Enclave.KEMSeed))(t)
	enclave := ok(ParseSigningPublicKey(k.Enclave.SigningPublicKey))(t)
	buyer, seller := ok(ParseSigningPrivateKey(k.Buyer.SigningSeed))(t), ok(ParseSigningPrivateKey(k.Seller.SigningSeed))(t)
	id := strings.Repeat("a", 32)
	params := AwardParams{id, []string{id}}
	code := func(c *ClientCall) string {
		_, _, err := ok(OpenCall(kem, c.Sealed))(t).Verify(enclave)
		var e *CallError
		if !errors.As(err, &e) {
			t.Fatalf("got %v", err)
		}
		return e.Code
	}
	if got := code(ok(SealCall(kem.PublicKey(), OpAward, id, params, seller, k.Buyer.Certificate))(t)); got != ErrBadSignature {
		t.Errorf("signature by another key: %s", got)
	}
	if got := code(ok(SealCall(kem.PublicKey(), OpAward, id, params, buyer, flip(k.Buyer.Certificate, 1)))(t)); got != ErrBadCertificate {
		t.Errorf("changed certificate: %s", got)
	}
	if got := code(ok(SealCall(kem.PublicKey(), OpAward, "x", params, buyer, k.Buyer.Certificate))(t)); got != ErrBadCall {
		t.Errorf("bad call id: %s", got)
	}
	// An award inside the unsigned register frame.
	frame := ok(Pad([]byte(`{"op":"award","call_id":"`+id+`","params":{}}`), RegisterInnerSize))(t)
	if got := code(ok(sealFrame(kem.PublicKey(), append([]byte{frameRegister}, frame...)))(t)); got != ErrBadCall {
		t.Errorf("unsigned award: %s", got)
	}
	if err := DecodeParams(&InnerCall{Params: jsontext.Value(`{"code":"x"}`)}, &RegisterParams{}); err == nil {
		t.Error("register without a role accepted")
	}
	if err := DecodeParams(&InnerCall{Params: jsontext.Value(`{"request_id":"` + id + `","tender_ids":["` + id + `"],"x":1}`)}, &AwardParams{}); err == nil {
		t.Error("unknown member accepted")
	}
}

func TestValidation(t *testing.T) {
	type cases[T any] struct{ Valid, Invalid []T }
	v := load[struct {
		Base64URL                                  cases[string]
		ID, Email, Price, Currency, Title, Message cases[string]
		Tags                                       cases[[]string]
		Frame                                      struct {
			Valid   [][2]string
			Invalid []string
		} `json:"frame_hex"`
	}](t, "validation.json")
	check := func(name string, c cases[string], f func(string) error) {
		for _, s := range c.Valid {
			if err := f(s); err != nil {
				t.Errorf("%s %q: %v", name, s, err)
			}
		}
		for _, s := range c.Invalid {
			if f(s) == nil {
				t.Errorf("%s %q accepted", name, s)
			}
		}
		if len(c.Valid) == 0 || len(c.Invalid) == 0 {
			t.Errorf("%s has no cases", name)
		}
	}
	check("base64url", v.Base64URL, func(s string) error { _, err := DecodeBytes(s); return err })
	check("id", v.ID, ValidateID)
	check("email", v.Email, ValidateEmail)
	check("price", v.Price, ValidatePrice)
	check("currency", v.Currency, ValidateCurrency)
	check("title", v.Title, ValidateTitle)
	check("message", v.Message, ValidateMessage)
	for _, tags := range v.Tags.Valid {
		if err := ValidateTags(tags); err != nil {
			t.Errorf("tags %q: %v", tags, err)
		}
	}
	for _, tags := range v.Tags.Invalid {
		if ValidateTags(tags) == nil {
			t.Errorf("tags %q accepted", tags)
		}
	}
	for _, c := range v.Frame.Valid {
		if got := ok(Unpad(ok(hex.DecodeString(c[0]))(t)))(t); hex.EncodeToString(got) != c[1] {
			t.Errorf("frame %s: %x", c[0], got)
		}
	}
	for _, c := range v.Frame.Invalid {
		if _, err := Unpad(ok(hex.DecodeString(c))(t)); err == nil {
			t.Errorf("frame %s accepted", c)
		}
	}

	var groups []struct{ Tags []string }
	if err := json.Unmarshal(ok(os.ReadFile("../../protocol/tags.json"))(t), &groups, json.MatchCaseInsensitiveNames(true)); err != nil {
		t.Fatal(err)
	}
	var all []string
	for _, g := range groups {
		all = append(all, g.Tags...)
	}
	if !slices.Equal(all, Tags) {
		t.Error("Tags differs from tags.json")
	}
}

func TestWireJSON(t *testing.T) {
	got := string(ok(json.Marshal(InvokeRequest{Op: OpAward, Outer: Outer{RequestID: "r", TenderIDs: []string{"t"}}, Sealed: Bytes{0xff}}))(t))
	if got != `{"op":"award","outer":{"request_id":"r","tender_ids":["t"]},"sealed":"_w","records":[]}` {
		t.Error(got)
	}
	got = string(ok(json.Marshal(InvokeReply{SealedResponse: Bytes{0}}))(t))
	if got != `{"sealed_response":"AA","writes":[]}` {
		t.Error(got)
	}
}
