package enclave

import (
	"bytes"
	"crypto/mldsa"
	"encoding/hex"
	"encoding/json/v2"
	"fmt"
	"log"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/hylswind/tender-enclave/internal/google/googletest"
	"github.com/hylswind/tender-enclave/pkg/protocol"
)

type env struct {
	t      *testing.T
	s      *Service
	url    string
	issuer *googletest.Issuer
	now    time.Time
}

func newEnv(t *testing.T) *env {
	t.Helper()
	keys, _, err := LoadOrCreateKeys(filepath.Join(t.TempDir(), "keys.json"))
	if err != nil {
		t.Fatal(err)
	}
	e := &env{t: t, issuer: googletest.New(), now: time.Unix(1800000000, 0)}
	t.Cleanup(e.issuer.Close)
	now := func() time.Time { return e.now }
	e.s = &Service{Keys: keys, Google: e.issuer.Client(now), Retention: 7 * 24 * time.Hour, Now: now}
	server := httptest.NewServer(e.s.Handler())
	t.Cleanup(server.Close)
	e.url = server.URL + "/invoke"
	return e
}

func (e *env) post(body []byte) (int, []byte) {
	e.t.Helper()
	resp, err := http.Post(e.url, "application/json", bytes.NewReader(body))
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	var b bytes.Buffer
	if _, err := b.ReadFrom(resp.Body); err != nil {
		e.t.Fatal(err)
	}
	return resp.StatusCode, b.Bytes()
}

// invoke sends a call and returns the opened response and the writes.
func (e *env) invoke(op string, outer protocol.Outer, call *protocol.ClientCall, records ...protocol.Record) (*protocol.Response, []protocol.Record) {
	e.t.Helper()
	body, err := json.Marshal(protocol.InvokeRequest{Op: op, Outer: outer, Sealed: call.Sealed, Records: records})
	if err != nil {
		e.t.Fatal(err)
	}
	status, b := e.post(body)
	if status != http.StatusOK || !bytes.Contains(b, []byte(`"writes":[`)) {
		e.t.Fatalf("status %d: %.200s", status, b)
	}
	var out protocol.InvokeReply
	if err := json.Unmarshal(b, &out); err != nil {
		e.t.Fatal(err)
	}
	r, err := call.OpenResponse(out.SealedResponse)
	if err != nil {
		e.t.Fatal(err)
	}
	if !r.OK && (len(out.Writes) != 0 || len(out.SealedResponse) != protocol.ErrorResponseSize+28) {
		e.t.Error("an error has writes or a telling size")
	}
	return r, out.Writes
}

func (e *env) wantError(code string, r *protocol.Response, _ []protocol.Record) {
	e.t.Helper()
	if r.OK || r.Error != code {
		e.t.Errorf("got ok=%v error=%q, want %q", r.OK, r.Error, code)
	}
}

type user struct {
	email string
	kem   []byte // Seed
	sign  *mldsa.PrivateKey
	cert  protocol.Bytes
}

func (u *user) kemPublic(t *testing.T) []byte {
	k, err := protocol.ParseKEMPrivateKey(u.kem)
	if err != nil {
		t.Fatal(err)
	}
	return k.PublicKey().Bytes()
}

const redirectURI = "http://127.0.0.1:50000"

var codeVerifier = strings.Repeat("v", 43)

func (e *env) registerCall(u *user, role protocol.Role, code string) *protocol.ClientCall {
	e.t.Helper()
	call, err := protocol.SealCall(e.s.Keys.KEM.PublicKey(), protocol.OpRegister, newID(), protocol.RegisterParams{
		Role: &role, Code: code, CodeVerifier: codeVerifier, RedirectURI: redirectURI,
		KEMPublicKey: u.kemPublic(e.t), SigningPublicKey: u.sign.PublicKey().Bytes(),
	}, nil, nil)
	if err != nil {
		e.t.Fatal(err)
	}
	return call
}

func (e *env) newUser(email string) *user {
	e.t.Helper()
	sign, err := protocol.ParseSigningPrivateKey(random(protocol.SigningSeedSize))
	if err != nil {
		e.t.Fatal(err)
	}
	return &user{email: email, kem: random(protocol.KEMSeedSize), sign: sign}
}

// code returns an authorization code that Google exchanges for this ID token.
func (e *env) code(idToken string) string {
	return e.issuer.Code(googletest.Login{Challenge: googletest.Challenge(codeVerifier), RedirectURI: redirectURI, IDToken: idToken})
}

func (e *env) login(u *user) string {
	return e.code(e.issuer.Token(u.email, protocol.GoogleNonce(u.kemPublic(e.t), u.sign.PublicKey().Bytes()), e.now))
}

func (e *env) register(email string, role protocol.Role) *user {
	e.t.Helper()
	u := e.newUser(email)
	r, writes := e.invoke(protocol.OpRegister, protocol.Outer{}, e.registerCall(u, role, e.login(u)))
	if !r.OK || len(writes) != 0 {
		e.t.Fatalf("register: %q, %d writes", r.Error, len(writes))
	}
	u.cert = result[protocol.RegisterResult](e.t, r).Certificate
	return u
}

func result[T any](t *testing.T, r *protocol.Response) T {
	t.Helper()
	var v T
	if !r.OK {
		t.Fatalf("call failed: %s", r.Error)
	}
	if err := json.Unmarshal(r.Result, &v, json.RejectUnknownMembers(true)); err != nil {
		t.Fatal(err)
	}
	return v
}

func newID() string { return hex.EncodeToString(random(16)) }

func (e *env) seal(u *user, op string, params any) *protocol.ClientCall {
	e.t.Helper()
	call, err := protocol.SealCall(e.s.Keys.KEM.PublicKey(), op, newID(), params, u.sign, u.cert)
	if err != nil {
		e.t.Fatal(err)
	}
	return call
}

func (e *env) requestParams() protocol.CreateRequestParams {
	return protocol.CreateRequestParams{
		RequestID: newID(), Title: "網站改版", Description: "Line 1\nLine 2",
		Tags: []string{"Legal"}, ExpiresAt: e.now.Unix() + 14*24*3600,
	}
}

func (e *env) createWith(u *user, p protocol.CreateRequestParams) (*protocol.Response, []protocol.Record) {
	e.t.Helper()
	return e.invoke(protocol.OpCreateRequest, protocol.Outer{}, e.seal(u, protocol.OpCreateRequest, p))
}

func (e *env) create(u *user) (string, protocol.Record) {
	e.t.Helper()
	p := e.requestParams()
	r, writes := e.createWith(u, p)
	if !r.OK || len(writes) != 1 {
		e.t.Fatalf("create_request: %q, %d writes", r.Error, len(writes))
	}
	return p.RequestID, writes[0]
}

func tenderParams(requestID string) protocol.SubmitTenderParams {
	return protocol.SubmitTenderParams{RequestID: requestID, Price: "480000", Currency: "TWD", Message: "六週完成"}
}

func (e *env) submit(u *user, requestID string, records ...protocol.Record) (*protocol.Response, []protocol.Record) {
	e.t.Helper()
	return e.invoke(protocol.OpSubmitTender, protocol.Outer{RequestID: requestID, SellerEmail: u.email},
		e.seal(u, protocol.OpSubmitTender, tenderParams(requestID)), records...)
}

func (e *env) tender(u *user, requestID string, request protocol.Record) (string, protocol.Record) {
	e.t.Helper()
	r, writes := e.submit(u, requestID, request)
	if !r.OK || len(writes) != 1 {
		e.t.Fatalf("submit_tender: %q, %d writes", r.Error, len(writes))
	}
	p, err := protocol.VerifyTender(e.s.Keys.Signing.PublicKey(), &writes[0])
	if err != nil {
		e.t.Fatal(err)
	}
	return p.TenderID, writes[0]
}

func (e *env) award(u *user, requestID string, tenderIDs []string, records ...protocol.Record) (*protocol.Response, []protocol.Record) {
	e.t.Helper()
	return e.invoke(protocol.OpAward, protocol.Outer{RequestID: requestID, TenderIDs: tenderIDs},
		e.seal(u, protocol.OpAward, protocol.AwardParams{RequestID: requestID, TenderIDs: tenderIDs}), records...)
}

func TestFullFlow(t *testing.T) {
	var logs bytes.Buffer
	log.SetOutput(&logs)
	defer log.SetOutput(os.Stderr)
	e := newEnv(t)
	pk := e.s.Keys.Signing.PublicKey()
	buyer := e.register("buyer@example.com", protocol.RoleBuyer)
	sellers := []*user{
		e.register("seller@example.com", protocol.RoleSeller),
		e.register("a.much.longer.address@example.com", protocol.RoleSeller),
	}
	cert, err := protocol.VerifyCertificate(pk, buyer.cert)
	if err != nil || cert.Role != protocol.RoleBuyer || cert.Email != buyer.email || cert.IssuedAt != e.now.Unix() ||
		!bytes.Equal(cert.SigningPublicKey, buyer.sign.PublicKey().Bytes()) {
		t.Fatalf("unexpected certificate: %v", err)
	}

	p := e.requestParams()
	r, stored := e.createWith(buyer, p)
	got := result[protocol.CreateRequestResult](t, r).Request
	request := stored[0]
	if !bytes.Equal(got.PublicBytes, request.PublicBytes) || got.SealedOwner != nil || request.Type != protocol.TypeRequest {
		t.Error("unexpected request record")
	}
	pub, err := protocol.VerifyRequest(pk, &got)
	if err != nil || pub.Title != p.Title || pub.ExpiresAt != p.ExpiresAt || pub.CreatedAt != e.now.Unix() {
		t.Errorf("unexpected request: %+v, %v", pub, err)
	}

	var ids []string
	records := []protocol.Record{request}
	for _, seller := range sellers {
		r, writes := e.submit(seller, p.RequestID, request)
		own := result[protocol.SubmitTenderResult](t, r).Tender
		if own.SealedForBuyer != nil || !bytes.Equal(own.SealedForSeller, writes[0].SealedForSeller) {
			t.Error("unexpected tender in the response")
		}
		pub, err := protocol.VerifyTender(pk, &writes[0])
		if err != nil {
			t.Fatal(err)
		}
		want := protocol.TenderContent{
			TenderID: pub.TenderID, RequestID: p.RequestID, SellerEmail: seller.email,
			Price: "480000", Currency: "TWD", Message: "六週完成",
		}
		for _, c := range []struct {
			u      *user
			info   string
			sealed []byte
		}{{buyer, protocol.InfoSealedForBuyer, writes[0].SealedForBuyer}, {seller, protocol.InfoSealedForSeller, own.SealedForSeller}} {
			var content protocol.TenderContent
			if err := json.Unmarshal(c.u.open(t, c.info, c.sealed), &content); err != nil || content != want {
				t.Errorf("unexpected tender %+v, %v", content, err)
			}
		}
		ids = append(ids, pub.TenderID)
		records = append(records, writes[0])
	}

	slices.Reverse(ids) // Awards follow the order of the call, not of the records.
	r, awards := e.award(buyer, p.RequestID, ids, records...)
	public := result[protocol.AwardResult](t, r).Awards
	if len(public) != 2 || len(awards) != 2 {
		t.Fatalf("%d awards, %d writes", len(public), len(awards))
	}
	for i, a := range awards {
		pub, err := protocol.VerifyAward(pk, &a)
		if err != nil || pub.TenderID != ids[i] || !bytes.Equal(a.PublicBytes, public[i]) {
			t.Errorf("unexpected award: %+v, %v", pub, err)
		}
		email, err := protocol.DecodeEmail(sellers[1-i].open(t, protocol.InfoSealedContact, a.SealedContact))
		if err != nil || email != buyer.email {
			t.Errorf("contact is %q, %v", email, err)
		}
	}

	// Nothing the operator stores, and no log line, shows the buyer or a tender.
	all, err := json.Marshal(append(records, awards...))
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range append(records, awards...) {
		all = append(all, r.PublicBytes...)
	}
	all = append(all, logs.Bytes()...)
	for _, secret := range []string{
		buyer.email, "480000", "六週完成", protocol.Bytes(buyer.kemPublic(t)).String(), protocol.Bytes(buyer.sign.PublicKey().Bytes()).String(),
	} {
		if bytes.Contains(all, []byte(secret)) {
			t.Errorf("%.40s is visible to the operator", secret)
		}
	}
}

func (u *user) open(t *testing.T, info string, sealed []byte) []byte {
	t.Helper()
	k, err := protocol.ParseKEMPrivateKey(u.kem)
	if err != nil {
		t.Fatal(err)
	}
	b, err := protocol.HPKEOpen(k, info, sealed)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestRegisterRules(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	u, other := e.newUser("u@example.com"), e.newUser("other@example.com")
	call := func(code string) (*protocol.Response, []protocol.Record) {
		return e.invoke(protocol.OpRegister, protocol.Outer{}, e.registerCall(u, protocol.RoleBuyer, code))
	}
	r, w := call(e.login(other)) // The nonce covers another user's keys.
	e.wantError(protocol.ErrBadIDToken, r, w)
	r, w = call(e.code("header.payload.signature"))
	e.wantError(protocol.ErrBadIDToken, r, w)
	r, w = call("unknown")
	e.wantError(protocol.ErrBadCode, r, w)
	used := e.login(u)
	if r, _ := call(used); !r.OK {
		t.Errorf("register: %q", r.Error)
	}
	r, w = call(used)
	e.wantError(protocol.ErrBadCode, r, w)
	nonAddress := *u
	nonAddress.email = "名@example.com"
	r, w = call(e.login(&nonAddress))
	e.wantError(protocol.ErrBadIDToken, r, w)
	r, w = e.invoke(protocol.OpRegister, protocol.Outer{}, e.registerCall(u, 2, e.login(u)))
	e.wantError(protocol.ErrBadParams, r, w)
	r, w = e.invoke(protocol.OpRegister, protocol.Outer{RequestID: newID()}, e.registerCall(u, protocol.RoleBuyer, e.login(u)))
	e.wantError(protocol.ErrOuterMismatch, r, w)

	e = newEnv(t)
	e.issuer.TokenStatus.Store(503)
	r, w = e.invoke(protocol.OpRegister, protocol.Outer{}, e.registerCall(u, protocol.RoleBuyer, e.login(u)))
	e.wantError(protocol.ErrGoogleUnavailable, r, w)
	e.issuer.TokenStatus.Store(0)
	e.issuer.Status.Store(503)
	r, w = e.invoke(protocol.OpRegister, protocol.Outer{}, e.registerCall(u, protocol.RoleBuyer, e.login(u)))
	e.wantError(protocol.ErrGoogleUnavailable, r, w)
}

func TestSizesDoNotDependOnEmail(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	sizes := map[string]bool{}
	for _, email := range []string{"a@b.co", strings.Repeat("x", 60) + "@example.com"} {
		u := e.newUser(email)
		call := e.registerCall(u, protocol.RoleBuyer, e.login(u))
		buyer := e.register(email, protocol.RoleBuyer)
		seller := e.register("seller@example.com", protocol.RoleSeller)
		requestID, request := e.create(buyer)
		id, tender := e.tender(seller, requestID, request)
		_, awards := e.award(buyer, requestID, []string{id}, request, tender)
		sizes[fmt.Sprint(len(call.Sealed), len(buyer.cert), len(request.SealedOwner), len(awards[0].SealedContact))] = true
	}
	if len(sizes) != 1 {
		t.Errorf("sizes differ: %v", slices.Collect(maps.Keys(sizes)))
	}
}

func TestCreateRequestRules(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	buyer := e.register("buyer@example.com", protocol.RoleBuyer)
	seller := e.register("seller@example.com", protocol.RoleSeller)
	now := e.now.Unix()
	for _, c := range []struct {
		name string
		code string
		edit func(*protocol.CreateRequestParams)
	}{
		{"30 days", "", func(p *protocol.CreateRequestParams) { p.ExpiresAt = now + 30*24*3600 }},
		{"one second", "", func(p *protocol.CreateRequestParams) { p.ExpiresAt = now + 1 }},
		{"over 30 days", protocol.ErrExpiryOutOfRange, func(p *protocol.CreateRequestParams) { p.ExpiresAt = now + 30*24*3600 + 1 }},
		{"now", protocol.ErrExpiryOutOfRange, func(p *protocol.CreateRequestParams) { p.ExpiresAt = now }},
		{"maximum integer", protocol.ErrExpiryOutOfRange, func(p *protocol.CreateRequestParams) { p.ExpiresAt = 1<<63 - 1 }},
		{"unknown tag", protocol.ErrBadParams, func(p *protocol.CreateRequestParams) { p.Tags = []string{"Gardening"} }},
		{"malformed ID", protocol.ErrBadParams, func(p *protocol.CreateRequestParams) { p.RequestID = strings.ToUpper(p.RequestID[:31]) + "A" }},
		{"empty title", protocol.ErrBadParams, func(p *protocol.CreateRequestParams) { p.Title = " " }},
	} {
		p := e.requestParams()
		c.edit(&p)
		if r, _ := e.createWith(buyer, p); r.Error != c.code {
			t.Errorf("%s: got %q, want %q", c.name, r.Error, c.code)
		}
	}
	r, w := e.createWith(seller, e.requestParams())
	e.wantError(protocol.ErrWrongRole, r, w)

	// A resent call gets a different nonce, and is rejected after its expiry.
	p := e.requestParams()
	call := e.seal(buyer, protocol.OpCreateRequest, p)
	body, _ := json.Marshal(protocol.InvokeRequest{Op: protocol.OpCreateRequest, Sealed: call.Sealed, Records: []protocol.Record{}})
	var nonces []string
	for range 2 {
		_, b := e.post(body)
		var out protocol.InvokeReply
		if err := json.Unmarshal(b, &out); err != nil {
			t.Fatal(err)
		}
		nonces = append(nonces, string(out.SealedResponse[:12]))
	}
	if nonces[0] == nonces[1] {
		t.Error("two responses share a nonce")
	}
	e.now = time.Unix(p.ExpiresAt, 0)
	r, w = e.invoke(protocol.OpCreateRequest, protocol.Outer{}, call)
	e.wantError(protocol.ErrExpiryOutOfRange, r, w)
}

func TestCallAuthentication(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	buyer := e.register("buyer@example.com", protocol.RoleBuyer)
	other := e.register("other@example.com", protocol.RoleBuyer)

	stolen := *other
	stolen.cert = buyer.cert
	r, w := e.createWith(&stolen, e.requestParams())
	e.wantError(protocol.ErrBadSignature, r, w)

	forged := *buyer
	forged.cert = bytes.Clone(buyer.cert)
	forged.cert[20] ^= 1
	r, w = e.createWith(&forged, e.requestParams())
	e.wantError(protocol.ErrBadCertificate, r, w)

	r, w = e.invoke("delete", protocol.Outer{}, e.seal(buyer, "delete", struct{}{}))
	e.wantError(protocol.ErrBadCall, r, w)
	r, w = e.invoke(protocol.OpAward, protocol.Outer{}, e.seal(buyer, protocol.OpCreateRequest, e.requestParams()))
	e.wantError(protocol.ErrOuterMismatch, r, w)
}

func TestSubmitTenderRules(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	buyer := e.register("buyer@example.com", protocol.RoleBuyer)
	seller := e.register("seller@example.com", protocol.RoleSeller)
	rival := e.register("rival@example.com", protocol.RoleSeller)
	id, request := e.create(buyer)
	_, otherRequest := e.create(buyer)
	_, own := e.tender(seller, id, request)
	_, rivals := e.tender(rival, id, request)

	r, w := e.submit(seller, id, request, own)
	e.wantError(protocol.ErrAlreadyTendered, r, w)
	r, w = e.submit(seller, id, request, rivals)
	e.wantError(protocol.ErrBadRecord, r, w)
	r, w = e.submit(seller, id)
	e.wantError(protocol.ErrBadRecord, r, w)
	r, w = e.submit(seller, id, otherRequest)
	e.wantError(protocol.ErrBadRecord, r, w)
	r, w = e.submit(seller, id, request, request)
	e.wantError(protocol.ErrBadRecord, r, w)
	r, w = e.submit(buyer, id, request)
	e.wantError(protocol.ErrWrongRole, r, w)

	call := func(outer protocol.Outer, p protocol.SubmitTenderParams) (*protocol.Response, []protocol.Record) {
		return e.invoke(protocol.OpSubmitTender, outer, e.seal(seller, protocol.OpSubmitTender, p), request)
	}
	r, w = call(protocol.Outer{RequestID: id, SellerEmail: rival.email}, tenderParams(id))
	e.wantError(protocol.ErrOuterMismatch, r, w)
	r, w = call(protocol.Outer{RequestID: newID(), SellerEmail: seller.email}, tenderParams(id))
	e.wantError(protocol.ErrOuterMismatch, r, w)
	bad := tenderParams(id)
	bad.Price = "1,000"
	r, w = call(protocol.Outer{RequestID: id, SellerEmail: seller.email}, bad)
	e.wantError(protocol.ErrBadParams, r, w)

	// The hint in type is not trusted.
	wrongHint := request
	wrongHint.Type = protocol.TypeAward
	if r, _ := e.submit(seller, id, wrongHint); !r.OK {
		t.Errorf("rejected a record because of its hint: %s", r.Error)
	}

	expires := e.now.Add(14 * 24 * time.Hour)
	e.now = expires.Add(-time.Second)
	if r, _ := e.submit(seller, id, request); !r.OK {
		t.Errorf("rejected before expiry: %s", r.Error)
	}
	e.now = expires
	r, w = e.submit(seller, id, request)
	e.wantError(protocol.ErrRequestExpired, r, w)
}

// A seller who signs in again has new keys and is a new seller. The buyer can
// choose the tenders of both.
func TestSameEmailWithNewKeys(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	buyer := e.register("buyer@example.com", protocol.RoleBuyer)
	before := e.register("seller@example.com", protocol.RoleSeller)
	after := e.register("seller@example.com", protocol.RoleSeller)
	id, request := e.create(buyer)
	first, old := e.tender(before, id, request)
	second, renewed := e.tender(after, id, request)

	r, w := e.submit(after, id, request, old)
	e.wantError(protocol.ErrBadRecord, r, w)
	r, w = e.submit(after, id, request, renewed)
	e.wantError(protocol.ErrAlreadyTendered, r, w)

	// Another email cannot take over a seller by registering the same KEM key.
	thief := e.newUser("thief@example.com")
	thief.kem = before.kem
	reply, _ := e.invoke(protocol.OpRegister, protocol.Outer{}, e.registerCall(thief, protocol.RoleSeller, e.login(thief)))
	thief.cert = result[protocol.RegisterResult](t, reply).Certificate
	r, w = e.submit(thief, id, request, old)
	e.wantError(protocol.ErrBadRecord, r, w)

	r, awards := e.award(buyer, id, []string{first, second}, request, old, renewed)
	if !r.OK || len(awards) != 2 {
		t.Fatalf("award: %q, %d writes", r.Error, len(awards))
	}
	for i, u := range []*user{before, after} {
		email, err := protocol.DecodeEmail(u.open(t, protocol.InfoSealedContact, awards[i].SealedContact))
		if err != nil || email != buyer.email {
			t.Errorf("contact is %q, %v", email, err)
		}
	}
}

func TestAwardRules(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	buyer := e.register("buyer@example.com", protocol.RoleBuyer)
	stranger := e.register("stranger@example.com", protocol.RoleBuyer)
	seller := e.register("seller@example.com", protocol.RoleSeller)
	id, request := e.create(buyer)
	otherID, otherRequest := e.create(buyer)
	tenderID, tender := e.tender(seller, id, request)
	foreignID, foreign := e.tender(seller, otherID, otherRequest)
	one := []string{tenderID}

	r, w := e.award(stranger, id, one, request, tender)
	e.wantError(protocol.ErrNotOwner, r, w)
	r, w = e.award(seller, id, one, request, tender)
	e.wantError(protocol.ErrWrongRole, r, w)
	r, w = e.award(buyer, id, one, request)
	e.wantError(protocol.ErrTenderMismatch, r, w)
	r, w = e.award(buyer, id, []string{foreignID}, request, foreign)
	e.wantError(protocol.ErrTenderMismatch, r, w)
	r, w = e.award(buyer, id, []string{tenderID, foreignID}, request, tender, foreign)
	e.wantError(protocol.ErrTenderMismatch, r, w)
	r, w = e.award(buyer, id, one, request, tender, foreign)
	e.wantError(protocol.ErrBadRecord, r, w)
	r, w = e.award(buyer, id, one, request, tender, tender)
	e.wantError(protocol.ErrBadRecord, r, w)
	r, w = e.award(buyer, id, one, tender)
	e.wantError(protocol.ErrBadRecord, r, w)
	r, w = e.award(buyer, id, []string{tenderID, tenderID}, request, tender)
	e.wantError(protocol.ErrBadParams, r, w)
	r, w = e.invoke(protocol.OpAward, protocol.Outer{RequestID: id, TenderIDs: []string{foreignID}},
		e.seal(buyer, protocol.OpAward, protocol.AwardParams{RequestID: id, TenderIDs: one}), request, tender)
	e.wantError(protocol.ErrOuterMismatch, r, w)

	// Changed records, including a sealed part taken from another record.
	flip := func(b protocol.Bytes) protocol.Bytes {
		b = bytes.Clone(b)
		b[len(b)/2] ^= 1
		return b
	}
	for name, edit := range map[string]func(q, t *protocol.Record){
		"request public part":    func(q, _ *protocol.Record) { q.PublicBytes = flip(q.PublicBytes) },
		"request signature":      func(q, _ *protocol.Record) { q.EnclaveSig = flip(q.EnclaveSig) },
		"sealed_owner":           func(q, _ *protocol.Record) { q.SealedOwner = flip(q.SealedOwner) },
		"foreign sealed_owner":   func(q, _ *protocol.Record) { q.SealedOwner = otherRequest.SealedOwner },
		"no sealed_owner":        func(q, _ *protocol.Record) { q.SealedOwner = nil },
		"tender public part":     func(_, t *protocol.Record) { t.PublicBytes = flip(t.PublicBytes) },
		"foreign tender content": func(_, t *protocol.Record) { t.SealedForBuyer = foreign.SealedForBuyer },
		"no sealed_for_seller":   func(_, t *protocol.Record) { t.SealedForSeller = nil },
	} {
		q, tt := request, tender
		edit(&q, &tt)
		if r, _ := e.award(buyer, id, one, q, tt); r.Error != protocol.ErrBadRecord {
			t.Errorf("%s: got %q", name, r.Error)
		}
	}

	// Awards are possible after expiry, until the retention end.
	end := e.now.Add(21 * 24 * time.Hour)
	e.now = end.Add(-time.Second)
	if r, _ := e.award(buyer, id, one, request, tender); !r.OK {
		t.Errorf("rejected before the retention end: %s", r.Error)
	}
	e.now = end
	r, w = e.award(buyer, id, one, request, tender)
	e.wantError(protocol.ErrRetentionEnded, r, w)
}

// An award of the largest size must pass the body limit.
func TestLargestAward(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	buyer := e.register("buyer@example.com", protocol.RoleBuyer)
	seller := e.register("seller@example.com", protocol.RoleSeller)
	id, request := e.create(buyer)
	records := []protocol.Record{request}
	var ids []string
	for range protocol.MaxAwardBatch {
		c := protocol.TenderContent{
			TenderID: newID(), RequestID: id, SellerEmail: seller.email, Price: "1", Currency: "TWD",
			Message: "a" + strings.Repeat("\x01", protocol.MaxMessage-1), // Six bytes each in JSON.
		}
		r, err := protocol.NewTenderRecord(e.s.Keys.Signing, buyer.kemPublic(t), seller.kemPublic(t), e.now.Unix(), c)
		if err != nil {
			t.Fatal(err)
		}
		ids, records = append(ids, c.TenderID), append(records, *r)
	}
	if r, w := e.award(buyer, id, ids, records...); !r.OK || len(w) != protocol.MaxAwardBatch {
		t.Errorf("%q, %d writes", r.Error, len(w))
	}
}

func TestPlainErrors(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	sealed := protocol.Bytes(random(9297)).String()
	for _, c := range []struct{ name, body, code string }{
		{"empty", "", protocol.ErrBadRequest},
		{"not an object", "[]", protocol.ErrBadRequest},
		{"no records", `{"op":"register","outer":{},"sealed":"` + sealed + `"}`, protocol.ErrBadRequest},
		{"no sealed", `{"op":"register","outer":{},"records":[]}`, protocol.ErrBadRequest},
		{"padded base64", `{"op":"register","outer":{},"sealed":"AA==","records":[]}`, protocol.ErrBadRequest},
		{"read token hash", `{"op":"create_request","outer":{"read_token_hash":"AA"},"sealed":"` + sealed + `","records":[]}`, protocol.ErrBadRequest},
		{"too large", `{"op":"` + strings.Repeat("a", MaxBodySize) + `"}`, protocol.ErrBadRequest},
		{"short sealed", `{"op":"register","outer":{},"sealed":"AAAA","records":[]}`, protocol.ErrBadSealedCall},
		{"random sealed", `{"op":"register","outer":{},"sealed":"` + sealed + `","records":[]}`, protocol.ErrBadSealedCall},
	} {
		status, b := e.post([]byte(c.body))
		if status != http.StatusBadRequest || string(b) != `{"error":"`+c.code+`"}` {
			t.Errorf("%s: %d %.100s", c.name, status, b)
		}
	}
}
