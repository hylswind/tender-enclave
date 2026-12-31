package main

import (
	"bufio"
	"bytes"
	"encoding/json/v2"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/hylswind/tender-enclave/internal/google/googletest"
	"github.com/hylswind/tender-enclave/pkg/protocol"
)

func TestRegister(t *testing.T) {
	stdin, closeStdin := io.Pipe()
	stdout, out := io.Pipe()
	done := make(chan error, 1)
	go func() { done <- run("127.0.0.1:0", time.Hour, stdin, out) }()
	line, err := bufio.NewReader(stdout).ReadBytes('\n')
	if err != nil {
		t.Fatal(err)
	}
	var h hello
	if err := json.Unmarshal(line, &h); err != nil {
		t.Fatal(err)
	}
	post := func(path string, in, out any) {
		t.Helper()
		b, err := json.Marshal(in)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := http.Post(h.URL+path, "application/json", bytes.NewReader(b))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if err := json.UnmarshalRead(resp.Body, out); err != nil || resp.StatusCode != http.StatusOK {
			t.Fatal(resp.StatusCode, err)
		}
	}

	kem, err := protocol.ParseKEMPrivateKey(bytes.Repeat([]byte{1}, protocol.KEMSeedSize))
	if err != nil {
		t.Fatal(err)
	}
	sign, err := protocol.ParseSigningPrivateKey(bytes.Repeat([]byte{2}, protocol.SigningSeedSize))
	if err != nil {
		t.Fatal(err)
	}
	kemKey, signKey := kem.PublicKey().Bytes(), sign.PublicKey().Bytes()
	verifier, redirect := strings.Repeat("v", 43), "http://127.0.0.1:50000"
	var login loginReply
	post("/login", loginRequest{"user@example.com", protocol.GoogleNonce(kemKey, signKey), googletest.Challenge(verifier), redirect}, &login)
	enclaveKEM, err := protocol.ParseKEMPublicKey(h.KEMPublicKey)
	if err != nil {
		t.Fatal(err)
	}
	role := protocol.RoleSeller
	call, err := protocol.SealCall(enclaveKEM, protocol.OpRegister, strings.Repeat("0", 32), protocol.RegisterParams{
		Role: &role, Code: login.Code, CodeVerifier: verifier, RedirectURI: redirect, KEMPublicKey: kemKey, SigningPublicKey: signKey,
	}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	var reply protocol.InvokeReply
	post("/invoke", protocol.InvokeRequest{Op: protocol.OpRegister, Sealed: call.Sealed, Records: []protocol.Record{}}, &reply)
	r, err := call.OpenResponse(reply.SealedResponse)
	if err != nil || !r.OK {
		t.Fatalf("%+v, %v", r, err)
	}

	closeStdin.Close()
	if err := <-done; err != nil {
		t.Error(err)
	}
}
