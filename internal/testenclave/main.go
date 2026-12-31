// Command testenclave runs the real enclave service with fresh keys and with a
// test issuer in place of Google, for live tests against other programs. Anyone
// who can reach it can get a certificate for any email. For tests only.
//
// It prints one line of JSON with its address and public keys, and runs until
// standard input closes. Besides POST /invoke it serves POST /login, which
// plays the browser: it takes { "email", "nonce", "code_challenge", "redirect_uri" }
// and answers { "code" }.
package main

import (
	"encoding/json/v2"
	"flag"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/hylswind/tender-enclave/internal/enclave"
	"github.com/hylswind/tender-enclave/internal/google/googletest"
	"github.com/hylswind/tender-enclave/pkg/protocol"
)

type hello struct {
	URL              string         `json:"url"`
	KEMPublicKey     protocol.Bytes `json:"kem_public_key"`
	SigningPublicKey protocol.Bytes `json:"signing_public_key"`
}

type loginRequest struct {
	Email         string `json:"email"`
	Nonce         string `json:"nonce"`
	CodeChallenge string `json:"code_challenge"`
	RedirectURI   string `json:"redirect_uri"`
}

type loginReply struct {
	Code string `json:"code"`
}

func main() {
	listen := flag.String("listen", "127.0.0.1:0", "address and port to listen on")
	retention := flag.Duration("retention", 7*24*time.Hour, "how long after its expiry a request accepts awards")
	flag.Parse()
	if err := run(*listen, *retention, os.Stdin, os.Stdout); err != nil {
		log.Fatal(err)
	}
}

func run(listen string, retention time.Duration, stdin io.Reader, stdout io.Writer) error {
	keys, err := freshKeys()
	if err != nil {
		return err
	}
	issuer := googletest.New()
	defer issuer.Close()
	service := &enclave.Service{Keys: keys, Google: issuer.Client(time.Now), Retention: retention, Now: time.Now}

	mux := http.NewServeMux()
	mux.Handle("/invoke", service.Handler())
	mux.HandleFunc("POST /login", func(w http.ResponseWriter, r *http.Request) {
		var req loginRequest
		if err := json.UnmarshalRead(r.Body, &req, json.RejectUnknownMembers(true)); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.MarshalWrite(w, loginReply{issuer.Code(googletest.Login{
			Challenge: req.CodeChallenge, RedirectURI: req.RedirectURI, IDToken: issuer.Token(req.Email, req.Nonce, time.Now()),
		})})
	})

	listener, err := net.Listen("tcp", listen)
	if err != nil {
		return err
	}
	line, err := json.Marshal(hello{"http://" + listener.Addr().String(), keys.KEM.PublicKey().Bytes(), keys.Signing.PublicKey().Bytes()})
	if err != nil {
		return err
	}
	if _, err := stdout.Write(append(line, '\n')); err != nil {
		return err
	}
	server := &http.Server{Handler: mux}
	go func() {
		io.Copy(io.Discard, stdin)
		server.Close()
	}()
	if err := server.Serve(listener); err != http.ErrServerClosed {
		return err
	}
	return nil
}

func freshKeys() (*enclave.Keys, error) {
	dir, err := os.MkdirTemp("", "testenclave-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	keys, _, err := enclave.LoadOrCreateKeys(filepath.Join(dir, "keys.json"))
	return keys, err
}
