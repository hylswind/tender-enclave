# tender-enclave

*The trusted part of a confidential tender platform*

[Overview](#overview) • [Files](#files) • [Run the service](#run-the-service) • [Use the Go package](#use-the-go-package) • [Testing](#testing)

On the platform, buyers post requests and sellers answer with sealed tenders. The design keeps the operator who runs the servers from reading a tender or learning who a buyer is. The enclave service is the one server component that handles this data in plaintext.

## Overview

The service has one endpoint, `POST /invoke`, with four operations: `register`, `create_request`, `submit_tender` and `award`. For each call it opens the sealed message, verifies the caller and every record passed in, applies the access rules, and returns signed and encrypted records for the operator to store. It keeps no application data, and connects only to Google, to complete a login and to fetch the keys that verify ID tokens.

The formats are specified in [protocol/PROTOCOL.md](protocol/PROTOCOL.md): user certificates, sealed calls, signed records and the `POST /invoke` interface. They use ML-KEM-768 with HPKE for encryption, ML-DSA-65 for signatures and AES-256-GCM.

> [!NOTE]
> This is a proof of concept. The enclave service runs as an ordinary process, so whoever runs it can read its keys and memory.

## Files

| Path | Content |
| --- | --- |
| [`protocol/PROTOCOL.md`](protocol/PROTOCOL.md) | Specification of the formats |
| `protocol/tags.json` | The fixed tag list, by group |
| `protocol/vectors/` | [Test vectors](#test-vectors) |
| `cmd/tender-enclave/` | The service program and its settings |
| `internal/enclave/` | The four operations, the key file and the HTTP handler |
| `internal/google/` | Exchange of authorization codes and verification of ID tokens |
| `pkg/protocol/` | Go implementation of the formats |
| `internal/vectors/` | Go program that generates the vectors |
| `internal/testenclave/` | The same service with a [test issuer](#live-tests) in place of Google |

> [!IMPORTANT]
> Change a format in one pull request that updates the specification, the Go code and the vectors together.

The code uses only the Go standard library.

## Run the service

You need the Go version in `go.mod`, and the client ID and client secret of a Google OAuth client of type Desktop app. Save the secret, and nothing else, in a file that only the service can read.

```sh
export ENCLAVE_LISTEN_ADDR=127.0.0.1:8081
export ENCLAVE_KEY_FILE=keys.json
export ENCLAVE_PUBLIC_KEYS_FILE=public-keys.json
export ENCLAVE_GOOGLE_CLIENT_ID=<client ID>
export ENCLAVE_GOOGLE_CLIENT_SECRET_FILE=google-client-secret
go run ./cmd/tender-enclave
```

Or with Docker, which keeps both key files in the volume `/data`. The secret is in the folder `secret`, and the user in the container, with ID 65532, must be able to read it:

```sh
docker build -t tender-enclave .
docker run -p 127.0.0.1:8081:8080 -v enclave-data:/data -v "$PWD/secret:/secret:ro" \
  -e ENCLAVE_GOOGLE_CLIENT_ID=<client ID> \
  -e ENCLAVE_GOOGLE_CLIENT_SECRET_FILE=/secret/google-client-secret tender-enclave
```

### Settings

| Environment variable | Meaning | In the Docker image |
| --- | --- | --- |
| `ENCLAVE_LISTEN_ADDR` | Address and port to listen on | `:8080` |
| `ENCLAVE_KEY_FILE` | Private key file | `/data/keys.json` |
| `ENCLAVE_PUBLIC_KEYS_FILE` | Public keys file, written at every start | `/data/public-keys.json` |
| `ENCLAVE_GOOGLE_CLIENT_ID` | The only accepted audience of an ID token | Not set |
| `ENCLAVE_GOOGLE_CLIENT_SECRET_FILE` | File with the client secret. It is read at every login, so it can be added or replaced while the service runs | Not set |
| `ENCLAVE_RETENTION` | Optional. How long after its expiry a request still accepts awards, such as `90s` or `168h` | Not set, which means 7 days |

The first start generates the keys. Later starts reuse the key file and never replace it.

> [!CAUTION]
> Keep the key file and the client secret file out of the repository, and do not lose the key file. With new keys, the service rejects every certificate and record issued before.

`POST /invoke` is plain HTTP and has no authentication of its own. Make it reachable only by the operator service.

## Use the Go package

Add the package to a Go module:

```sh
go get github.com/hylswind/tender-enclave@main
```

```go
import "github.com/hylswind/tender-enclave/pkg/protocol"

// Check a certificate.
cert, err := protocol.VerifyCertificate(enclaveKey, certificate)

// Open and authenticate a sealed call.
session, err := protocol.OpenCall(kemKey, sealed)
call, caller, err := session.Verify(enclaveKey)
```

## Testing

```sh
go test ./...
```

The tests complete logins with an issuer of their own.

### Live tests

To test another program against the real service without a Google login:

```sh
go run ./internal/testenclave -listen 127.0.0.1:8081
```

It generates fresh keys, prints one line of JSON with `url`, `kem_public_key` and `signing_public_key`, and runs until standard input closes. Besides `POST /invoke` it serves `POST /login`, which plays the browser: it takes `{ "email", "nonce", "code_challenge", "redirect_uri" }` and answers `{ "code" }`.

> [!WARNING]
> It gives a certificate for any email to anyone who can reach it. The service program and the Docker image do not contain it, and no setting makes them accept its logins.

### Test vectors

| File in `protocol/vectors/` | Content |
| --- | --- |
| `keys.json` | Test seeds, public keys, nonces and certificates. The seeds are hashes of fixed labels |
| `from-js.json` | HPKE with an exported secret and the four sealed calls, produced by a separate JavaScript implementation |
| `from-go.json` | HPKE, one record of each type and the responses to the four calls, produced by Go |
| `validation.json` | Valid and invalid inputs for the encodings and input rules |

> [!WARNING]
> The keys in `keys.json` are public. Never use them outside tests.

Encryption is randomised, so the tests open and verify the vectors and do not produce them again.

### Regenerate the vectors

After a format change, run these from the repository root:

```sh
go run ./internal/vectors keys protocol/vectors
go run ./internal/vectors records protocol/vectors
```

The first writes `keys.json` and the second writes `from-go.json`. The second also reads `from-js.json`, which must first be produced again from the new `keys.json` by the JavaScript implementation.
