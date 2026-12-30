# tender-enclave

*The trusted part of a confidential tender platform*

[Overview](#overview) • [Files](#files) • [Usage](#usage) • [Testing](#testing)

On the platform, buyers post requests and sellers answer with sealed tenders. The design keeps the operator who runs the servers from reading a tender or learning who a buyer is. The enclave service is the one server component that handles this data in plaintext.

## Overview

This repository currently holds the data formats of the enclave service and a Go package that implements them. The service itself is not here yet.

The formats are specified in [protocol/PROTOCOL.md](protocol/PROTOCOL.md): user certificates, sealed calls, signed records and the `POST /invoke` interface. They use ML-KEM-768 with HPKE for encryption, ML-DSA-65 for signatures and AES-256-GCM.

> [!NOTE]
> This is a proof of concept. The enclave service will run as an ordinary process, so whoever runs it can read its keys and memory.

## Files

| Path | Content |
| --- | --- |
| [`protocol/PROTOCOL.md`](protocol/PROTOCOL.md) | Specification of the formats |
| `protocol/tags.json` | The fixed tag list, by group |
| `protocol/vectors/` | [Test vectors](#test-vectors) |
| `pkg/protocol/` | Go implementation, standard library only |
| `internal/vectors/` | Go program that generates the vectors |
| `internal/interop/` | Go program that plays the enclave service in a live test against another implementation |

> [!IMPORTANT]
> Change a format in one pull request that updates the specification, the Go code and the vectors together.

## Usage

You need the Go version in `go.mod`. Add the package to a Go module:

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
