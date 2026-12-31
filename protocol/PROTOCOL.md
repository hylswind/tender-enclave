# Enclave protocol

This document specifies the interface of the enclave service and the data it receives, returns and signs. It does not cover the HTTP API of the operator service or any source code. The format version is 1.

[Overview](#overview) • [Encodings](#encodings) • [Algorithms and keys](#algorithms-and-keys) • [Certificate](#certificate) • [Sealed call](#sealed-call) • [Records](#records) • [POST /invoke](#post-invoke)

## Overview

```mermaid
sequenceDiagram
    participant App as Desktop app
    participant Op as Operator service
    participant Enc as Enclave service
    App->>Op: Sealed call and outer header
    Op->>Enc: The same sealed call, with stored records
    Enc->>Op: Sealed response, with records to store
    Op->>App: The same sealed response
```

- A **sealed call** carries a write. Only the enclave service can open it, and only the calling app can open the response.
- A **certificate** ties a user's keys to a Google-verified email.
- A **record** is a request, a tender or an award. The enclave service signs its public part and encrypts its confidential parts for their readers.

## Encodings

| Item | Encoding |
| --- | --- |
| Binary value in JSON | base64url (RFC 4648 section 5) without padding. Decoders reject padding, line breaks and non-zero trailing bits |
| `request_id`, `tender_id`, `call_id` | 32 lowercase hex characters, from 16 random bytes |
| Time | Integer Unix seconds, UTC |
| JSON | UTF-8. Producers may order members and use whitespace freely, because readers work from the received bytes |
| Hash | SHA-256, 32 bytes |
| Email field | 254 bytes: the address, then zero bytes. The address is 1 to 254 printable ASCII characters (0x21 to 0x7e) with an `@`. It is kept exactly as Google returns it and compared byte for byte |
| Padded frame of size N | 4 byte big-endian length L, L bytes of data, then zero bytes up to N in total. Producers fail when L > N - 4 and never truncate. Readers reject a length out of range and non-zero padding |

The enclave service rejects unknown members, duplicate members and invalid UTF-8 in the JSON it receives inside a sealed call.

## Algorithms and keys

### Algorithms

| Purpose | Algorithm |
| --- | --- |
| HPKE | RFC 9180 base mode, KEM 0x0041 (ML-KEM-768), KDF 0x0001 (HKDF-SHA256), AEAD 0x0002 (AES-256-GCM). One message per context, empty AAD |
| Signature | ML-DSA-65 (FIPS 204), pure mode, with a context string. Signers may be hedged or deterministic |
| Symmetric | AES-256-GCM with a 16 byte tag |

### Sizes

Sizes are in bytes.

| Value | Size | Form |
| --- | --- | --- |
| ML-KEM-768 public key | 1184 | FIPS 203 encoding |
| ML-KEM-768 private key | 64 | The seed `d \|\| z` |
| ML-DSA-65 public key | 1952 | FIPS 204 encoding |
| ML-DSA-65 private key | 32 | The seed |
| ML-DSA-65 signature | 3309 | FIPS 204 encoding |
| HPKE sealed value | 1088 + plaintext + 16 | `enc \|\| ciphertext \|\| tag` |
| AES-GCM sealed value | 12 + plaintext + 16 | `nonce \|\| ciphertext \|\| tag`, with a fresh random nonce |

### Domain separation

Each signature and each HPKE message is bound to its purpose by one of these ASCII strings, so a value made for one purpose is never valid for another.

| String | Used as |
| --- | --- |
| `tender/v1/certificate` | ML-DSA context, enclave key, certificates |
| `tender/v1/record` | ML-DSA context, enclave key, `public_bytes` of every record |
| `tender/v1/call` | ML-DSA context, user key, inner call. Also the HPKE `info` of a sealed call |
| `tender/v1/sealed_for_buyer` | HPKE `info` |
| `tender/v1/sealed_for_seller` | HPKE `info` |
| `tender/v1/sealed_contact` | HPKE `info` |
| `tender/v1/response` | HPKE exporter context, 32 byte response key |

A user signing key may have other uses outside this document. Each of them must have its own context string that is not in this table.

### Enclave public keys

The enclave service writes its public keys to a JSON file, which the operator service and the desktop builds read:

```json
{ "kem_public_key": "<base64url>", "signing_public_key": "<base64url>" }
```

## Certificate

A certificate is the enclave service's signed statement that a user's keys belong to an email. Every certificate is 6709 bytes, whatever the role or the length of the email.

| Offset | Size | Content |
| --- | --- | --- |
| 0 | 1 | Version, 0x01 |
| 1 | 1 | Role, ASCII `0` for buyer or `1` for seller |
| 2 | 8 | Issue time, big-endian |
| 10 | 254 | Email field |
| 264 | 1184 | User KEM public key |
| 1448 | 1952 | User signing public key |
| 3400 | 3309 | Enclave signature over bytes 0 to 3399 |

### Google login

The app and the enclave service share the OAuth 2.0 authorization code flow of one Google client:

1. The app opens Google's authorization page in the browser, with scope `openid email`, a PKCE challenge (S256), a redirect to a port of `127.0.0.1` and the OpenID Connect nonce `base64url(SHA-256(KEM public key || signing public key))`.
2. Google redirects the browser to that port with an authorization code. The app sends the code, the PKCE verifier and the redirect URI in a `register` call.
3. The enclave service exchanges them for an ID token at Google's token endpoint, with the client secret that only it holds.
4. It verifies the signature, issuer, audience, expiry, nonce and `email_verified` of the ID token.

The nonce ties the login to the keys, so a code is of no use with other keys. Google accepts a code once.

### Identity

A buyer is identified by their signing key. A seller is identified by the email and the KEM public key together, so the same email with new keys is a new seller. The KEM key alone is not enough: it is public, and registration does not prove that the caller holds its private key.

On receiving its certificate, a desktop app checks the enclave signature, the role and that both keys are its own.

## Sealed call

A sealed call is `HPKE(enclave KEM key, info "tender/v1/call", plaintext)`.

### Frame

The first plaintext byte selects the frame:

| First byte | Rest of the plaintext | Used by |
| --- | --- | --- |
| 0x00 | Inner call in a padded frame of exactly 8192 bytes | `register` |
| 0x01 | 3309 byte user signature over the inner call bytes, then the inner call bytes | All other operations |

A `register` call in frame 0x01, or any other operation in frame 0x00, is rejected. The sealed `register` call is always 9297 bytes.

### Inner call

The inner call is JSON:

```json
{ "op": "award", "call_id": "<id>", "certificate": "<base64url>", "params": { } }
```

`register` has no `certificate`. The members of `params` depend on the operation, and some of them are repeated in the unsealed outer header:

| op | params | Outer header fields |
| --- | --- | --- |
| `register` | `role` (number 0 or 1), `code`, `code_verifier`, `redirect_uri` (strings), `kem_public_key`, `signing_public_key` | none |
| `create_request` | `request_id`, `title`, `description`, `tags` (array of strings), `expires_at` | none |
| `submit_tender` | `request_id`, `price` (string), `currency`, `message` | `request_id`, `seller_email` |
| `award` | `request_id`, `tender_ids` (array) | `request_id`, `tender_ids` |

`tender_ids` in the outer header has the same IDs in the same order as in `params`.

### Input rules

Text length is counted in Unicode code points.

| Field | Rule |
| --- | --- |
| `code` | 1 to 512 printable ASCII characters (0x21 to 0x7e) |
| `code_verifier` | 43 to 128 characters of `A-Z a-z 0-9 - . _ ~` |
| `redirect_uri` | `http://127.0.0.1:<port>`, without a path |
| `title` | 1 to 200, no control characters (U+0000 to U+001F, U+007F) |
| `description`, `message` | 1 to 10000, no U+0000, which PostgreSQL cannot store |
| All three | Not only spaces, tabs and line breaks |
| `tags` | At least one, no duplicates, exact names from `protocol/tags.json` |
| `price` | `^(0\|[1-9][0-9]{0,14})(\.[0-9]{1,4})?$` |
| `currency` | `^[A-Z]{3}$` |
| `tender_ids` | 1 to 100, no duplicates |

### Response

`sealed_response` is an AES-GCM sealed value with empty AAD, under the key exported from the call's HPKE context. The plaintext is a padded frame that holds one of:

```json
{ "ok": true, "result": { } }
{ "ok": false, "error": "<code>" }
```

For an error the frame is always 256 bytes, so the operator cannot tell the codes apart by size. For a success it is the JSON length plus 4.

| op | result |
| --- | --- |
| `register` | `{ "certificate" }` |
| `create_request` | `{ "request": { "public_bytes", "enclave_sig" } }` |
| `submit_tender` | `{ "tender": { "public_bytes", "enclave_sig", "sealed_for_seller" } }` |
| `award` | `{ "awards": [ "<public_bytes>" ] }`, in the order of `tender_ids` |

### Sealed error codes

| Code | Meaning |
| --- | --- |
| `bad_call` | Malformed frame or inner call |
| `bad_certificate`, `bad_signature` | Certificate or user signature does not verify |
| `wrong_role` | Buyer operation with a seller certificate, or the reverse |
| `bad_code` | Google rejects the authorization code, the verifier or the redirect URI |
| `bad_id_token` | The ID token from Google fails a check, such as the nonce |
| `google_unavailable` | Google gives no usable answer, or does not accept the client ID or secret of the enclave service |
| `bad_record` | A record passed in is missing, fails its signature, hash or ID check, or is a tender of another seller |
| `outer_mismatch` | Outer header differs from the sealed part |
| `bad_params` | A parameter breaks an input rule |
| `expiry_out_of_range` | `expires_at` is not in the future or is too far ahead |
| `request_expired` | The request no longer accepts tenders |
| `already_tendered` | This seller, with the same email and KEM key, already has a tender on the request |
| `not_owner` | The caller does not own the request |
| `retention_ended` | The retention end has passed |
| `tender_mismatch` | A named tender is not among the records or belongs to another request |
| `internal` | Any other failure |

## Records

A record has signed public JSON, `public_bytes`, and sealed blobs. `enclave_sig` is the signature over the exact `public_bytes`.

### Public part

Every `*_hash` member is the SHA-256 hash of the whole stored blob, including `enc` or the nonce.

| type | Members of `public_bytes` |
| --- | --- |
| `request` | `type`, `request_id`, `title`, `description`, `tags`, `created_at`, `expires_at`, `sealed_owner_hash` |
| `tender` | `type`, `tender_id`, `request_id`, `seller_email`, `seller_kem_public_key`, `created_at`, `sealed_for_buyer_hash`, `sealed_for_seller_hash` |
| `award` | `type`, `tender_id`, `request_id`, `awarded_at`, `sealed_contact_hash` |

### Sealed blobs

| Blob | Plaintext | Encryption |
| --- | --- | --- |
| `sealed_owner` | Email field, buyer KEM public key, buyer signing public key: 3390 bytes | AES-GCM sealed value, enclave storage key, AAD = the 32 ASCII characters of `request_id` |
| `sealed_for_buyer` | JSON: `tender_id`, `request_id`, `seller_email`, `price`, `currency`, `message` | HPKE to the buyer KEM key |
| `sealed_for_seller` | The same bytes as `sealed_for_buyer` | HPKE to the seller KEM key |
| `sealed_contact` | Email field of the buyer: 254 bytes | HPKE to the seller KEM key |

### Reading a record

In JSON bodies a record is an object with `public_bytes`, `enclave_sig` and whichever sealed blobs the reader is given, all base64url.

A reader works in this order and discards the record at the first failure:

1. Verify `enclave_sig` over the received `public_bytes`.
2. Parse `public_bytes` and check `type`.
3. Check the hash of each blob received.
4. Check that the IDs are the ones it asked for.
5. After decrypting a tender, check that the IDs and the email inside equal those in the public part.

## POST /invoke

This is the only endpoint of the enclave service, and only the operator service calls it. `POST /invoke` takes `{ "op", "outer", "sealed", "records" }` and answers `{ "sealed_response", "writes" }`.

- `outer` is an object with the [outer header fields](#inner-call) of the operation. It is empty for `register` and `create_request`.
- `records` and `writes` are arrays of records. Each has an extra `type` member and every sealed blob the database stores for it. `type` is an unsigned hint. The enclave service relies on the type inside `public_bytes`.
- Both arrays are always present and may be empty. `writes` is empty for an error.
- Errors that cannot be sealed get status 400 and the body `{ "error": "<code>" }`. The code is `bad_request` for a malformed body, and `bad_sealed_call` for a sealed call that does not open, which leaves no key to seal an error with.
