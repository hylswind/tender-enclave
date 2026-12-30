package protocol

import (
	"crypto/mldsa"
	"encoding/binary"
	"errors"
)

// Role of a user. In JSON it is the number 0 or 1, in a certificate the ASCII
// digit.
type Role int

const (
	RoleBuyer  Role = 0
	RoleSeller Role = 1
)

const (
	certVersion     = 1
	certPayloadSize = 1 + 1 + 8 + emailSize + KEMPublicKeySize + SigningPublicKeySize
	// CertificateSize is the size of every encoded certificate.
	CertificateSize = certPayloadSize + SignatureSize
)

// Certificate states that a user's keys belong to a Google-verified email.
type Certificate struct {
	Role             Role
	IssuedAt         int64 // Unix seconds
	Email            string
	KEMPublicKey     Bytes
	SigningPublicKey Bytes
}

// IssueCertificate encodes and signs a certificate.
func IssueCertificate(enclave *mldsa.PrivateKey, c Certificate) (Bytes, error) {
	if c.Role != RoleBuyer && c.Role != RoleSeller {
		return nil, errors.New("invalid role")
	}
	if c.IssuedAt < 0 {
		return nil, errors.New("invalid issue time")
	}
	email, err := EncodeEmail(c.Email)
	if err != nil {
		return nil, err
	}
	if _, err := ParseKEMPublicKey(c.KEMPublicKey); err != nil {
		return nil, err
	}
	if _, err := ParseSigningPublicKey(c.SigningPublicKey); err != nil {
		return nil, err
	}
	b := make([]byte, 0, CertificateSize)
	b = append(b, certVersion, '0'+byte(c.Role))
	b = binary.BigEndian.AppendUint64(b, uint64(c.IssuedAt))
	b = append(b, email...)
	b = append(b, c.KEMPublicKey...)
	b = append(b, c.SigningPublicKey...)
	sig, err := sign(enclave, ctxCertificate, b)
	if err != nil {
		return nil, err
	}
	return append(b, sig...), nil
}

// VerifyCertificate checks the enclave signature and decodes a certificate.
func VerifyCertificate(enclave *mldsa.PublicKey, cert []byte) (*Certificate, error) {
	if len(cert) != CertificateSize {
		return nil, errors.New("invalid certificate size")
	}
	b, sig := cert[:certPayloadSize], cert[certPayloadSize:]
	if err := verify(enclave, ctxCertificate, b, sig); err != nil {
		return nil, err
	}
	if b[0] != certVersion || (b[1] != '0' && b[1] != '1') {
		return nil, errors.New("invalid certificate version or role")
	}
	c := &Certificate{Role: Role(b[1] - '0'), IssuedAt: int64(binary.BigEndian.Uint64(b[2:]))}
	b = b[10:]
	var err error
	if c.Email, err = DecodeEmail(b[:emailSize]); err != nil {
		return nil, err
	}
	b = b[emailSize:]
	c.KEMPublicKey = Bytes(b[:KEMPublicKeySize:KEMPublicKeySize])
	c.SigningPublicKey = Bytes(b[KEMPublicKeySize:])
	return c, nil
}

// GoogleNonce returns the OpenID Connect nonce that ties an ID token to a
// user's two public keys.
func GoogleNonce(kemPublicKey, signingPublicKey []byte) string {
	b := append([]byte{}, kemPublicKey...)
	return Hash(append(b, signingPublicKey...)).String()
}
