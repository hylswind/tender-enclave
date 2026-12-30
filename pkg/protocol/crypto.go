package protocol

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hpke"
	"crypto/mldsa"
	"crypto/rand"
	"errors"
)

const encSize = 1088 // ML-KEM-768 ciphertext

// Sizes of encoded keys and signatures.
const (
	KEMPublicKeySize     = 1184
	KEMSeedSize          = 64
	SigningPublicKeySize = mldsa.MLDSA65PublicKeySize
	SigningSeedSize      = mldsa.PrivateKeySize
	SignatureSize        = mldsa.MLDSA65SignatureSize
)

// ParseKEMPrivateKey loads an ML-KEM-768 private key from its 64 byte seed.
func ParseKEMPrivateKey(seed []byte) (hpke.PrivateKey, error) {
	return hpke.MLKEM768().NewPrivateKey(seed)
}

func ParseKEMPublicKey(b []byte) (hpke.PublicKey, error) {
	return hpke.MLKEM768().NewPublicKey(b)
}

// ParseSigningPrivateKey loads an ML-DSA-65 private key from its 32 byte seed.
func ParseSigningPrivateKey(seed []byte) (*mldsa.PrivateKey, error) {
	return mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
}

func ParseSigningPublicKey(b []byte) (*mldsa.PublicKey, error) {
	return mldsa.NewPublicKey(mldsa.MLDSA65(), b)
}

func sign(sk *mldsa.PrivateKey, context string, msg []byte) (Bytes, error) {
	return sk.Sign(nil, msg, &mldsa.Options{Context: context})
}

func verify(pk *mldsa.PublicKey, context string, msg, sig []byte) error {
	return mldsa.Verify(pk, msg, sig, &mldsa.Options{Context: context})
}

// HPKESeal encrypts to pk and returns the encapsulated key followed by the
// ciphertext. The HPKE AAD is empty.
func HPKESeal(pk hpke.PublicKey, info string, plaintext []byte) (Bytes, error) {
	return hpke.Seal(pk, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(info), plaintext)
}

// HPKEOpen reverses HPKESeal.
func HPKEOpen(sk hpke.PrivateKey, info string, sealed []byte) ([]byte, error) {
	return hpke.Open(sk, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(info), sealed)
}

func gcm(key []byte) (cipher.AEAD, error) {
	if len(key) != 32 {
		return nil, errors.New("AES-256 key is not 32 bytes")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// aesSeal returns a fresh random nonce followed by the ciphertext.
func aesSeal(key, plaintext, aad []byte) (Bytes, error) {
	a, err := gcm(key)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, nonceSize)
	rand.Read(nonce)
	return a.Seal(nonce, nonce, plaintext, aad), nil
}

func aesOpen(key, sealed, aad []byte) ([]byte, error) {
	a, err := gcm(key)
	if err != nil {
		return nil, err
	}
	if len(sealed) < nonceSize {
		return nil, errors.New("ciphertext too short")
	}
	return a.Open(nil, sealed[:nonceSize], sealed[nonceSize:], aad)
}
