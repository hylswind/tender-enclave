package enclave

import (
	"crypto/hpke"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/hylswind/tender-enclave/pkg/protocol"
)

const storageKeySize = 32

// Keys is the key material of the enclave service, its only persistent state.
type Keys struct {
	KEM     hpke.PrivateKey
	Signing *mldsa.PrivateKey
	Storage []byte // AES-256
}

type keyFile struct {
	KEMSeed     protocol.Bytes `json:"kem_seed"`
	SigningSeed protocol.Bytes `json:"signing_seed"`
	StorageKey  protocol.Bytes `json:"storage_key"`
}

func (f *keyFile) keys() (*Keys, error) {
	kem, err := protocol.ParseKEMPrivateKey(f.KEMSeed)
	if err != nil {
		return nil, errors.New("invalid kem_seed")
	}
	signing, err := protocol.ParseSigningPrivateKey(f.SigningSeed)
	if err != nil {
		return nil, errors.New("invalid signing_seed")
	}
	if len(f.StorageKey) != storageKeySize {
		return nil, errors.New("invalid storage_key")
	}
	return &Keys{kem, signing, f.StorageKey}, nil
}

// LoadOrCreateKeys reads the key file, or generates keys and saves them when
// the file does not exist. It never replaces a file, because every certificate
// and record depends on the keys in it.
func LoadOrCreateKeys(path string) (keys *Keys, created bool, err error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		keys, err = createKeys(path)
		return keys, err == nil, err
	}
	if err != nil {
		return nil, false, err
	}
	var f keyFile
	if json.Unmarshal(b, &f, json.RejectUnknownMembers(true)) != nil {
		// The JSON error could quote a key.
		return nil, false, fmt.Errorf("key file %s is malformed", path)
	}
	if keys, err = f.keys(); err != nil {
		return nil, false, fmt.Errorf("key file %s: %w", path, err)
	}
	return keys, false, nil
}

func createKeys(path string) (*Keys, error) {
	f := keyFile{
		KEMSeed:     random(protocol.KEMSeedSize),
		SigningSeed: random(protocol.SigningSeedSize),
		StorageKey:  random(storageKeySize),
	}
	keys, err := f.keys()
	if err != nil {
		return nil, err
	}
	b, err := json.Marshal(f, jsontext.WithIndent("  "))
	if err != nil {
		return nil, err
	}
	out, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	_, err = out.Write(append(b, '\n'))
	if err := errors.Join(err, out.Sync(), out.Close()); err != nil {
		return nil, errors.Join(err, os.Remove(path))
	}
	return keys, nil
}

// WritePublicKeys writes the JSON file with the two public keys.
func (k *Keys) WritePublicKeys(path string) error {
	b, err := json.Marshal(struct {
		KEMPublicKey     protocol.Bytes `json:"kem_public_key"`
		SigningPublicKey protocol.Bytes `json:"signing_public_key"`
	}{k.KEM.PublicKey().Bytes(), k.Signing.PublicKey().Bytes()}, jsontext.WithIndent("  "))
	if err != nil {
		return err
	}
	// Rename, so that a reader never sees half a file.
	tmp, err := os.CreateTemp(filepath.Dir(path), ".public-keys-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(append(b, '\n'))
	if err := errors.Join(err, tmp.Close()); err != nil {
		return err
	}
	if err := os.Chmod(tmp.Name(), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

func random(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}
