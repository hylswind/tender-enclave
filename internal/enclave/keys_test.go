package enclave

import (
	"bytes"
	"encoding/json/v2"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/hylswind/tender-enclave/pkg/protocol"
)

func TestKeyFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "keys.json")
	first, created, err := LoadOrCreateKeys(path)
	if err != nil || !created {
		t.Fatal(created, err)
	}
	if info, err := os.Stat(path); err != nil || runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Errorf("mode %v, %v", info.Mode(), err)
	}
	second, created, err := LoadOrCreateKeys(path)
	if err != nil || created {
		t.Fatal(created, err)
	}
	if !bytes.Equal(first.KEM.PublicKey().Bytes(), second.KEM.PublicKey().Bytes()) ||
		!first.Signing.PublicKey().Equal(second.Signing.PublicKey()) || !bytes.Equal(first.Storage, second.Storage) {
		t.Error("keys differ after a restart")
	}

	public := filepath.Join(dir, "public.json")
	for range 2 { // The second start replaces the file.
		if err := second.WritePublicKeys(public); err != nil {
			t.Fatal(err)
		}
	}
	b, err := os.ReadFile(public)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]protocol.Bytes
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || !bytes.Equal(got["kem_public_key"], first.KEM.PublicKey().Bytes()) ||
		!bytes.Equal(got["signing_public_key"], first.Signing.PublicKey().Bytes()) {
		t.Error("unexpected public keys file")
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 2 {
		t.Errorf("%d files left behind", len(entries))
	}
}

func TestBadKeyFileIsKept(t *testing.T) {
	path := filepath.Join(t.TempDir(), "keys.json")
	for _, content := range []string{"", "{}", `{"kem_seed":"AAAA","signing_seed":"AAAA","storage_key":"AAAA"}`, `{"other":1}`} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := LoadOrCreateKeys(path); err == nil {
			t.Errorf("accepted %q", content)
		}
		if b, _ := os.ReadFile(path); string(b) != content {
			t.Errorf("replaced %q", content)
		}
	}
}
