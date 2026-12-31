package main

import (
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestLoadConfig(t *testing.T) {
	full := map[string]string{
		"ENCLAVE_LISTEN_ADDR": ":8080", "ENCLAVE_KEY_FILE": "k", "ENCLAVE_PUBLIC_KEYS_FILE": "p", "ENCLAVE_GOOGLE_CLIENT_ID": "id",
		"ENCLAVE_GOOGLE_CLIENT_SECRET_FILE": "s",
	}
	load := func(name, value string) (config, error) {
		return loadConfig(func(n string) string {
			if n == name {
				return value
			}
			return full[n]
		})
	}
	if c, err := load("", ""); err != nil || c != (config{":8080", "k", "p", "id", "s", 168 * time.Hour}) {
		t.Errorf("%+v, %v", c, err)
	}
	if c, err := load("ENCLAVE_RETENTION", "90s"); err != nil || c.retention != 90*time.Second {
		t.Errorf("%+v, %v", c, err)
	}
	for name := range full {
		if _, err := load(name, ""); err == nil {
			t.Errorf("accepted a missing %s", name)
		}
	}
	for _, v := range []string{"7", "-1h", "week"} {
		if _, err := load("ENCLAVE_RETENTION", v); err == nil {
			t.Errorf("accepted a retention of %q", v)
		}
	}
}

// The test issuer must never be part of the service program.
func TestNoTestCode(t *testing.T) {
	out, err := exec.Command("go", "list", "-deps", ".").Output()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), "tender-enclave/internal/google\n") {
		t.Errorf("unexpected package list:\n%s", out)
	}
	for _, name := range []string{"googletest", "testenclave", "httptest", "testing"} {
		if strings.Contains(string(out), name) {
			t.Errorf("the program includes %s", name)
		}
	}
}
