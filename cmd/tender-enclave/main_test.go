package main

import (
	"testing"
	"time"
)

func TestLoadConfig(t *testing.T) {
	full := map[string]string{
		"ENCLAVE_LISTEN_ADDR": ":8080", "ENCLAVE_KEY_FILE": "k", "ENCLAVE_PUBLIC_KEYS_FILE": "p", "ENCLAVE_GOOGLE_CLIENT_ID": "id",
	}
	load := func(name, value string) (config, error) {
		return loadConfig(func(n string) string {
			if n == name {
				return value
			}
			return full[n]
		})
	}
	if c, err := load("", ""); err != nil || c != (config{":8080", "k", "p", "id", 168 * time.Hour}) {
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
