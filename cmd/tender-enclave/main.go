// Command tender-enclave runs the enclave service. All settings come from
// environment variables.
package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/hylswind/tender-enclave/internal/enclave"
	"github.com/hylswind/tender-enclave/internal/google"
)

const defaultRetention = 7 * 24 * time.Hour

type config struct {
	listenAddr     string
	keyFile        string
	publicKeysFile string
	googleClientID string
	secretFile     string
	retention      time.Duration
}

func loadConfig(getenv func(string) string) (config, error) {
	c := config{retention: defaultRetention}
	var errs []error
	for name, dst := range map[string]*string{
		"ENCLAVE_LISTEN_ADDR":               &c.listenAddr,
		"ENCLAVE_KEY_FILE":                  &c.keyFile,
		"ENCLAVE_PUBLIC_KEYS_FILE":          &c.publicKeysFile,
		"ENCLAVE_GOOGLE_CLIENT_ID":          &c.googleClientID,
		"ENCLAVE_GOOGLE_CLIENT_SECRET_FILE": &c.secretFile,
	} {
		if *dst = getenv(name); *dst == "" {
			errs = append(errs, fmt.Errorf("%s is not set", name))
		}
	}
	if v := getenv("ENCLAVE_RETENTION"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d < 0 {
			errs = append(errs, errors.New("ENCLAVE_RETENTION is not a duration such as 168h"))
		}
		c.retention = d
	}
	return c, errors.Join(errs...)
}

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	c, err := loadConfig(os.Getenv)
	if err != nil {
		return err
	}
	keys, created, err := enclave.LoadOrCreateKeys(c.keyFile)
	if err != nil {
		return err
	}
	if created {
		log.Printf("generated new keys in %s", c.keyFile)
	}
	if err := keys.WritePublicKeys(c.publicKeysFile); err != nil {
		return err
	}
	client := google.New(c.googleClientID, c.secretFile)
	if _, err := client.Secret(); err != nil {
		// Not fatal, because the file can be written later.
		log.Printf("nobody can sign in until the Google client secret is there: %v", err)
	}
	service := &enclave.Service{
		Keys: keys, Google: client, Retention: c.retention, Now: time.Now,
	}
	server := &http.Server{
		Handler:           service.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       time.Minute,
		WriteTimeout:      2 * time.Minute,
		IdleTimeout:       2 * time.Minute,
	}
	listener, err := net.Listen("tcp", c.listenAddr)
	if err != nil {
		return err
	}
	log.Printf("listening on %s, retention %s", listener.Addr(), c.retention)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	stopped := make(chan error, 1)
	go func() {
		<-ctx.Done()
		grace, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		stopped <- server.Shutdown(grace)
	}()
	if err := server.Serve(listener); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return <-stopped
}
