// Package service holds what the server commands share.
package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/go-jose/go-jose/v4"
)

// Main runs a command until it returns or the process is told to stop.
func Main(run func(ctx context.Context, log *slog.Logger) error) {
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := run(ctx, log)
	stop()
	if err != nil {
		log.Error("stopped", "error", err)
		os.Exit(1)
	}
}

// Env returns a required environment variable.
func Env(name string) (string, error) {
	v := os.Getenv(name)
	if v == "" {
		return "", fmt.Errorf("%s is not set", name)
	}
	return v, nil
}

// Secret reads the file named by an environment variable. Secrets come from
// files because environments leak through process listings and crash reports.
func Secret(name string) (string, error) {
	path, err := Env(name)
	if err != nil {
		return "", err
	}
	b, err := os.ReadFile(path) //nolint:gosec // the operator chooses the path
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}

// Serve listens until the context ends, then lets running requests finish.
func Serve(ctx context.Context, log *slog.Logger, addr string, h http.Handler) error {
	srv := &http.Server{Addr: addr, Handler: h, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second,
		WriteTimeout: 30 * time.Second, IdleTimeout: time.Minute, MaxHeaderBytes: 32 << 10}
	failed := make(chan error, 1)
	go func() { failed <- srv.ListenAndServe() }()
	log.Info("listening", "addr", addr)
	select {
	case err := <-failed:
		return err
	case <-ctx.Done():
	}
	stop, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(stop); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// Every runs a job at an interval until the context ends.
func Every(ctx context.Context, log *slog.Logger, interval time.Duration, name string, job func(context.Context) error) {
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			if err := job(ctx); err != nil && ctx.Err() == nil {
				log.Error("job failed", "job", name, "error", err)
			}
		}
	}
}

// Key reads a private key in JWK format from the file named by an environment
// variable.
func Key(name string) (jose.JSONWebKey, error) {
	var key jose.JSONWebKey
	raw, err := Secret(name)
	if err != nil {
		return key, err
	}
	if json.Unmarshal([]byte(raw), &key) != nil || key.IsPublic() || !key.Valid() {
		return key, fmt.Errorf("%s does not hold a private JWK", name) // never quote the content
	}
	return key, nil
}
