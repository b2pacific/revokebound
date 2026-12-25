// Command authserver runs the revokebound authorization server.
package main

import (
	"context"
	"encoding/base64"
	"fmt"
	"log/slog"
	"os"
	"time"

	"github.com/b2pacific/revokebound/internal/authserver"
	"github.com/b2pacific/revokebound/internal/service"
)

func main() { service.Main(run) }

func run(ctx context.Context, log *slog.Logger) error {
	addr, err := service.Env("LISTEN_ADDR")
	if err != nil {
		return err
	}
	path, err := service.Env("CONFIG_FILE")
	if err != nil {
		return err
	}
	f, err := os.Open(path) //nolint:gosec // the operator chooses the path
	if err != nil {
		return err
	}
	cfg, err := authserver.LoadConfig(f)
	_ = f.Close()
	if err != nil {
		return err
	}
	dsn, err := service.Secret("DATABASE_URL_FILE")
	if err != nil {
		return err
	}
	encoded, err := service.Secret("KEY_ENCRYPTION_KEY_FILE")
	if err != nil {
		return err
	}
	kek, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return fmt.Errorf("key-encryption key: %w", err)
	}
	s, err := authserver.New(ctx, authserver.Options{Config: cfg, DatabaseURL: dsn, KeyEncryptionKey: kek, Log: log})
	if err != nil {
		return err
	}
	defer s.Close()
	go purge(ctx, log, s)
	return service.Serve(ctx, log, addr, s.Handler())
}

func purge(ctx context.Context, log *slog.Logger, s *authserver.Server) {
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			if err := s.Purge(ctx); err != nil && ctx.Err() == nil {
				log.Error("purge failed", "error", err)
			}
		}
	}
}
