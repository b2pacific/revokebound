// Command authserver runs the revokebound authorization server.
//
//	authserver               serve
//	authserver replace-keys  discard all signing keys, because one may have leaked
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
	if len(os.Args) > 1 {
		return command(ctx, s, os.Args[1:])
	}
	go service.Every(ctx, log, time.Minute, "purge", s.Purge)
	go service.Every(ctx, log, 10*time.Second, "maintain keys", s.MaintainKeys)
	go service.Every(ctx, log, 500*time.Millisecond, "deliver revocations", s.Deliver)
	return service.Serve(ctx, log, addr, s.Handler())
}

// command runs an operator's task with the server's configuration. Running
// servers notice changes within seconds.
func command(ctx context.Context, s *authserver.Server, args []string) error {
	switch args[0] {
	case "replace-keys":
		return s.ReplaceKeys(ctx)
	default:
		return fmt.Errorf("unknown command %q", args[0])
	}
}
