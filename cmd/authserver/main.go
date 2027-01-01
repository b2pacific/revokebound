// Command authserver runs the revokebound authorization server.
//
//	authserver               serve
//	authserver replace-keys  discard all signing keys, because one may have leaked
//	authserver verify-audit  check the audit log and print its checkpoint;
//	                         with a checkpoint as argument, check against it too
package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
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
	if cfg.ExternalLogin != nil && os.Getenv("EXTERNAL_LOGIN_SECRET_FILE") != "" {
		if cfg.ExternalLogin.ClientSecret, err = service.Secret("EXTERNAL_LOGIN_SECRET_FILE"); err != nil {
			return err
		}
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
	s, err := authserver.New(ctx, authserver.Options{Config: cfg, DatabaseURL: dsn, KeyEncryptionKey: kek, Log: log,
		KeepUsers: len(os.Args) > 1})
	if err != nil {
		return err
	}
	defer s.Close()
	if len(os.Args) > 1 {
		return command(ctx, s, os.Args[1:])
	}
	go service.Every(ctx, log, time.Minute, "purge", s.Purge)
	go service.Every(ctx, log, time.Second, "seal audit log", s.SealAudit)
	go service.Every(ctx, log, time.Hour, "seal late audit events", s.SealLateAudit)
	go service.Every(ctx, log, time.Minute, "log audit checkpoint", s.LogCheckpoint)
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
	case "verify-audit":
		var known *authserver.Checkpoint
		if len(args) > 1 {
			if err := json.Unmarshal([]byte(args[1]), &known); err != nil {
				return fmt.Errorf("checkpoint: %w", err)
			}
		}
		c, err := s.VerifyAudit(ctx, known)
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(c)
	default:
		return fmt.Errorf("unknown command %q", args[0])
	}
}
