// Command notes-mcp runs the demo notes MCP server.
package main

import (
	"context"
	"log/slog"
	"net/http"
	"os"
	"time"

	"github.com/b2pacific/revokebound/internal/db"
	"github.com/b2pacific/revokebound/internal/notes"
	"github.com/b2pacific/revokebound/internal/service"
	"github.com/b2pacific/revokebound/resource"
)

func main() { service.Main(run) }

func run(ctx context.Context, log *slog.Logger) error {
	addr, err := service.Env("LISTEN_ADDR")
	if err != nil {
		return err
	}
	issuer, err := service.Env("ISSUER")
	if err != nil {
		return err
	}
	id, err := service.Env("RESOURCE")
	if err != nil {
		return err
	}
	dsn, err := service.Secret("DATABASE_URL_FILE")
	if err != nil {
		return err
	}
	pool, err := db.Open(ctx, dsn, notes.Migrations())
	if err != nil {
		return err
	}
	defer pool.Close()
	if owner := os.Getenv("SEED_OWNER"); owner != "" {
		if err := notes.Seed(ctx, pool, owner); err != nil {
			return err
		}
	}
	v, err := resource.NewVerifier(resource.Config{Issuer: issuer, Resource: id, JWKSURL: issuer + "/jwks.json",
		Client: &http.Client{Timeout: 5 * time.Second}})
	if err != nil {
		return err
	}
	h, err := notes.Handler(pool, v, log)
	if err != nil {
		return err
	}
	return service.Serve(ctx, log, addr, h)
}
