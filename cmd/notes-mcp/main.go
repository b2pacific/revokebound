// Command notes-mcp runs the demo notes MCP server.
package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"time"

	"github.com/b2pacific/revokebound/audit"
	"github.com/b2pacific/revokebound/fence"
	"github.com/b2pacific/revokebound/internal/db"
	"github.com/b2pacific/revokebound/internal/notes"
	"github.com/b2pacific/revokebound/internal/replay"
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
		if err := notes.SeedInjected(ctx, pool, owner); err != nil {
			return err
		}
	}
	key, err := service.Key("RESOURCE_KEY_FILE")
	if err != nil {
		return err
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.MaxIdleConnsPerHost = 64 // every call asks the same server; the default keeps only 2 connections
	client := &http.Client{Timeout: 5 * time.Second, Transport: transport}
	v, err := resource.NewVerifier(resource.Config{Issuer: issuer, Resource: id, JWKSURL: issuer + "/jwks.json", Client: client})
	if err != nil {
		return err
	}
	in := &resource.Introspector{Issuer: issuer, Resource: id, URL: issuer + "/introspect", Key: key, Client: client}
	outbox := &audit.Outbox{Pool: pool, Issuer: issuer, Resource: id, URL: issuer + "/audit", Key: key, Client: client}
	h, err := notes.Handler(pool, v, in, outbox, os.Getenv("ALLOW_BEARER") == "true", log)
	if err != nil {
		return err
	}
	go service.Every(ctx, log, time.Minute, "purge", func(ctx context.Context) error {
		return errors.Join(replay.Store{Pool: pool}.Purge(ctx, time.Now()), (&fence.Fence{Pool: pool}).Purge(ctx))
	})
	go service.Every(ctx, log, time.Second, "forward audit events", outbox.Forward)
	return service.Serve(ctx, log, addr, h)
}
