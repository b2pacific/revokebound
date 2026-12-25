// Package notes is a demo MCP server holding harmless fake notes.
package notes

import (
	"context"
	"embed"
	"errors"
	"io/fs"
	"log/slog"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/b2pacific/revokebound/dpop"
	"github.com/b2pacific/revokebound/internal/replay"
	"github.com/b2pacific/revokebound/resource"
)

// Permissions of the notes server.
const (
	ScopeRead  = "notes:read"
	ScopeWrite = "notes:write"
)

const (
	maxTitle = 200
	maxBody  = 10_000
	maxList  = 50
)

//go:embed migrations/*.sql
var migrationFiles embed.FS

// Migrations returns the database schema of the notes server.
func Migrations() fs.FS {
	sub, err := fs.Sub(migrationFiles, "migrations")
	if err != nil {
		panic(err) // the directory is embedded, so this cannot happen
	}
	return sub
}

// Note is one note of a user.
type Note struct {
	ID        int64  `json:"id"`
	Title     string `json:"title"`
	Body      string `json:"body"`
	CreatedBy string `json:"created_by" jsonschema:"the agent that created the note"`
}

type service struct {
	pool *pgxpool.Pool
	log  *slog.Logger
}

// Handler returns the MCP server, protected by tokens from an authorization
// server.
func Handler(pool *pgxpool.Pool, verifier *resource.Verifier, introspector *resource.Introspector, log *slog.Logger) (http.Handler, error) {
	s := &service{pool: pool, log: log}
	server := mcp.NewServer(&mcp.Implementation{Name: "revokebound-notes", Version: "0.1.0"}, nil)
	mcp.AddTool(server, &mcp.Tool{Name: "list_notes", Description: "List the user's most recent notes.",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true}}, s.list)
	mcp.AddTool(server, &mcp.Tool{Name: "create_note", Description: "Create a note for the user."}, s.create)
	guard := &resource.Guard{Verifier: verifier, Introspector: introspector, Name: "Notes", Log: log,
		Proofs: &dpop.Verifier{Replay: replay.Store{Pool: pool}, Now: time.Now},
		Tools:  resource.ToolScopes{"list_notes": ScopeRead, "create_note": ScopeWrite}}
	return guard.Handler(server)
}

type listOutput struct {
	Notes []Note `json:"notes"`
}

// list takes the owner from the token. There is no user argument to tamper with.
func (s *service) list(ctx context.Context, req *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, listOutput, error) {
	claims := resource.ClaimsFrom(req)
	rows, err := s.pool.Query(ctx, `SELECT id, title, body, created_by FROM notes
		WHERE owner = $1 ORDER BY id DESC LIMIT $2`, claims.Subject, maxList)
	if err != nil {
		return nil, listOutput{}, s.internal(ctx, "list_notes", err)
	}
	notes, err := pgx.CollectRows(rows, pgx.RowToStructByPos[Note])
	if err != nil {
		return nil, listOutput{}, s.internal(ctx, "list_notes", err)
	}
	return nil, listOutput{Notes: notes}, nil
}

type createInput struct {
	Title string `json:"title" jsonschema:"a short title"`
	Body  string `json:"body" jsonschema:"the text of the note"`
}

type createOutput struct {
	ID int64 `json:"id"`
}

func (s *service) create(ctx context.Context, req *mcp.CallToolRequest, in createInput) (*mcp.CallToolResult, createOutput, error) {
	if in.Title == "" || len(in.Title) > maxTitle || len(in.Body) > maxBody {
		return nil, createOutput{}, errors.New("the title is required, and title and body must not be too long")
	}
	claims := resource.ClaimsFrom(req)
	var out createOutput
	err := s.pool.QueryRow(ctx, "INSERT INTO notes (owner, created_by, title, body) VALUES ($1, $2, $3, $4) RETURNING id",
		claims.Subject, claims.Actor.Subject, in.Title, in.Body).Scan(&out.ID)
	if err != nil {
		return nil, createOutput{}, s.internal(ctx, "create_note", err)
	}
	return nil, out, nil
}

// internal logs an error and returns one that reveals nothing about it.
func (s *service) internal(ctx context.Context, tool string, err error) error {
	s.log.ErrorContext(ctx, "tool failed", "tool", tool, "error", err)
	return errors.New("the tool failed")
}

// Seed gives a user some example notes if they have none.
func Seed(ctx context.Context, pool *pgxpool.Pool, owner string) error {
	_, err := pool.Exec(ctx, `INSERT INTO notes (owner, created_by, title, body)
		SELECT $1, 'seed', v.title, v.body FROM (VALUES
			('Groceries', 'Oat milk, rice, coriander'),
			('Standup', 'Ask about the staging outage')) AS v (title, body)
		WHERE NOT EXISTS (SELECT 1 FROM notes WHERE owner = $1)`, owner)
	return err
}
