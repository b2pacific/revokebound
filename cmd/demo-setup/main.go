// Command demo-setup generates the keys, passwords and configuration of the
// local demo. Nothing secret is committed to the repository. It does nothing if
// it has already run.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"

	"github.com/go-jose/go-jose/v4"
	"golang.org/x/crypto/bcrypt"

	"github.com/b2pacific/revokebound/internal/authserver"
	"github.com/b2pacific/revokebound/internal/notes"
	"github.com/b2pacific/revokebound/revocation"
)

const (
	serviceUID  = 65532 // "nonroot" in the distroless image
	postgresUID = 70    // "postgres" in the Alpine image
	notesID     = "http://localhost:9401/mcp"
)

func main() {
	log.SetFlags(0)
	if len(os.Args) != 2 {
		log.Fatal("usage: demo-setup DIR")
	}
	if err := run(os.Args[1]); err != nil {
		log.Fatal(err)
	}
}

// newKey returns the public half as a key set and the private half as JSON.
func newKey(id string) (public jose.JSONWebKeySet, private string, err error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return public, "", err
	}
	key := jose.JSONWebKey{Key: k, KeyID: id, Algorithm: string(jose.ES256), Use: "sig"}
	raw, err := json.Marshal(key)
	return jose.JSONWebKeySet{Keys: []jose.JSONWebKey{key.Public()}}, string(raw), err
}

// Each party gets its own directory, mounted into its own container, so that
// the agent cannot read the server's keys or the user's password.
func run(root string) error {
	marker := filepath.Join(root, "authserver", "config.json")
	if _, err := os.Stat(marker); err == nil {
		log.Print("demo already set up")
		return nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	authPW, notesPW, userPW := rand.Text(), rand.Text(), rand.Text()
	hash, err := bcrypt.GenerateFromPassword([]byte(userPW), bcrypt.DefaultCost)
	if err != nil {
		return err
	}
	agentKeys, agentKey, err := newKey("assistant-1")
	if err != nil {
		return err
	}
	subKeys, subKey, err := newKey("researcher-1")
	if err != nil {
		return err
	}
	notesKeys, notesKey, err := newKey("notes-1")
	if err != nil {
		return err
	}
	kek := make([]byte, authserver.KeyEncryptionKeySize)
	if _, err := rand.Read(kek); err != nil {
		return err
	}
	cfg := authserver.Config{
		Issuer: "http://localhost:9400",
		Resources: []authserver.Resource{{ID: notesID, Name: "Notes", Keys: notesKeys, EventsURL: "http://localhost:9401" + revocation.Path, Scopes: []authserver.Scope{
			{Name: notes.ScopeRead, Description: "Read all your notes"},
			{Name: notes.ScopeWrite, Description: "Create new notes", Writes: true}}}},
		Clients: []authserver.Client{{ID: "assistant", Name: "Demo Assistant",
			RedirectURIs: []string{"http://localhost:9402/callback"},
			Keys:         agentKeys,
			Allowed:      map[string][]string{notesID: {notes.ScopeRead, notes.ScopeWrite}},
			DelegatesTo:  []string{"researcher"}},
			{ID: "researcher", Name: "Research Helper", Keys: subKeys, Allowed: map[string][]string{notesID: {notes.ScopeRead}}}},
		Users: []authserver.User{{ID: "user-alice", Username: "alice", PasswordHash: string(hash)}},
	}
	config, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	// The same server, open to MCP clients that nobody registered.
	cfg.UnregisteredScopes = map[string][]string{notesID: {notes.ScopeRead, notes.ScopeWrite}}
	cfg.UnregisteredPublic = true
	cfg.MaxGrantMinutes = 30 * 24 * 60
	cfg.Resources[0].AllowBearer = true
	openConfig, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	dsn := func(user, password string) string {
		return fmt.Sprintf("postgres://%s:%s@postgres:5432/%s?sslmode=disable", user, password, user)
	}
	files := []struct {
		dir, name, content string
		uid                int
	}{
		{"postgres", "superuser_password", rand.Text(), postgresUID},
		{"postgres", "auth_password", authPW, postgresUID},
		{"postgres", "notes_password", notesPW, postgresUID},
		{"notes", "database_url", dsn("notes", notesPW), serviceUID},
		{"notes", "key.jwk", notesKey, serviceUID},
		{"agent", "assistant.jwk", agentKey, serviceUID},
		{"researcher", "researcher.jwk", subKey, serviceUID},
		{"user", "password", userPW, serviceUID},
		{"authserver", "database_url", dsn("auth", authPW), serviceUID},
		{"authserver", "key_encryption_key", base64.StdEncoding.EncodeToString(kek), serviceUID},
		{"authserver", "config-open.json", string(openConfig), serviceUID},
		{"authserver", "config.json", string(config), serviceUID}, // last: it marks completion
	}
	for _, f := range files {
		dir := filepath.Join(root, f.dir)
		if err := os.MkdirAll(dir, 0o755); err != nil { //nolint:gosec // the files inside are private
			return err
		}
		path := filepath.Join(dir, f.name)
		if err := os.WriteFile(path, []byte(f.content), 0o400); err != nil {
			return err
		}
		if err := os.Chown(path, f.uid, f.uid); err != nil {
			return err
		}
	}
	log.Print("demo keys, passwords and configuration generated")
	return nil
}
