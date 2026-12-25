package authserver

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/b2pacific/revokebound/token"
)

// signingKeyLock stops instances that start together from each creating a key.
const signingKeyLock = 7_305_120_642

// KeyEncryptionKeySize is the size in bytes of the key protecting signing keys
// at rest.
const KeyEncryptionKeySize = 32

const (
	// keyLifetime is how long a key signs before it is replaced.
	keyLifetime = 30 * 24 * time.Hour
	// keyLead is how long a new key is published before it signs. It exceeds the
	// time MCP servers cache the key set.
	keyLead = 10 * time.Minute
	// keyRetention is how long a replaced key stays published. It exceeds the
	// life of the last token it signed.
	keyRetention = accessTokenTTL + 5*time.Minute
)

// keyring holds the signing keys. They are stored encrypted in PostgreSQL, so a
// database dump alone does not let anyone mint tokens.
type keyring struct {
	pool *pgxpool.Pool
	kek  []byte
	now  func() time.Time

	mu   sync.RWMutex
	keys []signingKey // newest first; never empty after maintain succeeded once
}

type signingKey struct {
	jwk        jose.JSONWebKey // private
	activeFrom time.Time
}

func newKeyring(ctx context.Context, pool *pgxpool.Pool, kek []byte, now func() time.Time) (*keyring, error) {
	if len(kek) != KeyEncryptionKeySize {
		return nil, fmt.Errorf("key-encryption key must be %d bytes", KeyEncryptionKeySize)
	}
	k := &keyring{pool: pool, kek: kek, now: now}
	if err := k.maintain(ctx); err != nil {
		return nil, fmt.Errorf("signing keys: %w", err)
	}
	return k, nil
}

// maintain creates a key when one is due, drops keys nobody needs any more, and
// loads what other instances changed. Run it regularly.
func (k *keyring) maintain(ctx context.Context) error {
	return k.update(ctx, func(tx pgx.Tx, keys []signingKey) error {
		now := k.now()
		switch {
		case len(keys) == 0:
			return createKey(ctx, tx, k.kek, now, now)
		case !now.Before(keys[0].activeFrom.Add(keyLifetime)):
			return createKey(ctx, tx, k.kek, now, now.Add(keyLead))
		}
		for i, old := range keys[1:] {
			if successor := keys[i]; !now.Before(successor.activeFrom.Add(keyRetention)) {
				if _, err := tx.Exec(ctx, "DELETE FROM signing_keys WHERE kid = $1", old.jwk.KeyID); err != nil {
					return err
				}
			}
		}
		return nil
	})
}

// replace drops every key and starts signing with a new one at once. It is for
// a key that may have leaked: all tokens issued so far stop working.
func (k *keyring) replace(ctx context.Context) error {
	return k.update(ctx, func(tx pgx.Tx, _ []signingKey) error {
		if _, err := tx.Exec(ctx, "DELETE FROM signing_keys"); err != nil {
			return err
		}
		return createKey(ctx, tx, k.kek, k.now(), k.now())
	})
}

// update changes the stored keys, one instance at a time, and reloads them.
func (k *keyring) update(ctx context.Context, change func(pgx.Tx, []signingKey) error) error {
	var keys []signingKey
	err := pgx.BeginFunc(ctx, k.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", int64(signingKeyLock)); err != nil {
			return err
		}
		before, err := k.load(ctx, tx)
		if err != nil {
			return err
		}
		if err := change(tx, before); err != nil {
			return err
		}
		keys, err = k.load(ctx, tx)
		return err
	})
	if err != nil {
		return err
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	k.keys = keys
	return nil
}

func (k *keyring) load(ctx context.Context, tx pgx.Tx) ([]signingKey, error) {
	rows, err := tx.Query(ctx, "SELECT private_jwe, active_from FROM signing_keys ORDER BY active_from DESC, kid")
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (signingKey, error) {
		var sealed string
		var key signingKey
		if err := row.Scan(&sealed, &key.activeFrom); err != nil {
			return key, err
		}
		var err error
		key.jwk, err = openKey(sealed, k.kek)
		return key, err
	})
}

// current returns the private key to sign with now.
func (k *keyring) current() (jose.JSONWebKey, error) {
	k.mu.RLock()
	defer k.mu.RUnlock()
	for _, key := range k.keys {
		if !key.activeFrom.After(k.now()) {
			return key.jwk, nil
		}
	}
	return jose.JSONWebKey{}, errors.New("no active signing key")
}

// public returns what to publish, including keys that do not sign yet or any
// more.
func (k *keyring) public() jose.JSONWebKeySet {
	k.mu.RLock()
	defer k.mu.RUnlock()
	var set jose.JSONWebKeySet
	for _, key := range k.keys {
		set.Keys = append(set.Keys, key.jwk.Public())
	}
	return set
}

// verificationKey is a token.KeyFunc for this server's own tokens.
func (k *keyring) verificationKey(_ context.Context, kid string) (*jose.JSONWebKey, error) {
	set := k.public()
	if keys := set.Key(kid); len(keys) == 1 {
		return &keys[0], nil
	}
	return nil, token.ErrUnknownKey
}

func (k *keyring) sign(c token.Claims) (string, error) {
	key, err := k.current()
	if err != nil {
		return "", err
	}
	s, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: key}, (&jose.SignerOptions{}).WithType(token.Type))
	if err != nil {
		return "", err
	}
	return jwt.Signed(s).Claims(c).Serialize()
}

func createKey(ctx context.Context, tx pgx.Tx, kek []byte, now, activeFrom time.Time) error {
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	key := jose.JSONWebKey{Key: private, Algorithm: string(jose.ES256), Use: "sig"}
	thumb, err := key.Thumbprint(crypto.SHA256)
	if err != nil {
		return err
	}
	key.KeyID = base64.RawURLEncoding.EncodeToString(thumb)
	sealed, err := sealKey(key, kek)
	if err != nil {
		return err
	}
	public, err := json.Marshal(key.Public())
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO signing_keys (kid, public_jwk, private_jwe, created_at, active_from)
		VALUES ($1, $2, $3, $4, $5)`, key.KeyID, public, sealed, now, activeFrom)
	return err
}

// sealKey encrypts a private key as a JWE with a fresh AES-256-GCM content key.
func sealKey(key jose.JSONWebKey, kek []byte) (string, error) {
	plain, err := json.Marshal(key)
	if err != nil {
		return "", err
	}
	enc, err := jose.NewEncrypter(jose.A256GCM, jose.Recipient{Algorithm: jose.A256GCMKW, Key: kek}, nil)
	if err != nil {
		return "", err
	}
	sealed, err := enc.Encrypt(plain)
	if err != nil {
		return "", err
	}
	return sealed.CompactSerialize()
}

func openKey(sealed string, kek []byte) (jose.JSONWebKey, error) {
	var key jose.JSONWebKey
	jwe, err := jose.ParseEncryptedCompact(sealed, []jose.KeyAlgorithm{jose.A256GCMKW}, []jose.ContentEncryption{jose.A256GCM})
	if err != nil {
		return key, err
	}
	plain, err := jwe.Decrypt(kek)
	if err != nil {
		return key, errors.New("cannot decrypt; is the key-encryption key correct?")
	}
	return key, json.Unmarshal(plain, &key)
}
