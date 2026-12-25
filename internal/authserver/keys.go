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

// signer signs access tokens with a key stored encrypted in PostgreSQL, so a
// database dump alone does not let anyone mint tokens.
type signer struct {
	private jose.JSONWebKey // private
	signer  jose.Signer
	public  jose.JSONWebKeySet
}

func loadSigner(ctx context.Context, pool *pgxpool.Pool, kek []byte, now time.Time) (*signer, error) {
	if len(kek) != KeyEncryptionKeySize {
		return nil, fmt.Errorf("key-encryption key must be %d bytes", KeyEncryptionKeySize)
	}
	var s *signer
	err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", int64(signingKeyLock)); err != nil {
			return err
		}
		var sealed string
		err := tx.QueryRow(ctx, "SELECT private_jwe FROM signing_keys ORDER BY created_at DESC, kid LIMIT 1").Scan(&sealed)
		var key jose.JSONWebKey
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			if key, err = createKey(ctx, tx, kek, now); err != nil {
				return err
			}
		case err != nil:
			return err
		default:
			if key, err = openKey(sealed, kek); err != nil {
				return err
			}
		}
		s, err = newSigner(key)
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("signing key: %w", err)
	}
	return s, nil
}

func newSigner(key jose.JSONWebKey) (*signer, error) {
	js, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: key},
		(&jose.SignerOptions{}).WithType(token.Type))
	if err != nil {
		return nil, err
	}
	return &signer{private: key, signer: js, public: jose.JSONWebKeySet{Keys: []jose.JSONWebKey{key.Public()}}}, nil
}

func createKey(ctx context.Context, tx pgx.Tx, kek []byte, now time.Time) (jose.JSONWebKey, error) {
	var none jose.JSONWebKey
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return none, err
	}
	key := jose.JSONWebKey{Key: private, Algorithm: string(jose.ES256), Use: "sig"}
	thumb, err := key.Thumbprint(crypto.SHA256)
	if err != nil {
		return none, err
	}
	key.KeyID = base64.RawURLEncoding.EncodeToString(thumb)
	sealed, err := sealKey(key, kek)
	if err != nil {
		return none, err
	}
	public, err := json.Marshal(key.Public())
	if err != nil {
		return none, err
	}
	_, err = tx.Exec(ctx, `INSERT INTO signing_keys (kid, public_jwk, private_jwe, created_at)
		VALUES ($1, $2, $3, $4)`, key.KeyID, public, sealed, now)
	return key, err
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

func (s *signer) sign(c token.Claims) (string, error) {
	return jwt.Signed(s.signer).Claims(c).Serialize()
}
