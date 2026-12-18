package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/zalando/go-keyring"
)

// App-level encryption for sensitive values stored in the local SQLite
// database (scan result payloads, analyst notes/tags, alert credentials,
// schedule targets/webhooks, workspace branding). modernc.org/sqlite has no
// SQLCipher, so values are encrypted with AES-256-GCM before storage using
// a versioned prefix: enc:v1:base64(nonce || ciphertext). Values without
// the prefix are legacy plaintext: readable as-is and encrypted by the
// startup migration. Metadata needed for queries (scan type, target,
// timestamps, workspace/schedule structure) stays plaintext so search and
// diff queries keep working.
//
// Threat model: protects the database file if it is copied without the key
// (stolen backup, shared export, disk image). It does not protect against
// malware or another process running as the same OS user, which can read
// the key from the credential store or key file.

const encPrefix = "enc:v1:"

const (
	keySourceEnv       = "env"
	keySourceKeyring   = "keyring"
	keySourceKeyfile   = "keyfile"
	keySourceEphemeral = "ephemeral"
	keySourceNone      = "none"
)

const (
	keyringService = "codexa-scanner"
	keyringUser    = "history-db-key"
	dbKeyEnvVar    = "CODEXA_DB_KEY"
)

// fieldCipher encrypts/decrypts individual stored values. A nil cipher is
// a passthrough (tests and DB-less CLI paths); production startup always
// installs one via openEncryptedHistory.
type fieldCipher struct {
	aead   cipher.AEAD
	source string
}

func newFieldCipher(key []byte, source string) (*fieldCipher, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("database encryption key must be 32 bytes, got %d", len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &fieldCipher{aead: aead, source: source}, nil
}

// encrypt returns the stored form of plain. Empty stays empty so optional
// fields keep their NULL/empty semantics.
func (c *fieldCipher) encrypt(plain string) (string, error) {
	if c == nil || plain == "" {
		return plain, nil
	}
	nonce := make([]byte, c.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := c.aead.Seal(nonce, nonce, []byte(plain), nil)
	return encPrefix + base64.StdEncoding.EncodeToString(sealed), nil
}

// decrypt reverses encrypt. Legacy plaintext (no prefix) is returned
// unchanged. A prefixed value that fails authentication (wrong key or
// corruption) is an error and never leaks partial plaintext.
func (c *fieldCipher) decrypt(stored string) (string, error) {
	if !strings.HasPrefix(stored, encPrefix) {
		return stored, nil
	}
	if c == nil {
		return "", errors.New("encrypted value found but no database key is loaded")
	}
	sealed, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(stored, encPrefix))
	if err != nil {
		return "", fmt.Errorf("corrupt encrypted value: %w", err)
	}
	nonceSize := c.aead.NonceSize()
	if len(sealed) < nonceSize {
		return "", errors.New("corrupt encrypted value: too short")
	}
	plain, err := c.aead.Open(nil, sealed[:nonceSize], sealed[nonceSize:], nil)
	if err != nil {
		return "", errors.New("cannot decrypt stored value (wrong database key?)")
	}
	return string(plain), nil
}

func isEncryptedValue(s string) bool {
	return strings.HasPrefix(s, encPrefix)
}

// App helpers. encField fails closed: callers must not store plaintext when
// encryption was expected but failed.
func (a *App) encField(plain string) (string, error) {
	if a == nil {
		return plain, nil
	}
	return a.cipher.encrypt(plain)
}

// decField decrypts for display/use; on failure it returns "" rather than
// ciphertext so secrets and payloads never surface in the UI or logs.
func (a *App) decField(stored string) string {
	if a == nil {
		return stored
	}
	plain, err := a.cipher.decrypt(stored)
	if err != nil {
		return ""
	}
	return plain
}

// EncryptionStatus is what the frontend may see about at-rest encryption:
// whether it is on and where the key lives. Never the key itself.
type EncryptionStatus struct {
	Enabled   bool   `json:"enabled"`
	KeySource string `json:"keySource"`
}

// GetEncryptionStatus reports history-database encryption state.
func (a *App) GetEncryptionStatus() EncryptionStatus {
	if a == nil || a.cipher == nil {
		return EncryptionStatus{Enabled: false, KeySource: keySourceNone}
	}
	return EncryptionStatus{Enabled: true, KeySource: a.cipher.source}
}

// --- key management ---

// Indirected for tests.
var (
	keyringGet = keyring.Get
	keyringSet = keyring.Set
)

func decodeKey(encoded string) ([]byte, error) {
	encoded = strings.TrimSpace(encoded)
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if key, err := enc.DecodeString(encoded); err == nil && len(key) == 32 {
			return key, nil
		}
	}
	return nil, fmt.Errorf("%s must be base64 for exactly 32 bytes", dbKeyEnvVar)
}

func generateKey() ([]byte, error) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	return key, nil
}

func keyFilePath(dbPath string) string {
	return dbPath + ".key"
}

func readKeyFile(dbPath string) ([]byte, error) {
	data, err := os.ReadFile(keyFilePath(dbPath))
	if err != nil {
		return nil, err
	}
	return decodeKey(string(data))
}

func writeKeyFile(dbPath string, key []byte) error {
	path := keyFilePath(dbPath)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	if _, err := f.WriteString(base64.StdEncoding.EncodeToString(key) + "\n"); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// resolveDBKey finds or creates the database key. Order: CODEXA_DB_KEY env
// override, OS credential store (zalando/go-keyring: Windows Credential
// Manager, macOS Keychain via /usr/bin/security, Linux Secret Service over
// D-Bus — all without CGO), then a 0600 key file beside the database.
// hasEncrypted guards the dangerous case: encrypted rows exist but no key
// is reachable (e.g. Secret Service down) — generating a fresh key would
// orphan the data, so that is an error instead.
func resolveDBKey(dbPath string, hasEncrypted bool) ([]byte, string, error) {
	if encoded := os.Getenv(dbKeyEnvVar); encoded != "" {
		key, err := decodeKey(encoded)
		if err != nil {
			return nil, "", err
		}
		return key, keySourceEnv, nil
	}
	if dbPath == ":memory:" || strings.HasPrefix(dbPath, "file:") {
		key, err := generateKey()
		return key, keySourceEphemeral, err
	}

	encoded, keyringErr := keyringGet(keyringService, keyringUser)
	if keyringErr == nil {
		key, err := decodeKey(encoded)
		if err != nil {
			return nil, "", fmt.Errorf("stored database key in credential store is invalid: %w", err)
		}
		return key, keySourceKeyring, nil
	}
	// A previous run may have fallen back to the key file.
	if key, err := readKeyFile(dbPath); err == nil {
		return key, keySourceKeyfile, nil
	}
	if hasEncrypted {
		return nil, "", fmt.Errorf("database contains encrypted values but no key was found in the credential store or %s; refusing to generate a new key (set %s to recover)", keyFilePath(dbPath), dbKeyEnvVar)
	}

	key, err := generateKey()
	if err != nil {
		return nil, "", err
	}
	if errors.Is(keyringErr, keyring.ErrNotFound) {
		if err := keyringSet(keyringService, keyringUser, base64.StdEncoding.EncodeToString(key)); err == nil {
			return key, keySourceKeyring, nil
		}
	}
	// Credential store unavailable (headless Linux, locked keychain, ...):
	// fall back to a user-only key file beside the database.
	if err := writeKeyFile(dbPath, key); err != nil {
		// Lost a race with another instance: use the key it wrote.
		if existing, readErr := readKeyFile(dbPath); readErr == nil {
			return existing, keySourceKeyfile, nil
		}
		return nil, "", fmt.Errorf("cannot store database key: %w", err)
	}
	return key, keySourceKeyfile, nil
}

// --- migration ---

// encryptedColumns lists every stored value encrypted at rest. idCol is the
// row identifier used for updates (app_settings is keyed by name).
var encryptedColumns = []struct {
	table string
	idCol string
	cols  []string
}{
	{"scan_history", "id", []string{"result_json"}},
	{"finding_notes", "id", []string{"note"}},
	{"finding_tags", "id", []string{"tag"}},
	{"app_settings", "key", []string{"value"}},
	{"scheduled_scans", "id", []string{"targets", "webhook_url"}},
	{"workspace_branding", "id", []string{"company_name", "auditor_name", "client_name", "logo_base64", "executive_summary_template", "custom_footer", "disclaimer"}},
	{"workspaces", "id", []string{"description"}},
}

func dbHasEncryptedValues(db *sql.DB) bool {
	for _, spec := range encryptedColumns {
		for _, col := range spec.cols {
			var one int
			err := db.QueryRow(fmt.Sprintf(
				`SELECT 1 FROM %s WHERE %s LIKE ? LIMIT 1`, spec.table, col),
				encPrefix+"%").Scan(&one)
			if err == nil {
				return true
			}
		}
	}
	return false
}

// migratePlaintextValues encrypts legacy plaintext rows in one transaction.
// Idempotent: already-encrypted and empty/NULL values are skipped. Any
// failure rolls back, leaving the original data untouched.
func migratePlaintextValues(db *sql.DB, c *fieldCipher) (int, error) {
	migrated := 0
	if c == nil {
		return 0, nil
	}
	tx, err := db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()

	for _, spec := range encryptedColumns {
		rows, err := tx.Query(fmt.Sprintf(
			`SELECT %s, %s FROM %s`, spec.idCol, strings.Join(spec.cols, ", "), spec.table))
		if err != nil {
			return 0, err
		}
		type pending struct {
			id     any
			values []sql.NullString
		}
		var batch []pending
		for rows.Next() {
			var id any
			values := make([]sql.NullString, len(spec.cols))
			dest := make([]any, 0, len(spec.cols)+1)
			dest = append(dest, &id)
			for i := range values {
				dest = append(dest, &values[i])
			}
			if err := rows.Scan(dest...); err != nil {
				rows.Close()
				return 0, err
			}
			batch = append(batch, pending{id: id, values: values})
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return 0, err
		}
		rows.Close()

		for _, row := range batch {
			for i, col := range spec.cols {
				v := row.values[i]
				if !v.Valid || v.String == "" || isEncryptedValue(v.String) {
					continue
				}
				enc, err := c.encrypt(v.String)
				if err != nil {
					return 0, err
				}
				if _, err := tx.Exec(fmt.Sprintf(
					`UPDATE %s SET %s = ? WHERE %s = ?`, spec.table, col, spec.idCol),
					enc, row.id); err != nil {
					return 0, err
				}
				migrated++
			}
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return migrated, nil
}

// openEncryptedHistory opens the history database, resolves the encryption
// key, and migrates any legacy plaintext values before returning.
func openEncryptedHistory(path string) (*sql.DB, *fieldCipher, error) {
	db, err := openHistoryDB(path)
	if err != nil {
		return nil, nil, err
	}
	key, source, err := resolveDBKey(path, dbHasEncryptedValues(db))
	if err != nil {
		db.Close()
		return nil, nil, err
	}
	c, err := newFieldCipher(key, source)
	if err != nil {
		db.Close()
		return nil, nil, err
	}
	migrated, err := migratePlaintextValues(db, c)
	if err != nil {
		db.Close()
		return nil, nil, fmt.Errorf("encrypting existing history values: %w", err)
	}
	if migrated > 0 {
		// Purge plaintext remnants from freed pages; without VACUUM the
		// old row content can linger in the database file.
		if _, err := db.Exec(`VACUUM`); err != nil {
			db.Close()
			return nil, nil, fmt.Errorf("vacuuming history database after encryption migration: %w", err)
		}
	}
	return db, c, nil
}
