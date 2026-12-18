package main

import (
	"bytes"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/zalando/go-keyring"
)

// stubKeyring replaces the OS credential store with an in-memory map.
func stubKeyring(t *testing.T) map[string]string {
	t.Helper()
	store := map[string]string{}
	oldGet, oldSet := keyringGet, keyringSet
	keyringGet = func(service, user string) (string, error) {
		v, ok := store[service+"/"+user]
		if !ok {
			return "", keyring.ErrNotFound
		}
		return v, nil
	}
	keyringSet = func(service, user, password string) error {
		store[service+"/"+user] = password
		return nil
	}
	t.Cleanup(func() { keyringGet, keyringSet = oldGet, oldSet })
	return store
}

func TestFieldCipherRoundtripAndLegacy(t *testing.T) {
	key := bytes.Repeat([]byte{7}, 32)
	c, err := newFieldCipher(key, keySourceKeyfile)
	if err != nil {
		t.Fatal(err)
	}
	enc, err := c.encrypt("secret payload")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(enc, encPrefix) || strings.Contains(enc, "secret") {
		t.Fatalf("bad ciphertext form: %q", enc)
	}
	dec, err := c.decrypt(enc)
	if err != nil || dec != "secret payload" {
		t.Fatalf("roundtrip: %q %v", dec, err)
	}
	// Empty stays empty; legacy plaintext passes through.
	if v, _ := c.encrypt(""); v != "" {
		t.Fatalf("empty encrypted to %q", v)
	}
	if v, err := c.decrypt("legacy plain"); err != nil || v != "legacy plain" {
		t.Fatalf("legacy: %q %v", v, err)
	}
	// Same plaintext encrypts differently (random nonce).
	enc2, _ := c.encrypt("secret payload")
	if enc == enc2 {
		t.Fatal("nonce reuse: identical ciphertexts")
	}
}

func TestFieldCipherWrongKeyNoLeak(t *testing.T) {
	c1, _ := newFieldCipher(bytes.Repeat([]byte{1}, 32), keySourceEnv)
	c2, _ := newFieldCipher(bytes.Repeat([]byte{2}, 32), keySourceEnv)
	enc, _ := c1.encrypt("top secret marker")
	dec, err := c2.decrypt(enc)
	if err == nil {
		t.Fatal("wrong key decrypted successfully")
	}
	if dec != "" || strings.Contains(err.Error(), "top secret") {
		t.Fatalf("leak on wrong key: dec=%q err=%v", dec, err)
	}
}

func TestEncryptedHistoryMigrationAndAtRest(t *testing.T) {
	stubKeyring(t)
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "history.sqlite")

	// Seed a legacy plaintext database.
	legacy, err := openHistoryDB(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer legacy.Close() // explicit Close below; double-close is a no-op error
	legacyApp := &App{historyDB: legacy}
	if err := legacyApp.saveHistory("http", "example.test", map[string]any{
		"grade": "C", "marker": "PLAINTEXT-MARKER-123",
	}, 0); err != nil {
		t.Fatal(err)
	}
	if err := legacyApp.SaveAlertSettings("123456:TELEGRAM-TOKEN-MARKER", "42", "https://discord.example/webhook-MARKER"); err != nil {
		t.Fatal(err)
	}
	wsID, err := legacyApp.CreateWorkspace("engagement", "client description MARKER")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := legacyApp.CreateScheduledScan(wsID, "nightly", []string{"http"},
		[]string{"https://target-MARKER.example"}, "0 2 * * *", "https://hooks.example/MARKER", "slack"); err != nil {
		t.Fatal(err)
	}
	legacy.Close()

	// Reopen encrypted: migration encrypts legacy rows, reads decrypt.
	db, cipher, err := openEncryptedHistory(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if cipher.source != keySourceKeyring {
		t.Fatalf("key source = %q, want keyring", cipher.source)
	}
	app := &App{historyDB: db, cipher: cipher}
	entries := app.GetScanHistory(10)
	if len(entries) != 1 || !strings.Contains(entries[0].Result, "PLAINTEXT-MARKER-123") {
		t.Fatalf("history after migration: %+v", entries)
	}
	if got := app.getSetting("telegram_bot_token"); got != "123456:TELEGRAM-TOKEN-MARKER" {
		t.Fatalf("token after migration: %q", got)
	}
	schedules := app.ListScheduledScans(wsID)
	if len(schedules) != 1 || len(schedules[0].Targets) != 1 ||
		schedules[0].Targets[0] != "https://target-MARKER.example" ||
		schedules[0].WebhookURL != "https://hooks.example/MARKER" {
		t.Fatalf("schedule after migration: %+v", schedules)
	}
	// New writes are encrypted too.
	if err := app.SetFindingNote(entries[0].ID, "hsts-missing", "analyst note MARKER"); err != nil {
		t.Fatal(err)
	}
	notes := app.GetFindingNotes(entries[0].ID)
	if len(notes) != 1 || notes[0].Note != "analyst note MARKER" {
		t.Fatalf("notes: %+v", notes)
	}
	db.Close()

	// Raw database bytes must not contain any marker.
	raw, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, marker := range []string{
		"PLAINTEXT-MARKER-123", "TELEGRAM-TOKEN-MARKER", "webhook-MARKER",
		"description MARKER", "target-MARKER", "hooks.example/MARKER", "note MARKER",
	} {
		if bytes.Contains(raw, []byte(marker)) {
			t.Fatalf("marker %q found in raw DB bytes", marker)
		}
	}

	// Idempotent: reopening again keeps data readable, no double-encryption.
	db2, cipher2, err := openEncryptedHistory(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db2.Close()
	app2 := &App{historyDB: db2, cipher: cipher2}
	if got := app2.getSetting("telegram_bot_token"); got != "123456:TELEGRAM-TOKEN-MARKER" {
		t.Fatalf("token after second open: %q", got)
	}
	if entries := app2.GetScanHistory(10); len(entries) != 1 ||
		!strings.Contains(entries[0].Result, "PLAINTEXT-MARKER-123") {
		t.Fatalf("history after second open: %+v", entries)
	}
	if st := app2.GetEncryptionStatus(); !st.Enabled || st.KeySource != keySourceKeyring {
		t.Fatalf("status: %+v", st)
	}
}

func TestKeyfileFallbackWhenKeyringUnavailable(t *testing.T) {
	oldGet, oldSet := keyringGet, keyringSet
	keyringGet = func(string, string) (string, error) { return "", errors.New("no secret service") }
	keyringSet = func(string, string, string) error { return errors.New("no secret service") }
	t.Cleanup(func() { keyringGet, keyringSet = oldGet, oldSet })

	dir := t.TempDir()
	dbPath := filepath.Join(dir, "history.sqlite")
	db, cipher, err := openEncryptedHistory(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if cipher.source != keySourceKeyfile {
		t.Fatalf("source = %q, want keyfile", cipher.source)
	}
	info, err := os.Stat(keyFilePath(dbPath))
	if err != nil {
		t.Fatal(err)
	}
	// Unix permission bits are not exposed on Windows (key file inherits
	// directory ACLs there); existence above is the portable assertion.
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0600 {
		t.Fatalf("key file mode = %v, want 0600", info.Mode().Perm())
	}
	app := &App{historyDB: db, cipher: cipher}
	if err := app.setSetting("telegram_bot_token", "tok"); err != nil {
		t.Fatal(err)
	}
	db.Close()

	// Reopen reads the same key file.
	db2, cipher2, err := openEncryptedHistory(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db2.Close()
	app2 := &App{historyDB: db2, cipher: cipher2}
	if got := app2.getSetting("telegram_bot_token"); got != "tok" {
		t.Fatalf("token via keyfile reopen: %q", got)
	}
}

func TestEnvKeyOverrideAndMissingKeyRefusal(t *testing.T) {
	stubKeyring(t)
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "history.sqlite")
	envKey := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{9}, 32))
	t.Setenv(dbKeyEnvVar, envKey)

	db, cipher, err := openEncryptedHistory(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if cipher.source != keySourceEnv {
		t.Fatalf("source = %q, want env", cipher.source)
	}
	app := &App{historyDB: db, cipher: cipher}
	if err := app.setSetting("telegram_bot_token", "env-token"); err != nil {
		t.Fatal(err)
	}
	db.Close()

	// Without the env key (and empty keyring/keyfile), opening must refuse
	// rather than generate a fresh key and orphan the encrypted data.
	t.Setenv(dbKeyEnvVar, "")
	if _, _, err := openEncryptedHistory(dbPath); err == nil {
		t.Fatal("expected refusal when encrypted data exists but key is missing")
	}

	// Wrong env key: opens (key supplied) but values do not decrypt/leak.
	t.Setenv(dbKeyEnvVar, base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{3}, 32)))
	db3, cipher3, err := openEncryptedHistory(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db3.Close()
	app3 := &App{historyDB: db3, cipher: cipher3}
	if got := app3.getSetting("telegram_bot_token"); got != "" {
		t.Fatalf("wrong key leaked token: %q", got)
	}
}

func TestInvalidEnvKeyRejected(t *testing.T) {
	t.Setenv(dbKeyEnvVar, "not-base64!!")
	if _, _, err := resolveDBKey(filepath.Join(t.TempDir(), "h.sqlite"), false); err == nil {
		t.Fatal("expected invalid env key error")
	}
}
