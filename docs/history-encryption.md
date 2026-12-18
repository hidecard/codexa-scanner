# History Database Encryption

Codexa Scanner encrypts sensitive values in its local SQLite history
database (`history.sqlite`) at rest with **AES-256-GCM**. There is no
passphrase prompt: a random 32-byte key is generated on first run and
stored outside the database.

## What is encrypted

| Table | Encrypted columns |
|---|---|
| `scan_history` | `result_json` (full scan payloads) |
| `finding_notes` / `finding_tags` | analyst `note` / `tag` |
| `app_settings` | all values (Telegram bot token/chat ID, Discord webhook) |
| `scheduled_scans` | `targets`, `webhook_url` |
| `workspace_branding` | company/auditor/client names, logo, templates, footer, disclaimer |
| `workspaces` | `description` |

Metadata needed for queries stays plaintext: scan type, target host/URL,
timestamps, workspace and schedule names/structure, cron expressions.
Stored values use a versioned format: `enc:v1:base64(nonce || ciphertext)`
with a fresh random nonce per value.

## Key storage

Resolution order on startup:

1. **`CODEXA_DB_KEY` environment variable** — base64 for exactly 32 bytes.
   Useful for headless/CLI use and for recovering a database on another
   machine. Generate one with `head -c 32 /dev/urandom | base64`.
2. **OS credential store** via
   [zalando/go-keyring](https://github.com/zalando/go-keyring) (no CGO):
   Windows Credential Manager, macOS Keychain, Linux Secret Service
   (GNOME Keyring/KWallet over D-Bus).
3. **Key file** `history.sqlite.key` beside the database, mode `0600`,
   when no credential store is available (headless Linux, locked
   keychain, …).

The Schedules tab shows whether encryption is on and which key source is
in use. The key itself is never logged or sent to the frontend.

## Migration

Existing plaintext databases are migrated automatically on first launch
with this version: legacy values are encrypted in a single transaction
(rollback on any failure, original data untouched), followed by a
`VACUUM` so plaintext remnants do not linger in freed pages. The database
also runs with `PRAGMA secure_delete = ON`. Migration is idempotent.

**Back up before upgrading** if the history matters to you: copy
`history.sqlite` (and `history.sqlite.key` if present) somewhere safe.

If encrypted values exist but no key can be found, the app refuses to
generate a new key (that would orphan the data) and history stays
unavailable until the key is restored via the credential store, the key
file, or `CODEXA_DB_KEY`.

## Downgrade note

Older versions cannot read encrypted values: history payloads, notes, and
alert credentials will appear empty/garbled there. Downgrading does not
destroy the encrypted data, but anything the old version writes will be
plaintext and re-encrypted on the next upgrade.

## Threat model — honest limits

Encryption protects the database file **without the key**: a stolen
backup, a shared disk image, or a copied `history.sqlite` reveals targets
and timestamps, but not scan payloads, notes, or alert tokens.

It does **not** protect against malware or another process running as
your OS user — that can read the key from the credential store/key file
or read the app's memory. If you use the key-file fallback, anyone who
can copy both files can decrypt; keep backups of the database and key
separate. For stronger protection use full-disk encryption and a locked
screen; a user-passphrase mode is not currently offered.
