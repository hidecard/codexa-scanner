# Scheduled Re-scans & Alerts

Codexa Scanner can re-audit a target on a schedule and send a Telegram or
Discord alert **only when the result worsens** — no spam on unchanged runs.

## How it works

1. Open **Settings → Schedules** (a workspace is required; create one under
   Workspaces first).
2. Create a schedule: name, target URL, interval (hourly / 6-hourly / daily /
   weekly, UTC), and alert mode:
   - **Only when worsening** (default): grade drop, risk-score increase, or a
     new High/Critical finding compared with the previous scheduled run.
   - **Any change**: any grade/risk change or new High/Critical finding.
   - **Off**: run silently, never alert.
3. The first run is a **baseline** and never alerts. Each run is saved to
   History like a manual Web Audit, and the schedule shows last/next run and
   the last grade/risk.
4. **Run now**, enable/disable, and delete are available per schedule.

> **The app must be running.** Schedules fire from a background ticker inside
> Codexa Scanner (checked every minute, plus once at startup for anything
> overdue). There is no OS daemon or cloud service — if the app is closed,
> the run happens at next launch instead.

## Telegram setup

1. Create a bot with [@BotFather](https://t.me/BotFather) and copy its token.
2. Send your bot any message, then get your chat ID (for example via
   `https://api.telegram.org/bot<token>/getUpdates`).
3. In **Settings → Schedules → Telegram alerts**, paste the token and chat
   ID, save, and use **Send Telegram test**.

The bot token and Discord webhook URL are stored only in the local SQLite
database (`app_settings` table, file mode 0600). They are never sent back to
the UI after saving — the form only shows *configured / not configured*,
leaving a field blank keeps the saved value, and entering `-` clears it.
Note the database is not encrypted; anyone with access to your user account
files could read the token, so use a dedicated bot.

Discord works the same way with a channel webhook URL.

## CLI parity

```bash
TELEGRAM_BOT_TOKEN=... TELEGRAM_CHAT_ID=... \
  codexa-scanner audit --url https://example.com --notify-telegram
```

Sends a grade/risk summary per URL after the audit. Exit codes are unchanged
(`--fail-on` still governs); a failed notification is reported on stderr.

## Authorized use

Schedule scans only for systems you own or have explicit permission to
assess. Checks are passive/non-exploitative indicators, not proof of
exploitability.
