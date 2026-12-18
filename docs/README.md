# Codexa Scanner Documentation

- Docs web: https://codexa-scanner.spacetikapp.com/

Codexa Scanner is a bounded, non-exploitative desktop assessment tool. Use it only against systems you own or are explicitly authorized to assess.

## Guides

- [User Guide](user-guide.md) — installation, first run, workflow, and troubleshooting.
- [Port Scanner](port-scanner.md) — bounded TCP scanning, target validation, scope confirmation, and cancellation.
- [Web Audit](web-audit.md) — passive HTTP/HTTPS checks, findings, redirects, and private/lab access.
- [Headless CLI](cli.md) — CI-friendly Web Audit usage, redacted JSON output, and exit codes.
- [Subdomain Discovery](subdomain-discovery.md) — Certificate Transparency results and optional DNS wordlist checks.
- [Path Fuzzer](path-fuzzer.md) — bounded HEAD-only path checks and catch-all filtering.
- [TLS Inspector](tls-inspector.md) — certificate details and legacy TLS probe interpretation.
- [DNS Intelligence](dns-intelligence.md) — DNS records, PTR, and optional RDAP metadata.
- [IP Information](ip-information.md) — source-labeled address classification, PTR, and public-IP RDAP metadata.
- [History and Reports](history-and-reports.md) — local retention, port diffs, and exports.
- [Visual Attack Surface / Asset Tree](engagement-workflows.md#visual-attack-surface--asset-tree) — read-only history visualization, finding navigation, and JSON/SVG/PNG export.
- [Latest Threat & CVE Feed](cve-feed.md) — opt-in CISA KEV/NVD sync, SQLite caching, offline fallback, and scanned-asset matching.
- [Demo Scan: atuthin.com](demo-atuthin-scan.md) — owner-authorized headless CLI demo scan (2026-12-17), Grade C, findings and method notes.
- [Scheduled Re-scans & Alerts](scheduled-rescan.md) — interval re-audits while the app runs, worsening-only Telegram/Discord alerts, CLI `--notify-telegram`.
- [History Database Encryption](history-encryption.md) — AES-256-GCM at rest for scan payloads, notes, and alert credentials; OS credential store / key file / `CODEXA_DB_KEY`.
- [Engagement Workflows](engagement-workflows.md) — workspaces, Nmap/subdomain import, HTTP Inspector, replay, Playbook, command palette, rate controls, and analyst triage.
- [Release & Installer Verification (v1.4.0)](release-verification.md) — CI release workflow, v1.4.0 `.deb`/`.exe`/`.dmg` assets, and clean-machine install/upgrade/uninstall checks.

The feature guides cover the Dashboard, network modules, Web Audit, CVE feed, engagement workflows, reports, privacy, limits, and release verification. Each page documents what the module does, what it does not do, and how to interpret its output.

