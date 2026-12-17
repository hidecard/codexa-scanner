package main

import (
	"strings"
	"testing"
	"time"
)

func diffTestApp(t *testing.T) *App {
	t.Helper()
	db, err := openScanHistory(":memory:")
	if err != nil {
		t.Fatalf("open history: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	return &App{historyDB: db}
}

// savePair stores two snapshots and returns their IDs (older, newer).
func savePair(t *testing.T, app *App, scanType, target string, older, newer any) (int64, int64) {
	t.Helper()
	if err := app.saveHistory(scanType, target, older, 0); err != nil {
		t.Fatalf("save older: %v", err)
	}
	time.Sleep(2 * time.Millisecond)
	if err := app.saveHistory(scanType, target, newer, 0); err != nil {
		t.Fatalf("save newer: %v", err)
	}
	entries := app.SearchScanHistory(10, scanType, target)
	if len(entries) < 2 {
		t.Fatalf("expected 2 entries, got %d", len(entries))
	}
	return entries[1].ID, entries[0].ID
}

func diffText(diff SnapshotDiff) string {
	var b strings.Builder
	for _, section := range diff.Sections {
		b.WriteString(section.Title + "\n")
		for _, v := range section.Added {
			b.WriteString("+ " + v + "\n")
		}
		for _, v := range section.Removed {
			b.WriteString("- " + v + "\n")
		}
		for _, c := range section.Changed {
			b.WriteString("~ " + c.Label + ": " + c.From + " -> " + c.To + "\n")
		}
	}
	return b.String()
}

func TestDiffHistoryEntriesPort(t *testing.T) {
	app := diffTestApp(t)
	olderID, newerID := savePair(t, app, "port", "example.com",
		[]PortFinding{{Port: 22, Service: "SSH", Version: "OpenSSH 8.9"}, {Port: 80, Service: "HTTP"}},
		[]PortFinding{{Port: 22, Service: "SSH", Version: "OpenSSH 9.6"}, {Port: 443, Service: "HTTPS"}},
	)
	// Order must not matter.
	diff, err := app.DiffHistoryEntries(newerID, olderID)
	if err != nil {
		t.Fatalf("diff: %v", err)
	}
	if diff.OlderID != olderID || diff.NewerID != newerID {
		t.Fatalf("older/newer swapped: %+v", diff)
	}
	text := diffText(diff)
	for _, want := range []string{"Port opened: 443/HTTPS", "Port closed: 80/HTTP", "OpenSSH 8.9", "OpenSSH 9.6"} {
		if !strings.Contains(text, want) {
			t.Errorf("diff missing %q:\n%s", want, text)
		}
	}
}

func TestDiffHistoryEntriesWeb(t *testing.T) {
	app := diffTestApp(t)
	olderID, newerID := savePair(t, app, "http", "https://example.com",
		map[string]any{"url": "https://example.com", "grade": "C", "riskScore": 55, "statusCode": 200,
			"missing":  []string{"Content-Security-Policy", "X-Frame-Options"},
			"findings": []map[string]any{{"id": "csp-missing"}}},
		map[string]any{"url": "https://example.com", "grade": "B", "riskScore": 30, "statusCode": 200,
			"missing":  []string{"X-Frame-Options", "Referrer-Policy"},
			"findings": []map[string]any{{"id": "cookie-flags"}}},
	)
	diff, err := app.DiffHistoryEntries(olderID, newerID)
	if err != nil {
		t.Fatalf("diff: %v", err)
	}
	text := diffText(diff)
	for _, want := range []string{
		"Header added: Content-Security-Policy",
		"Header removed: Referrer-Policy",
		"New finding: cookie-flags",
		"Resolved finding: csp-missing",
		"Grade: C -> B",
		"Risk score: 55 -> 30",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("diff missing %q:\n%s", want, text)
		}
	}
}

func TestDiffHistoryEntriesDNSAndSubdomain(t *testing.T) {
	app := diffTestApp(t)
	olderID, newerID := savePair(t, app, "dns", "example.com",
		map[string]any{"a": []string{"192.0.2.1"}, "mx": []string{"mail.example.com (pref 10)"}},
		map[string]any{"a": []string{"192.0.2.2"}, "mx": []string{"mail.example.com (pref 10)"}},
	)
	diff, err := app.DiffHistoryEntries(olderID, newerID)
	if err != nil {
		t.Fatalf("dns diff: %v", err)
	}
	text := diffText(diff)
	if !strings.Contains(text, "DNS A records") || !strings.Contains(text, "Record added: 192.0.2.2") || !strings.Contains(text, "Record removed: 192.0.2.1") {
		t.Errorf("unexpected dns diff:\n%s", text)
	}

	olderID, newerID = savePair(t, app, "subdomain", "example.com",
		map[string]any{"names": []string{"www.example.com", "old.example.com"}},
		map[string]any{"names": []string{"www.example.com", "api.example.com"}},
	)
	diff, err = app.DiffHistoryEntries(olderID, newerID)
	if err != nil {
		t.Fatalf("subdomain diff: %v", err)
	}
	text = diffText(diff)
	if !strings.Contains(text, "New subdomain: api.example.com") || !strings.Contains(text, "Subdomain gone: old.example.com") {
		t.Errorf("unexpected subdomain diff:\n%s", text)
	}
}

func TestDiffHistoryEntriesTLS(t *testing.T) {
	app := diffTestApp(t)
	olderID, newerID := savePair(t, app, "tls", "example.com:443",
		map[string]any{"subject": "CN=example.com", "issuer": "CN=Old CA", "notAfter": "2026-01-01T00:00:00Z",
			"daysRemaining": 90, "trusted": true, "tlsVersion": "TLS 1.2", "cipherSuite": "TLS_AES_128_GCM_SHA256"},
		map[string]any{"subject": "CN=example.com", "issuer": "CN=New CA", "notAfter": "2027-01-01T00:00:00Z",
			"daysRemaining": 10, "trusted": true, "tlsVersion": "TLS 1.3", "cipherSuite": "TLS_AES_256_GCM_SHA384"},
	)
	diff, err := app.DiffHistoryEntries(olderID, newerID)
	if err != nil {
		t.Fatalf("diff: %v", err)
	}
	text := diffText(diff)
	for _, want := range []string{"Certificate replaced", "Certificate expiring soon", "TLS version: TLS 1.2 -> TLS 1.3", "Cipher suite"} {
		if !strings.Contains(text, want) {
			t.Errorf("diff missing %q:\n%s", want, text)
		}
	}
}

func TestDiffHistoryEntriesValidation(t *testing.T) {
	app := diffTestApp(t)
	portOlder, portNewer := savePair(t, app, "port", "example.com",
		[]PortFinding{{Port: 22}}, []PortFinding{{Port: 22}})
	dnsOlder, _ := savePair(t, app, "dns", "example.com",
		map[string]any{"a": []string{"192.0.2.1"}}, map[string]any{"a": []string{"192.0.2.1"}})
	otherOlder, _ := savePair(t, app, "port", "other.example",
		[]PortFinding{{Port: 22}}, []PortFinding{{Port: 22}})

	if _, err := app.DiffHistoryEntries(portOlder, portOlder); err == nil {
		t.Error("same entry must be rejected")
	}
	if _, err := app.DiffHistoryEntries(portOlder, dnsOlder); err == nil || !strings.Contains(err.Error(), "scan types must match") {
		t.Errorf("type mismatch must be rejected, got %v", err)
	}
	if _, err := app.DiffHistoryEntries(portOlder, otherOlder); err == nil || !strings.Contains(err.Error(), "different targets") {
		t.Errorf("target mismatch must be rejected, got %v", err)
	}
	if _, err := app.DiffHistoryEntries(portOlder, 999999); err == nil {
		t.Error("missing entry must be rejected")
	}
	// Identical snapshots: explicit no-difference note, no sections.
	diff, err := app.DiffHistoryEntries(portOlder, portNewer)
	if err != nil {
		t.Fatalf("identical diff: %v", err)
	}
	if len(diff.Sections) != 0 || diff.Note == "" {
		t.Errorf("identical snapshots should have note and no sections: %+v", diff)
	}
}

func TestDiffHistoryEntriesWorkspaceMismatch(t *testing.T) {
	app := diffTestApp(t)
	if err := app.saveHistory("port", "example.com", []PortFinding{{Port: 22}}, 0); err != nil {
		t.Fatal(err)
	}
	wsID, err := app.CreateWorkspace("Client A", "")
	if err != nil {
		t.Fatalf("create workspace: %v", err)
	}
	if err := app.saveHistory("port", "example.com", []PortFinding{{Port: 443}}, wsID); err != nil {
		t.Fatal(err)
	}
	entries := app.SearchScanHistory(10, "port", "example.com")
	if len(entries) != 2 {
		t.Fatalf("expected 2 entries, got %d", len(entries))
	}
	if _, err := app.DiffHistoryEntries(entries[0].ID, entries[1].ID); err == nil || !strings.Contains(err.Error(), "different workspaces") {
		t.Errorf("workspace mismatch must be rejected, got %v", err)
	}
}
