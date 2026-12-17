package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func snap(grade string, risk int, ids ...string) auditSnapshot {
	s := auditSnapshot{Grade: grade, RiskScore: risk, HighCritIDs: map[string]string{}, Found: true}
	for _, id := range ids {
		s.HighCritIDs[id] = "high"
	}
	return s
}

func TestEvaluateAlert(t *testing.T) {
	cases := []struct {
		name       string
		prev, curr auditSnapshot
		mode       string
		want       bool
	}{
		{"baseline never alerts", auditSnapshot{}, snap("F", 90, "x"), "worsening", false},
		{"unchanged no spam", snap("B", 30), snap("B", 30), "worsening", false},
		{"grade drop", snap("A", 10), snap("C", 10), "worsening", true},
		{"risk up", snap("B", 30), snap("B", 45), "worsening", true},
		{"improvement worsening mode", snap("C", 50), snap("A", 10), "worsening", false},
		{"improvement any mode", snap("C", 50), snap("A", 10), "any", true},
		{"new high finding", snap("B", 30), snap("B", 30, "tls-expired"), "worsening", true},
		{"same high finding", snap("B", 30, "tls-expired"), snap("B", 30, "tls-expired"), "worsening", false},
		{"off mode", snap("A", 0), snap("F", 100, "x"), "off", false},
	}
	for _, c := range cases {
		if got, _ := evaluateAlert(c.prev, c.curr, c.mode); got != c.want {
			t.Errorf("%s: got %v want %v", c.name, got, c.want)
		}
	}
}

func TestParseAuditSnapshotDoubleEncoded(t *testing.T) {
	inner := `{"grade":"C","riskScore":40,"findings":[{"id":"a","severity":"high"},{"id":"b","severity":"low"}]}`
	raw, _ := json.Marshal(inner)
	s := parseAuditSnapshot(string(raw))
	if !s.Found || s.Grade != "C" || s.RiskScore != 40 || len(s.HighCritIDs) != 1 {
		t.Fatalf("bad snapshot: %+v", s)
	}
}

func TestTelegramPayloadAndMasking(t *testing.T) {
	var gotPath string
	var gotBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &gotBody)
		w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()
	old := telegramAPIBase
	telegramAPIBase = srv.URL
	defer func() { telegramAPIBase = old }()

	if err := sendTelegramMessage("secret-token", "12345", "hello"); err != nil {
		t.Fatal(err)
	}
	if gotPath != "/botsecret-token/sendMessage" || gotBody["chat_id"] != "12345" || gotBody["text"] != "hello" {
		t.Fatalf("bad payload path=%s body=%v", gotPath, gotBody)
	}

	db, err := openScanHistory(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	app := &App{historyDB: db}
	if err := app.SaveAlertSettings("secret-token", "12345", "https://discord.example/hook"); err != nil {
		t.Fatal(err)
	}
	settings := app.GetAlertSettings()
	if !settings.TelegramConfigured || !settings.DiscordConfigured || settings.TelegramChatID != "12345" {
		t.Fatalf("bad settings: %+v", settings)
	}
	encoded, _ := json.Marshal(settings)
	if strings.Contains(string(encoded), "secret-token") || strings.Contains(string(encoded), "discord.example") {
		t.Fatalf("secret leaked to frontend settings: %s", encoded)
	}
	// Empty token keeps existing; "-" clears.
	if err := app.SaveAlertSettings("", "999", ""); err != nil {
		t.Fatal(err)
	}
	if app.getSetting("telegram_bot_token") != "secret-token" {
		t.Fatal("empty token should keep existing")
	}
	if err := app.SaveAlertSettings("-", "999", "-"); err != nil {
		t.Fatal(err)
	}
	if app.GetAlertSettings().TelegramConfigured || app.GetAlertSettings().DiscordConfigured {
		t.Fatal("'-' should clear secrets")
	}
}

func TestDueScheduleIDs(t *testing.T) {
	db, err := openScanHistory(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	app := &App{historyDB: db}
	wsID, err := app.CreateWorkspace("ws", "")
	if err != nil {
		t.Fatal(err)
	}
	id, err := app.CreateScheduledScan(wsID, "daily", []string{"http"}, []string{"https://example.com"}, "0 2 * * *", "", "")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if due := app.dueScheduleIDs(now); len(due) != 0 {
		t.Fatalf("future schedule should not be due: %v", due)
	}
	past := now.Add(-time.Hour).Format(time.RFC3339Nano)
	if _, err := db.Exec(`UPDATE scheduled_scans SET next_run_at = ? WHERE id = ?`, past, id); err != nil {
		t.Fatal(err)
	}
	if due := app.dueScheduleIDs(now); len(due) != 1 || due[0] != id {
		t.Fatalf("past schedule should be due: %v", due)
	}
	if err := app.UpdateScheduledScan(id, "daily", false, []string{"http"}, []string{"https://example.com"}, "0 2 * * *", "", ""); err != nil {
		t.Fatal(err)
	}
	// Update recomputes next_run; force past again, disabled must not be due.
	if _, err := db.Exec(`UPDATE scheduled_scans SET next_run_at = ? WHERE id = ?`, past, id); err != nil {
		t.Fatal(err)
	}
	if due := app.dueScheduleIDs(now); len(due) != 0 {
		t.Fatalf("disabled schedule must not be due: %v", due)
	}
	// Alert mode round-trip.
	if err := app.SetScheduleAlertMode(id, "any"); err != nil {
		t.Fatal(err)
	}
	got, err := app.GetScheduledScan(id)
	if err != nil || got.AlertMode != "any" {
		t.Fatalf("alert mode: %+v %v", got, err)
	}
}
