package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"sort"
	"strings"
	"time"
)

// Scheduled re-scan runner + alerting (Telegram / Discord / generic webhook).
// Schedules themselves live in scheduled_scans (see workspace.go); this file
// adds the background ticker that actually runs due schedules while the app
// is open, change detection against the previous run, and notifications.
// The app must be running for schedules to fire — there is no OS daemon.

// telegramAPIBase is a var so tests can point at an httptest server.
var telegramAPIBase = "https://api.telegram.org"

var schedulerTick = time.Minute

// Alert modes stored per schedule.
const (
	alertModeWorsening = "worsening" // default: grade drop, risk up, new High/Critical
	alertModeAny       = "any"       // any grade/risk/finding change
	alertModeOff       = "off"
)

func normalizeAlertMode(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case alertModeAny:
		return alertModeAny
	case alertModeOff:
		return alertModeOff
	default:
		return alertModeWorsening
	}
}

// --- app settings (alert credentials) ---

// AlertSettings is what the frontend may see: the bot token and Discord
// webhook URL are never returned after saving, only whether they are set.
type AlertSettings struct {
	TelegramConfigured bool   `json:"telegramConfigured"`
	TelegramChatID     string `json:"telegramChatId"`
	DiscordConfigured  bool   `json:"discordConfigured"`
}

func (a *App) getSetting(key string) string {
	if a == nil || a.historyDB == nil {
		return ""
	}
	var v string
	_ = a.historyDB.QueryRow(`SELECT value FROM app_settings WHERE key = ?`, key).Scan(&v)
	return a.decField(v)
}

func (a *App) setSetting(key, value string) error {
	enc, err := a.encField(value)
	if err != nil {
		return err
	}
	_, err = a.historyDB.Exec(`INSERT INTO app_settings(key, value) VALUES(?, ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value`, key, enc)
	return err
}

// GetAlertSettings returns masked alert configuration (no secrets).
func (a *App) GetAlertSettings() AlertSettings {
	return AlertSettings{
		TelegramConfigured: a.getSetting("telegram_bot_token") != "",
		TelegramChatID:     a.getSetting("telegram_chat_id"),
		DiscordConfigured:  a.getSetting("discord_webhook_url") != "",
	}
}

// SaveAlertSettings stores alert credentials locally. Empty token/webhook
// keeps the existing value (so the UI never needs the secret back); pass
// "-" to clear a field.
func (a *App) SaveAlertSettings(telegramToken, telegramChatID, discordWebhookURL string) error {
	if a == nil || a.historyDB == nil {
		return errors.New("database unavailable")
	}
	save := func(key, value string) error {
		value = strings.TrimSpace(value)
		if value == "" {
			return nil
		}
		if value == "-" {
			value = ""
		}
		return a.setSetting(key, value)
	}
	if err := save("telegram_bot_token", telegramToken); err != nil {
		return err
	}
	if err := a.setSetting("telegram_chat_id", strings.TrimSpace(telegramChatID)); err != nil {
		return err
	}
	return save("discord_webhook_url", discordWebhookURL)
}

// SendTelegramTest sends a test message using the saved credentials.
func (a *App) SendTelegramTest() error {
	token, chatID := a.getSetting("telegram_bot_token"), a.getSetting("telegram_chat_id")
	if token == "" || chatID == "" {
		return errors.New("Telegram bot token and chat ID are not configured")
	}
	return sendTelegramMessage(token, chatID, "Codexa Scanner: Telegram alerts are working.")
}

// SendDiscordTest sends a test message using the saved Discord webhook.
func (a *App) SendDiscordTest() error {
	url := a.getSetting("discord_webhook_url")
	if url == "" {
		return errors.New("Discord webhook URL is not configured")
	}
	return sendDiscordMessage(url, "Codexa Scanner: Discord alerts are working.")
}

func sendTelegramMessage(token, chatID, text string) error {
	payload, _ := json.Marshal(map[string]any{"chat_id": chatID, "text": text})
	url := fmt.Sprintf("%s/bot%s/sendMessage", strings.TrimRight(telegramAPIBase, "/"), token)
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Post(url, "application/json", bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("telegram request failed: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode != http.StatusOK {
		// Body may echo chat id but never the token; keep it short.
		return fmt.Errorf("telegram API returned %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return nil
}

func sendDiscordMessage(webhookURL, text string) error {
	payload, _ := json.Marshal(map[string]any{"content": text})
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Post(webhookURL, "application/json", bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("discord request failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return fmt.Errorf("discord webhook returned %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return nil
}

// --- change detection ---

type auditSnapshot struct {
	Grade       string
	RiskScore   int
	HighCritIDs map[string]string // finding ID -> severity
	Found       bool
}

func gradeRank(grade string) int {
	switch strings.ToUpper(strings.TrimSpace(grade)) {
	case "A+", "A":
		return 6
	case "B":
		return 5
	case "C":
		return 4
	case "D":
		return 3
	case "E":
		return 2
	case "F":
		return 1
	default:
		return 0
	}
}

// evaluateAlert decides whether curr vs prev should notify, with reasons.
// No previous snapshot = baseline run, never alerts.
func evaluateAlert(prev, curr auditSnapshot, mode string) (bool, []string) {
	mode = normalizeAlertMode(mode)
	if mode == alertModeOff || !prev.Found || !curr.Found {
		return false, nil
	}
	var reasons []string
	gradeDropped := gradeRank(curr.Grade) < gradeRank(prev.Grade)
	gradeChanged := curr.Grade != prev.Grade
	riskUp := curr.RiskScore > prev.RiskScore
	riskChanged := curr.RiskScore != prev.RiskScore
	var newHigh []string
	for id, sev := range curr.HighCritIDs {
		if _, ok := prev.HighCritIDs[id]; !ok {
			newHigh = append(newHigh, fmt.Sprintf("%s (%s)", id, sev))
		}
	}
	sort.Strings(newHigh)

	if mode == alertModeWorsening {
		if gradeDropped {
			reasons = append(reasons, fmt.Sprintf("grade dropped %s → %s", prev.Grade, curr.Grade))
		}
		if riskUp {
			reasons = append(reasons, fmt.Sprintf("risk increased %d → %d", prev.RiskScore, curr.RiskScore))
		}
	} else { // any
		if gradeChanged {
			reasons = append(reasons, fmt.Sprintf("grade changed %s → %s", prev.Grade, curr.Grade))
		}
		if riskChanged {
			reasons = append(reasons, fmt.Sprintf("risk changed %d → %d", prev.RiskScore, curr.RiskScore))
		}
	}
	if len(newHigh) > 0 {
		reasons = append(reasons, "new High/Critical findings: "+strings.Join(newHigh, ", "))
	}
	return len(reasons) > 0, reasons
}

// latestAuditSnapshot reads the newest http history entry for a target.
// History rows may hold the result object or a JSON string of it (scheduled
// runs historically double-encoded); handle both.
func (a *App) latestAuditSnapshot(target string) auditSnapshot {
	if a == nil || a.historyDB == nil {
		return auditSnapshot{}
	}
	var raw string
	err := a.historyDB.QueryRow(`SELECT result_json FROM scan_history
		WHERE scan_type = 'http' AND target = ? ORDER BY created_at DESC, id DESC LIMIT 1`,
		redactHistoryTarget(target)).Scan(&raw)
	if err != nil {
		return auditSnapshot{}
	}
	return parseAuditSnapshot(a.decField(raw))
}

func parseAuditSnapshot(raw string) auditSnapshot {
	var obj map[string]any
	if err := json.Unmarshal([]byte(raw), &obj); err != nil {
		var inner string
		if err2 := json.Unmarshal([]byte(raw), &inner); err2 != nil {
			return auditSnapshot{}
		}
		if err := json.Unmarshal([]byte(inner), &obj); err != nil {
			return auditSnapshot{}
		}
	}
	snap := auditSnapshot{
		Grade:       toStringValue(obj["grade"]),
		RiskScore:   toIntValue(obj["riskScore"]),
		HighCritIDs: map[string]string{},
		Found:       true,
	}
	if findings, ok := obj["findings"].([]any); ok {
		for _, f := range findings {
			m, ok := f.(map[string]any)
			if !ok {
				continue
			}
			sev := strings.ToLower(toStringValue(m["severity"]))
			if sev == "high" || sev == "critical" {
				snap.HighCritIDs[toStringValue(m["id"])] = sev
			}
		}
	}
	return snap
}

// notifyScheduleAlert sends the alert text to every configured channel.
// Failures are collected, never fatal to the scan.
func (a *App) notifyScheduleAlert(schedule *ScheduledScan, text string) []string {
	var errs []string
	if token, chatID := a.getSetting("telegram_bot_token"), a.getSetting("telegram_chat_id"); token != "" && chatID != "" {
		if err := sendTelegramMessage(token, chatID, text); err != nil {
			errs = append(errs, err.Error())
		}
	}
	if url := a.getSetting("discord_webhook_url"); url != "" {
		if err := sendDiscordMessage(url, text); err != nil {
			errs = append(errs, err.Error())
		}
	}
	return errs
}

// SetScheduleAlertMode updates a schedule's alert mode.
func (a *App) SetScheduleAlertMode(scheduleID int64, mode string) error {
	if a == nil || a.historyDB == nil || scheduleID <= 0 {
		return errors.New("invalid schedule ID")
	}
	_, err := a.historyDB.Exec(`UPDATE scheduled_scans SET alert_mode = ?, updated_at = ? WHERE id = ?`,
		normalizeAlertMode(mode), time.Now().UTC().Format(time.RFC3339Nano), scheduleID)
	return err
}

// --- background runner ---

func (a *App) startScheduler() {
	if a == nil || a.historyDB == nil {
		return
	}
	a.schedulerStop = make(chan struct{})
	go func() {
		// Run anything already due shortly after startup, then tick.
		a.runDueSchedules(time.Now().UTC())
		ticker := time.NewTicker(schedulerTick)
		defer ticker.Stop()
		for {
			select {
			case <-a.schedulerStop:
				return
			case now := <-ticker.C:
				a.runDueSchedules(now.UTC())
			}
		}
	}()
}

func (a *App) stopScheduler() {
	if a != nil && a.schedulerStop != nil {
		close(a.schedulerStop)
		a.schedulerStop = nil
	}
}

// dueScheduleIDs returns enabled schedules whose next run is due at now.
func (a *App) dueScheduleIDs(now time.Time) []int64 {
	if a == nil || a.historyDB == nil {
		return nil
	}
	rows, err := a.historyDB.Query(`SELECT id, next_run_at FROM scheduled_scans WHERE enabled = 1`)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		var next string
		if err := rows.Scan(&id, &next); err != nil || next == "" {
			continue
		}
		if t, err := time.Parse(time.RFC3339Nano, next); err == nil && !t.After(now) {
			ids = append(ids, id)
		}
	}
	return ids
}

func (a *App) runDueSchedules(now time.Time) {
	if !a.schedulerMu.TryLock() {
		return // a previous tick is still running schedules
	}
	defer a.schedulerMu.Unlock()
	for _, id := range a.dueScheduleIDs(now) {
		if _, err := a.RunScheduledScan(id); err != nil {
			log.Printf("Codexa Scanner: scheduled scan %d failed: %v", id, err)
		}
	}
}
