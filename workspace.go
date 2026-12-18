package main

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ==========================================
// 16. WORKSPACE PERSISTENCE & ANALYST TRIAGE
// ==========================================

// Workspace represents an engagement workspace for organizing scan data.
type Workspace struct {
	ID          int64     `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	CreatedAt   time.Time `json:"createdAt"`
}

// WorkspaceBranding represents custom report branding for a workspace.
type WorkspaceBranding struct {
	ID                   int64     `json:"id"`
	WorkspaceID          int64     `json:"workspaceId"`
	CompanyName          string    `json:"companyName"`
	AuditorName          string    `json:"auditorName"`
	ClientName           string    `json:"clientName"`
	LogoBase64           string    `json:"logoBase64,omitempty"`
	LogoMimeType         string    `json:"logoMimeType,omitempty"`
	ExecutiveSummaryTmpl string    `json:"executiveSummaryTemplate"`
	CustomFooter         string    `json:"customFooter"`
	Disclaimer           string    `json:"disclaimer"`
	Version              int       `json:"version"`
	UpdatedAt            time.Time `json:"updatedAt"`
	CreatedAt            time.Time `json:"createdAt"`
}

// ScheduledScan represents a scheduled re-scan configuration.
type ScheduledScan struct {
	ID           int64      `json:"id"`
	WorkspaceID  int64      `json:"workspaceId"`
	Name         string     `json:"name"`
	Enabled      bool       `json:"enabled"`
	ScanTypes    []string   `json:"scanTypes"` // ["port", "http", "dns", "subdomain", "tls"]
	Targets      []string   `json:"targets"`
	ScheduleCron string     `json:"scheduleCron"` // cron expression
	WebhookURL   string     `json:"webhookUrl,omitempty"`
	WebhookType  string     `json:"webhookType,omitempty"` // "slack", "discord", "email"
	AlertMode    string     `json:"alertMode"`             // "worsening" (default), "any", "off"
	LastGrade    string     `json:"lastGrade,omitempty"`
	LastRisk     *int       `json:"lastRisk,omitempty"`
	LastRunAt    *time.Time `json:"lastRunAt,omitempty"`
	NextRunAt    *time.Time `json:"nextRunAt,omitempty"`
	CreatedAt    time.Time  `json:"createdAt"`
	UpdatedAt    time.Time  `json:"updatedAt"`
}

// FindingTag represents a triage tag for a specific finding in a history entry.
type FindingTag struct {
	ID        int64     `json:"id"`
	HistoryID int64     `json:"historyId"`
	FindingID string    `json:"findingId"`
	Tag       string    `json:"tag"`
	CreatedAt time.Time `json:"createdAt"`
}

// FindingNote represents an analyst note for a specific finding in a history entry.
type FindingNote struct {
	ID        int64     `json:"id"`
	HistoryID int64     `json:"historyId"`
	FindingID string    `json:"findingId"`
	Note      string    `json:"note"`
	CreatedAt time.Time `json:"createdAt"`
	UpdatedAt time.Time `json:"updatedAt"`
}

// CreateWorkspace creates a new engagement workspace.
func (a *App) CreateWorkspace(name, description string) (int64, error) {
	if a == nil || a.historyDB == nil {
		return 0, errors.New("database unavailable")
	}
	name = strings.TrimSpace(name)
	if name == "" {
		return 0, errors.New("workspace name is required")
	}
	description = strings.TrimSpace(description)
	encDescription, err := a.encField(description)
	if err != nil {
		return 0, err
	}
	result, err := a.historyDB.Exec(`INSERT INTO workspaces(name, description, created_at)
		VALUES (?, ?, ?)`, name, encDescription, time.Now().UTC().Format(time.RFC3339Nano))
	if err != nil {
		return 0, err
	}
	return result.LastInsertId()
}

// ListWorkspaces returns all engagement workspaces.
func (a *App) ListWorkspaces() []Workspace {
	if a == nil || a.historyDB == nil {
		return []Workspace{}
	}
	rows, err := a.historyDB.Query(`SELECT id, name, description, created_at FROM workspaces ORDER BY created_at DESC`)
	if err != nil {
		return []Workspace{}
	}
	defer rows.Close()
	var workspaces []Workspace
	for rows.Next() {
		var w Workspace
		var created string
		if err := rows.Scan(&w.ID, &w.Name, &w.Description, &created); err != nil {
			continue
		}
		w.Description = a.decField(w.Description)
		w.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
		workspaces = append(workspaces, w)
	}
	return workspaces
}

// DeleteWorkspace deletes a workspace by ID. Sets workspace_id to NULL in scan_history.
func (a *App) DeleteWorkspace(id int64) error {
	if a == nil || a.historyDB == nil || id <= 0 {
		return errors.New("invalid workspace ID")
	}
	_, err := a.historyDB.Exec(`DELETE FROM workspaces WHERE id = ?`, id)
	return err
}

// GetWorkspaceScans returns scan history entries for a specific workspace.
func (a *App) GetWorkspaceScans(workspaceID int64, limit int) []HistoryEntry {
	if a == nil || a.historyDB == nil || workspaceID <= 0 || limit <= 0 {
		return []HistoryEntry{}
	}
	if limit > 200 {
		limit = 200
	}
	rows, err := a.historyDB.Query(`SELECT id, scan_type, target, result_json, created_at FROM scan_history
		WHERE workspace_id = ? ORDER BY created_at DESC, id DESC LIMIT ?`, workspaceID, limit)
	if err != nil {
		return []HistoryEntry{}
	}
	defer rows.Close()
	var entries []HistoryEntry
	for rows.Next() {
		var entry HistoryEntry
		var raw, created string
		if err := rows.Scan(&entry.ID, &entry.ScanType, &entry.Target, &raw, &created); err != nil {
			continue
		}
		entry.Result = a.decField(raw)
		entry.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
		entries = append(entries, entry)
	}
	return entries
}

// SetFindingTag sets or updates a triage tag for a finding in a history entry.
// Valid tags: "verified", "false_positive", "needs_review", "accepted_risk"
func (a *App) SetFindingTag(historyID int64, findingID, tag string) error {
	if a == nil || a.historyDB == nil || historyID <= 0 || findingID == "" || tag == "" {
		return errors.New("invalid parameters")
	}
	validTags := map[string]bool{"verified": true, "false_positive": true, "needs_review": true, "accepted_risk": true}
	if !validTags[tag] {
		return fmt.Errorf("invalid tag: %s (must be one of: verified, false_positive, needs_review, accepted_risk)", tag)
	}
	encTag, err := a.encField(tag)
	if err != nil {
		return err
	}
	_, err = a.historyDB.Exec(`INSERT INTO finding_tags(history_id, finding_id, tag, created_at)
		VALUES (?, ?, ?, ?)
		ON CONFLICT(history_id, finding_id) DO UPDATE SET tag = excluded.tag`, historyID, findingID, encTag, time.Now().UTC().Format(time.RFC3339Nano))
	return err
}

// GetFindingTags returns all triage tags for a history entry.
func (a *App) GetFindingTags(historyID int64) []FindingTag {
	if a == nil || a.historyDB == nil || historyID <= 0 {
		return []FindingTag{}
	}
	rows, err := a.historyDB.Query(`SELECT id, history_id, finding_id, tag, created_at FROM finding_tags WHERE history_id = ?`, historyID)
	if err != nil {
		return []FindingTag{}
	}
	defer rows.Close()
	var tags []FindingTag
	for rows.Next() {
		var t FindingTag
		var created string
		if err := rows.Scan(&t.ID, &t.HistoryID, &t.FindingID, &t.Tag, &created); err != nil {
			continue
		}
		t.Tag = a.decField(t.Tag)
		t.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
		tags = append(tags, t)
	}
	return tags
}

// DeleteFindingTag removes a triage tag for a finding.
func (a *App) DeleteFindingTag(historyID int64, findingID string) error {
	if a == nil || a.historyDB == nil || historyID <= 0 || findingID == "" {
		return errors.New("invalid parameters")
	}
	_, err := a.historyDB.Exec(`DELETE FROM finding_tags WHERE history_id = ? AND finding_id = ?`, historyID, findingID)
	return err
}

// SetFindingNote sets or updates an analyst note for a finding in a history entry.
func (a *App) SetFindingNote(historyID int64, findingID, note string) error {
	if a == nil || a.historyDB == nil || historyID <= 0 || findingID == "" {
		return errors.New("invalid parameters")
	}
	note = strings.TrimSpace(note)
	if note == "" {
		return a.DeleteFindingNote(historyID, findingID)
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	encNote, err := a.encField(note)
	if err != nil {
		return err
	}
	_, err = a.historyDB.Exec(`INSERT INTO finding_notes(history_id, finding_id, note, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(history_id, finding_id) DO UPDATE SET note = excluded.note, updated_at = excluded.updated_at`, historyID, findingID, encNote, now, now)
	return err
}

// GetFindingNotes returns all analyst notes for a history entry.
func (a *App) GetFindingNotes(historyID int64) []FindingNote {
	if a == nil || a.historyDB == nil || historyID <= 0 {
		return []FindingNote{}
	}
	rows, err := a.historyDB.Query(`SELECT id, history_id, finding_id, note, created_at, updated_at FROM finding_notes WHERE history_id = ?`, historyID)
	if err != nil {
		return []FindingNote{}
	}
	defer rows.Close()
	var notes []FindingNote
	for rows.Next() {
		var n FindingNote
		var created, updated string
		if err := rows.Scan(&n.ID, &n.HistoryID, &n.FindingID, &n.Note, &created, &updated); err != nil {
			continue
		}
		n.Note = a.decField(n.Note)
		n.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
		n.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updated)
		notes = append(notes, n)
	}
	return notes
}

// DeleteFindingNote removes an analyst note for a finding.
func (a *App) DeleteFindingNote(historyID int64, findingID string) error {
	if a == nil || a.historyDB == nil || historyID <= 0 || findingID == "" {
		return errors.New("invalid parameters")
	}
	_, err := a.historyDB.Exec(`DELETE FROM finding_notes WHERE history_id = ? AND finding_id = ?`, historyID, findingID)
	return err
}

// UpdateHistoryWorkspace assigns a history entry to a workspace (or removes assignment with 0).
func (a *App) UpdateHistoryWorkspace(historyID int64, workspaceID int64) error {
	if a == nil || a.historyDB == nil || historyID <= 0 {
		return errors.New("invalid parameters")
	}
	var wsID any
	if workspaceID > 0 {
		wsID = workspaceID
	}
	_, err := a.historyDB.Exec(`UPDATE scan_history SET workspace_id = ? WHERE id = ?`, wsID, historyID)
	return err
}

// GetWorkspaceBranding returns the custom report branding for a workspace.
func (a *App) GetWorkspaceBranding(workspaceID int64) (*WorkspaceBranding, error) {
	if a == nil || a.historyDB == nil || workspaceID <= 0 {
		return nil, errors.New("invalid workspace ID")
	}
	var b WorkspaceBranding
	var created, updated string
	err := a.historyDB.QueryRow(`SELECT id, workspace_id, company_name, auditor_name, client_name, logo_base64, logo_mime_type,
		executive_summary_template, custom_footer, disclaimer, version, updated_at, created_at
		FROM workspace_branding WHERE workspace_id = ?`, workspaceID).
		Scan(&b.ID, &b.WorkspaceID, &b.CompanyName, &b.AuditorName, &b.ClientName,
			&b.LogoBase64, &b.LogoMimeType, &b.ExecutiveSummaryTmpl, &b.CustomFooter, &b.Disclaimer,
			&b.Version, &updated, &created)
	if err == sql.ErrNoRows {
		// Return empty branding (defaults)
		return &WorkspaceBranding{WorkspaceID: workspaceID, Version: 1}, nil
	}
	if err != nil {
		return nil, err
	}
	b.CompanyName = a.decField(b.CompanyName)
	b.AuditorName = a.decField(b.AuditorName)
	b.ClientName = a.decField(b.ClientName)
	b.LogoBase64 = a.decField(b.LogoBase64)
	b.ExecutiveSummaryTmpl = a.decField(b.ExecutiveSummaryTmpl)
	b.CustomFooter = a.decField(b.CustomFooter)
	b.Disclaimer = a.decField(b.Disclaimer)
	b.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updated)
	b.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
	return &b, nil
}

// SetWorkspaceBranding creates or updates custom report branding for a workspace.
func (a *App) SetWorkspaceBranding(workspaceID int64, companyName, auditorName, clientName, logoBase64, logoMimeType, executiveSummaryTemplate, customFooter, disclaimer string) error {
	if a == nil || a.historyDB == nil || workspaceID <= 0 {
		return errors.New("invalid workspace ID")
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	for _, field := range []*string{&companyName, &auditorName, &clientName, &logoBase64, &executiveSummaryTemplate, &customFooter, &disclaimer} {
		enc, err := a.encField(*field)
		if err != nil {
			return err
		}
		*field = enc
	}

	// Check if branding exists
	var exists bool
	err := a.historyDB.QueryRow(`SELECT 1 FROM workspace_branding WHERE workspace_id = ?`, workspaceID).Scan(&exists)
	if err == sql.ErrNoRows {
		// Insert new
		_, err = a.historyDB.Exec(`INSERT INTO workspace_branding(workspace_id, company_name, auditor_name, client_name, logo_base64, logo_mime_type,
			executive_summary_template, custom_footer, disclaimer, version, updated_at, created_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)`,
			workspaceID, companyName, auditorName, clientName, logoBase64, logoMimeType,
			executiveSummaryTemplate, customFooter, disclaimer, now, now)
		return err
	}
	if err != nil {
		return err
	}
	// Update existing with version increment
	_, err = a.historyDB.Exec(`UPDATE workspace_branding SET
		company_name = ?, auditor_name = ?, client_name = ?, logo_base64 = ?, logo_mime_type = ?,
		executive_summary_template = ?, custom_footer = ?, disclaimer = ?, version = version + 1, updated_at = ?
		WHERE workspace_id = ?`,
		companyName, auditorName, clientName, logoBase64, logoMimeType,
		executiveSummaryTemplate, customFooter, disclaimer, now, workspaceID)
	return err
}

// CreateScheduledScan creates a new scheduled scan configuration.
func (a *App) CreateScheduledScan(workspaceID int64, name string, scanTypes, targets []string, scheduleCron, webhookURL, webhookType string) (int64, error) {
	if a == nil || a.historyDB == nil || workspaceID <= 0 {
		return 0, errors.New("invalid workspace ID")
	}
	name = strings.TrimSpace(name)
	if name == "" {
		return 0, errors.New("schedule name is required")
	}
	if len(scanTypes) == 0 {
		return 0, errors.New("at least one scan type required")
	}
	if len(targets) == 0 {
		return 0, errors.New("at least one target required")
	}
	if strings.TrimSpace(scheduleCron) == "" {
		return 0, errors.New("cron schedule is required")
	}
	// Validate cron expression (basic check - 5 fields)
	cronFields := strings.Fields(scheduleCron)
	if len(cronFields) != 5 {
		return 0, errors.New("invalid cron expression (expected 5 fields)")
	}
	scanTypesJSON, _ := json.Marshal(scanTypes)
	targetsJSON, _ := json.Marshal(targets)
	encTargets, err := a.encField(string(targetsJSON))
	if err != nil {
		return 0, err
	}
	encWebhook, err := a.encField(webhookURL)
	if err != nil {
		return 0, err
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	nextRun := computeNextCronRun(scheduleCron, now)
	result, err := a.historyDB.Exec(`INSERT INTO scheduled_scans(workspace_id, name, enabled, scan_types, targets, schedule_cron, webhook_url, webhook_type, next_run_at, created_at, updated_at)
		VALUES (?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?)`,
		workspaceID, name, string(scanTypesJSON), encTargets, scheduleCron, encWebhook, webhookType, nextRun, now, now)
	if err != nil {
		return 0, err
	}
	return result.LastInsertId()
}

// ListScheduledScans returns all scheduled scans for a workspace.
func (a *App) ListScheduledScans(workspaceID int64) []ScheduledScan {
	if a == nil || a.historyDB == nil || workspaceID <= 0 {
		return []ScheduledScan{}
	}
	rows, err := a.historyDB.Query(`SELECT id, workspace_id, name, enabled, scan_types, targets, schedule_cron, COALESCE(webhook_url,''), COALESCE(webhook_type,''), COALESCE(alert_mode,'worsening'), COALESCE(last_grade,''), last_risk, COALESCE(last_run_at,''), COALESCE(next_run_at,''), created_at, updated_at
		FROM scheduled_scans WHERE workspace_id = ? ORDER BY created_at DESC`, workspaceID)
	if err != nil {
		return []ScheduledScan{}
	}
	defer rows.Close()
	var scans []ScheduledScan
	for rows.Next() {
		var s ScheduledScan
		var scanTypesJSON, targetsJSON, lastRun, nextRun, created, updated string
		if err := rows.Scan(&s.ID, &s.WorkspaceID, &s.Name, &s.Enabled, &scanTypesJSON, &targetsJSON, &s.ScheduleCron, &s.WebhookURL, &s.WebhookType, &s.AlertMode, &s.LastGrade, &s.LastRisk, &lastRun, &nextRun, &created, &updated); err != nil {
			continue
		}
		s.WebhookURL = a.decField(s.WebhookURL)
		json.Unmarshal([]byte(scanTypesJSON), &s.ScanTypes)
		json.Unmarshal([]byte(a.decField(targetsJSON)), &s.Targets)
		if lastRun != "" {
			if t, err := time.Parse(time.RFC3339Nano, lastRun); err == nil {
				s.LastRunAt = &t
			}
		}
		if nextRun != "" {
			if t, err := time.Parse(time.RFC3339Nano, nextRun); err == nil {
				s.NextRunAt = &t
			}
		}
		s.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
		s.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updated)
		scans = append(scans, s)
	}
	return scans
}

// GetScheduledScan returns a specific scheduled scan by ID.
func (a *App) GetScheduledScan(scheduleID int64) (*ScheduledScan, error) {
	if a == nil || a.historyDB == nil || scheduleID <= 0 {
		return nil, errors.New("invalid schedule ID")
	}
	var s ScheduledScan
	var scanTypesJSON, targetsJSON, lastRun, nextRun, created, updated string
	err := a.historyDB.QueryRow(`SELECT id, workspace_id, name, enabled, scan_types, targets, schedule_cron, COALESCE(webhook_url,''), COALESCE(webhook_type,''), COALESCE(alert_mode,'worsening'), COALESCE(last_grade,''), last_risk, COALESCE(last_run_at,''), COALESCE(next_run_at,''), created_at, updated_at
		FROM scheduled_scans WHERE id = ?`, scheduleID).
		Scan(&s.ID, &s.WorkspaceID, &s.Name, &s.Enabled, &scanTypesJSON, &targetsJSON, &s.ScheduleCron, &s.WebhookURL, &s.WebhookType, &s.AlertMode, &s.LastGrade, &s.LastRisk, &lastRun, &nextRun, &created, &updated)
	if err == sql.ErrNoRows {
		return nil, errors.New("schedule not found")
	}
	if err != nil {
		return nil, err
	}
	s.WebhookURL = a.decField(s.WebhookURL)
	json.Unmarshal([]byte(scanTypesJSON), &s.ScanTypes)
	json.Unmarshal([]byte(a.decField(targetsJSON)), &s.Targets)
	if lastRun != "" {
		if t, err := time.Parse(time.RFC3339Nano, lastRun); err == nil {
			s.LastRunAt = &t
		}
	}
	if nextRun != "" {
		if t, err := time.Parse(time.RFC3339Nano, nextRun); err == nil {
			s.NextRunAt = &t
		}
	}
	s.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
	s.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updated)
	return &s, nil
}

// UpdateScheduledScan updates a scheduled scan configuration.
func (a *App) UpdateScheduledScan(scheduleID int64, name string, enabled bool, scanTypes, targets []string, scheduleCron, webhookURL, webhookType string) error {
	if a == nil || a.historyDB == nil || scheduleID <= 0 {
		return errors.New("invalid schedule ID")
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	nextRun := computeNextCronRun(scheduleCron, now)
	scanTypesJSON, _ := json.Marshal(scanTypes)
	targetsJSON, _ := json.Marshal(targets)
	encTargets, err := a.encField(string(targetsJSON))
	if err != nil {
		return err
	}
	encWebhook, err := a.encField(webhookURL)
	if err != nil {
		return err
	}
	enabledInt := 0
	if enabled {
		enabledInt = 1
	}
	_, err = a.historyDB.Exec(`UPDATE scheduled_scans SET
		name = ?, enabled = ?, scan_types = ?, targets = ?, schedule_cron = ?, webhook_url = ?, webhook_type = ?, next_run_at = ?, updated_at = ?
		WHERE id = ?`,
		name, enabledInt, string(scanTypesJSON), encTargets, scheduleCron, encWebhook, webhookType, nextRun, now, scheduleID)
	return err
}

// DeleteScheduledScan deletes a scheduled scan.
func (a *App) DeleteScheduledScan(scheduleID int64) error {
	if a == nil || a.historyDB == nil || scheduleID <= 0 {
		return errors.New("invalid schedule ID")
	}
	_, err := a.historyDB.Exec(`DELETE FROM scheduled_scans WHERE id = ?`, scheduleID)
	return err
}

// ComputeNextCronRun computes the next run time for a cron expression.
// This is a simplified implementation for common cron patterns.
func computeNextCronRun(cronExpr, fromTimeStr string) string {
	fromTime, _ := time.Parse(time.RFC3339Nano, fromTimeStr)
	if fromTime.IsZero() {
		fromTime = time.Now().UTC()
	}

	fields := strings.Fields(cronExpr)
	if len(fields) != 5 {
		return fromTime.Add(24 * time.Hour).Format(time.RFC3339Nano) // fallback daily
	}

	minuteSpec, hourSpec, daySpec, monthSpec, dowSpec := fields[0], fields[1], fields[2], fields[3], fields[4]

	// Find next matching minute
	for i := 0; i < 10080; i++ { // search up to 7 days (10080 minutes)
		candidate := fromTime.Add(time.Duration(i+1) * time.Minute)
		if matchesCronField(candidate.Minute(), minuteSpec) &&
			matchesCronField(candidate.Hour(), hourSpec) &&
			matchesCronField(candidate.Day(), daySpec) &&
			matchesCronField(int(candidate.Month()), monthSpec) &&
			matchesCronField(int(candidate.Weekday()), dowSpec) {
			return candidate.Format(time.RFC3339Nano)
		}
	}
	return fromTime.Add(24 * time.Hour).Format(time.RFC3339Nano) // fallback
}

func matchesCronField(value int, spec string) bool {
	if spec == "*" {
		return true
	}
	// Handle comma-separated values
	for _, part := range strings.Split(spec, ",") {
		if strings.Contains(part, "/") {
			// Step values like */5
			stepParts := strings.Split(part, "/")
			if len(stepParts) == 2 {
				base := stepParts[0]
				step, _ := strconv.Atoi(stepParts[1])
				if base == "*" {
					return value%step == 0
				}
				if val, err := strconv.Atoi(base); err == nil {
					return value >= val && (value-val)%step == 0
				}
			}
		} else if strings.Contains(part, "-") {
			// Range like 1-5
			rangeParts := strings.Split(part, "-")
			if len(rangeParts) == 2 {
				start, _ := strconv.Atoi(rangeParts[0])
				end, _ := strconv.Atoi(rangeParts[1])
				return value >= start && value <= end
			}
		} else {
			// Single value
			if val, err := strconv.Atoi(part); err == nil && value == val {
				return true
			}
		}
	}
	return false
}

// RunScheduledScan executes a scheduled scan immediately (for testing or manual trigger).
func (a *App) RunScheduledScan(scheduleID int64) (*ScheduledScanResult, error) {
	if a == nil || a.historyDB == nil || scheduleID <= 0 {
		return nil, errors.New("invalid schedule ID")
	}
	schedule, err := a.GetScheduledScan(scheduleID)
	if err != nil {
		return nil, err
	}
	if !schedule.Enabled {
		return nil, errors.New("schedule is disabled")
	}

	result := &ScheduledScanResult{
		ScheduleID:  scheduleID,
		WorkspaceID: schedule.WorkspaceID,
		StartedAt:   time.Now().UTC(),
		ScanResults: make(map[string][]string),
	}

	// Baseline snapshots for change detection (before this run overwrites).
	prevSnapshots := map[string]auditSnapshot{}
	for _, target := range schedule.Targets {
		prevSnapshots[target] = a.latestAuditSnapshot(target)
	}

	// For each target and scan type, run the scan
	for _, target := range schedule.Targets {
		for _, scanType := range schedule.ScanTypes {
			var scanErr error
			switch scanType {
			case "port":
				// Run port scan
				scanErr = a.runScheduledPortScan(target)
			case "http":
				// Run web audit
				scanErr = a.runScheduledWebAudit(target)
			case "dns":
				// Run DNS intelligence
				scanErr = a.runScheduledDNSIntelligence(target)
			case "subdomain":
				// Run subdomain discovery
				scanErr = a.runScheduledSubdomainDiscovery(target)
			case "tls":
				// Run TLS inspection
				scanErr = a.runScheduledTLSInspection(target)
			}
			if scanErr != nil {
				result.Errors = append(result.Errors, fmt.Sprintf("%s (%s): %v", target, scanType, scanErr))
			} else {
				result.ScanResults[scanType] = append(result.ScanResults[scanType], target)
			}
		}
	}

	// Generate cross-type diffs
	result.Diffs = a.generateCrossTypeDiffs(schedule.WorkspaceID, schedule.Targets)

	// Change detection + alerts: notify only when the alert mode triggers
	// (default: worsening). First run is a baseline and never alerts.
	var alertLines []string
	for _, target := range schedule.Targets {
		curr := a.latestAuditSnapshot(target)
		if curr.Found {
			result.LastGrade, result.LastRisk = curr.Grade, curr.RiskScore
		}
		if fire, reasons := evaluateAlert(prevSnapshots[target], curr, schedule.AlertMode); fire {
			result.AlertFired = true
			alertLines = append(alertLines, fmt.Sprintf("%s: %s (grade %s, risk %d/100)",
				target, strings.Join(reasons, "; "), curr.Grade, curr.RiskScore))
		}
	}
	if result.AlertFired {
		text := fmt.Sprintf("Codexa Scanner alert — schedule '%s'\n%s", schedule.Name, strings.Join(alertLines, "\n"))
		result.Errors = append(result.Errors, a.notifyScheduleAlert(schedule, text)...)
		if schedule.WebhookURL != "" && schedule.WebhookType != "" {
			a.sendWebhookNotification(schedule, result)
		}
	}
	if result.LastGrade != "" {
		_, _ = a.historyDB.Exec(`UPDATE scheduled_scans SET last_grade = ?, last_risk = ? WHERE id = ?`,
			result.LastGrade, result.LastRisk, scheduleID)
	}

	// Update last_run_at and next_run_at
	now := time.Now().UTC()
	nextRun := computeNextCronRun(schedule.ScheduleCron, now.Format(time.RFC3339Nano))
	_, err = a.historyDB.Exec(`UPDATE scheduled_scans SET last_run_at = ?, next_run_at = ?, updated_at = ? WHERE id = ?`,
		now.Format(time.RFC3339Nano), nextRun, now.Format(time.RFC3339Nano), scheduleID)
	if err != nil {
		result.Errors = append(result.Errors, fmt.Sprintf("failed to update schedule timestamps: %v", err))
	}

	result.CompletedAt = time.Now().UTC()
	return result, nil
}

type ScheduledScanResult struct {
	ScheduleID  int64                `json:"scheduleId"`
	WorkspaceID int64                `json:"workspaceId"`
	StartedAt   time.Time            `json:"startedAt"`
	CompletedAt time.Time            `json:"completedAt"`
	ScanResults map[string][]string  `json:"scanResults"` // scanType -> targets
	Diffs       *CrossTypeDiffResult `json:"diffs,omitempty"`
	Errors      []string             `json:"errors,omitempty"`
	AlertFired  bool                 `json:"alertFired"`
	LastGrade   string               `json:"lastGrade,omitempty"`
	LastRisk    int                  `json:"lastRisk,omitempty"`
}

type CrossTypeDiffResult struct {
	PortScans      []PortScanDiff        `json:"portScans,omitempty"`
	WebAudits      []WebAuditDiff        `json:"webAudits,omitempty"`
	DNSScans       []DNSIntelligenceDiff `json:"dnsScans,omitempty"`
	Subdomains     []SubdomainDiff       `json:"subdomains,omitempty"`
	TLSInspections []TLSInspectionDiff   `json:"tlsInspections,omitempty"`
	Summary        string                `json:"summary"`
}

// generateCrossTypeDiffs runs diffs across all scan types for the given targets.
func (a *App) generateCrossTypeDiffs(workspaceID int64, targets []string) *CrossTypeDiffResult {
	result := &CrossTypeDiffResult{}
	var summaries []string

	for _, target := range targets {
		// Port scan diff
		portDiff := a.DiffLatestPortScans(target)
		if len(portDiff.NewPorts) > 0 || len(portDiff.RemovedPorts) > 0 {
			result.PortScans = append(result.PortScans, portDiff)
			summaries = append(summaries, fmt.Sprintf("%s: %d new ports, %d removed ports", target, len(portDiff.NewPorts), len(portDiff.RemovedPorts)))
		}

		// Web audit diff
		webDiff := a.DiffLatestWebAuditScans(target)
		if len(webDiff.URLDiffs) > 0 {
			result.WebAudits = append(result.WebAudits, webDiff)
			for _, u := range webDiff.URLDiffs {
				if u.GradeChanged || u.RiskScoreDelta != 0 || u.StatusChanged || len(u.NewMissingHeaders) > 0 || len(u.NewFindingIDs) > 0 {
					summaries = append(summaries, fmt.Sprintf("%s: grade %s->%s, risk %d->%d, %d new findings", target, u.PreviousGrade, u.LatestGrade, u.PreviousRiskScore, u.LatestRiskScore, len(u.NewFindingIDs)))
				}
			}
		}

		// Subdomain diff
		subDiff := a.DiffLatestSubdomainScans(target)
		if len(subDiff.NewSubdomains) > 0 || len(subDiff.RemovedSubdomains) > 0 {
			result.Subdomains = append(result.Subdomains, subDiff)
			summaries = append(summaries, fmt.Sprintf("%s: %d new subdomains, %d removed", target, len(subDiff.NewSubdomains), len(subDiff.RemovedSubdomains)))
		}

		// DNS diff
		dnsDiff := a.DiffLatestDNSScans(target)
		if len(dnsDiff.NewRecords) > 0 || len(dnsDiff.RemovedRecords) > 0 {
			result.DNSScans = append(result.DNSScans, dnsDiff)
			summaries = append(summaries, fmt.Sprintf("%s: DNS records changed", target))
		}

		// TLS diff
		tlsDiff := a.DiffLatestTLSInspections(target)
		if tlsDiff.VersionChanged || tlsDiff.CipherSuiteChanged || tlsDiff.CertDaysDelta != nil {
			result.TLSInspections = append(result.TLSInspections, tlsDiff)
			summaries = append(summaries, fmt.Sprintf("%s: TLS cert days delta %v", target, tlsDiff.CertDaysDelta))
		}
	}

	if len(summaries) == 0 {
		result.Summary = "No significant changes detected across all scan types."
	} else {
		result.Summary = strings.Join(summaries, "; ")
	}
	return result
}

// sendWebhookNotification sends a notification to Slack/Discord/Email webhook.
func (a *App) sendWebhookNotification(schedule *ScheduledScan, result *ScheduledScanResult) {
	payload := map[string]any{
		"text":         fmt.Sprintf("Codexa Scanner: Scheduled scan '%s' completed", schedule.Name),
		"workspace_id": schedule.WorkspaceID,
		"schedule_id":  schedule.ID,
		"started_at":   result.StartedAt.Format(time.RFC3339),
		"completed_at": result.CompletedAt.Format(time.RFC3339),
		"scan_results": result.ScanResults,
		"diff_summary": result.Diffs.Summary,
		"errors":       result.Errors,
	}
	body, _ := json.Marshal(payload)

	req, _ := http.NewRequest(http.MethodPost, schedule.WebhookURL, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		// Log but don't fail
		return
	}
	defer resp.Body.Close()
}

// ImportNmapXMLToWorkspace imports Nmap XML and stores results in a specific workspace.
func (a *App) ImportNmapXMLToWorkspace(xmlData string, workspaceID int64) NmapImportResult {
	result := NmapImportResult{}
	if strings.TrimSpace(xmlData) == "" {
		result.Errors = append(result.Errors, "empty XML input")
		return result
	}

	var nmap nmapXML
	if err := xml.Unmarshal([]byte(xmlData), &nmap); err != nil {
		result.Errors = append(result.Errors, fmt.Sprintf("failed to parse Nmap XML: %v", err))
		return result
	}

	webEndpoints := make(map[string]bool)
	seenTargets := make(map[string]bool)

	for _, host := range nmap.Hosts {
		if host.Status.State != "up" {
			continue
		}
		result.HostsProcessed++
		result.HostsUp++

		var ip string
		for _, addr := range host.Address {
			if addr.AddrType == "ipv4" || addr.AddrType == "ipv6" {
				ip = addr.Addr
				break
			}
		}
		if ip == "" {
			continue
		}

		hostname := ip
		for _, hn := range host.Hostnames.Hostname {
			if hn.Type == "PTR" || hn.Type == "user" {
				hostname = hn.Name
				break
			}
		}

		targetKey := normalizeTargetKey(ip, hostname)
		if seenTargets[targetKey] {
			continue
		}
		seenTargets[targetKey] = true

		var findings []PortFinding
		for _, port := range host.Ports.Port {
			if port.State.State != "open" {
				continue
			}
			result.PortsFound++

			serviceName := port.Service.Name
			if serviceName == "" {
				serviceName = commonPorts[port.PortID]
				if serviceName == "" {
					serviceName = "unknown"
				}
			}

			bannerParts := []string{}
			if port.Service.Product != "" {
				bannerParts = append(bannerParts, port.Service.Product)
			}
			if port.Service.Version != "" {
				bannerParts = append(bannerParts, port.Service.Version)
			}
			if port.Service.Extrainfo != "" {
				bannerParts = append(bannerParts, port.Service.Extrainfo)
			}
			banner := strings.Join(bannerParts, " ")

			finding := PortFinding{Port: port.PortID, Service: serviceName, Banner: banner}
			findings = append(findings, finding)

			if port.PortID == 80 || port.PortID == 443 || port.PortID == 8080 || port.PortID == 8443 {
				scheme := "http"
				if port.PortID == 443 || port.PortID == 8443 {
					scheme = "https"
				}
				endpoint := fmt.Sprintf("%s://%s:%d", scheme, ip, port.PortID)
				webEndpoints[endpoint] = true
				result.WebEndpointsFound++
			}
		}

		if len(findings) > 0 {
			if err := a.saveHistory("port", targetKey, findings, workspaceID); err != nil {
				result.Errors = append(result.Errors, fmt.Sprintf("failed to save history for %s: %v", targetKey, err))
			}
		}
	}

	return result
}

// ImportSubdomainsToWorkspace imports subdomains and stores results in a specific workspace.
func (a *App) ImportSubdomainsToWorkspace(subdomainData string, workspaceID int64) SubdomainImportResult {
	result := SubdomainImportResult{}
	if strings.TrimSpace(subdomainData) == "" {
		result.Errors = append(result.Errors, "empty subdomain input")
		return result
	}

	seen := make(map[string]bool)
	lines := strings.Split(subdomainData, "\n")

	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		if !isValidHostname(line) {
			result.InvalidEntries++
			result.Errors = append(result.Errors, fmt.Sprintf("invalid hostname: %s", line))
			continue
		}

		line = strings.ToLower(strings.TrimSuffix(line, "."))

		if seen[line] {
			result.DuplicatesRemoved++
			continue
		}
		seen[line] = true
		result.SubdomainsLoaded++

		// Save each subdomain as a separate subdomain scan result
		if err := a.saveHistory("subdomain", line, line, workspaceID); err != nil {
			result.Errors = append(result.Errors, fmt.Sprintf("failed to save history for %s: %v", line, err))
		}
	}

	return result
}

// runScheduledPortScan runs a port scan for a target.
func (a *App) runScheduledPortScan(target string) error {
	if a == nil || a.historyDB == nil {
		return errors.New("database unavailable")
	}
	// Use synchronous port scan for scheduled runs
	result := a.runScheduledPortScanSync(target)
	if len(result) == 0 {
		return errors.New("no port scan results")
	}
	data, _ := json.Marshal(result)
	return a.saveHistory("port", target, string(data), 0)
}

// runScheduledPortScanSync runs a synchronous port scan for scheduled runs.
// Scans common ports 1-1000 with reasonable defaults.
func (a *App) runScheduledPortScanSync(target string) map[int]struct{} {
	// Parse target
	inputURL, parsed, _, err := parseHTTPAnalysisURL(target)
	if err != nil {
		return nil
	}
	host := parsed.Hostname()
	if host == "" {
		host = inputURL
	}
	// Use common ports for scheduled scan
	ports := make([]int, 0, 1000)
	for i := 1; i <= 1000; i++ {
		ports = append(ports, i)
	}
	openPorts := make(map[int]struct{})
	var mu sync.Mutex
	var wg sync.WaitGroup
	workers := 50
	timeout := 3 * time.Second
	sem := make(chan struct{}, workers)

	for _, port := range ports {
		wg.Add(1)
		sem <- struct{}{}
		go func(p int) {
			defer wg.Done()
			defer func() { <-sem }()
			addr := net.JoinHostPort(host, strconv.Itoa(p))
			conn, err := net.DialTimeout("tcp", addr, timeout)
			if err == nil {
				conn.Close()
				mu.Lock()
				openPorts[p] = struct{}{}
				mu.Unlock()
			}
		}(port)
	}
	wg.Wait()
	return openPorts
}

// runScheduledWebAudit runs a web audit for a target.
func (a *App) runScheduledWebAudit(target string) error {
	if a == nil || a.historyDB == nil {
		return errors.New("database unavailable")
	}
	results := a.AnalyzeBulkURLs(target, 1, true, 0, 0, 0, "", 10, nil, "", "", "", nil)
	if len(results) == 0 {
		return errors.New("no web audit results")
	}
	data, _ := json.Marshal(results[0])
	return a.saveHistory("http", target, string(data), 0)
}

// runScheduledDNSIntelligence runs DNS intelligence for a target.
func (a *App) runScheduledDNSIntelligence(target string) error {
	if a == nil || a.historyDB == nil {
		return errors.New("database unavailable")
	}
	result := a.DNSIntelligence(target, false)
	data, _ := json.Marshal(result)
	return a.saveHistory("dns", target, string(data), 0)
}

// runScheduledSubdomainDiscovery runs subdomain discovery for a target.
func (a *App) runScheduledSubdomainDiscovery(target string) error {
	if a == nil || a.historyDB == nil {
		return errors.New("database unavailable")
	}
	result := a.EnumerateSubdomains(target, nil, false)
	data, _ := json.Marshal(result)
	return a.saveHistory("subdomain", target, string(data), 0)
}

// runScheduledTLSInspection runs TLS inspection for a target.
func (a *App) runScheduledTLSInspection(target string) error {
	if a == nil || a.historyDB == nil {
		return errors.New("database unavailable")
	}
	result := a.InspectTLS(target)
	data, _ := json.Marshal(result)
	return a.saveHistory("tls", target, string(data), 0)
}
