package main

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"github.com/wailsapp/wails/v2/pkg/runtime"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	reportSchemaVersion = "1.0"
	reportGenerator     = "Codexa Scanner"
	reportBrandName     = "Codexa Scanner"
	reportDeveloper     = "Developed by H!D3-C4rD (https://arkaryan.net/)"
)

// ReportRedactionPolicy documents bounded best-effort redaction applied to
// persisted history and exported reports. It is not a guarantee that all
// sensitive data is removed.
type ReportRedactionPolicy struct {
	Applied bool     `json:"applied"`
	Scope   []string `json:"scope"`
	Note    string   `json:"note"`
}

// ReportMetadata captures export context for the shared, versioned report model.
type ReportMetadata struct {
	DefaultFilename string `json:"defaultFilename,omitempty"`
	Target          string `json:"target,omitempty"`
	RecordCount     int    `json:"recordCount,omitempty"`
}

// ReportSeverityBreakdown summarizes finding severities when available.
type ReportSeverityBreakdown struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Info     int `json:"info"`
	Total    int `json:"total"`
}

// ReportSummary provides an executive/technical overview derived from report data.
type ReportSummary struct {
	Title             string                   `json:"title"`
	Overview          string                   `json:"overview"`
	Targets           int                      `json:"targets,omitempty"`
	Errors            int                      `json:"errors,omitempty"`
	AverageRiskScore  int                      `json:"averageRiskScore,omitempty"`
	SeverityBreakdown *ReportSeverityBreakdown `json:"severityBreakdown,omitempty"`
	TopFindings       []string                 `json:"topFindings,omitempty"`
	Recommendations   []string                 `json:"recommendations,omitempty"`
}

// ScanReportEnvelope is the shared, versioned report/export model used by JSON,
// HTML/Markdown content generation inputs where applicable, and PDF exports.
// Data is always redacted according to Redaction before serialization.
type ScanReportEnvelope struct {
	ReportVersion string                `json:"reportVersion"`
	GeneratedAt   string                `json:"generatedAt"`
	Tool          string                `json:"tool"`
	ReportType    string                `json:"reportType"`
	Metadata      ReportMetadata        `json:"metadata,omitempty"`
	Redaction     ReportRedactionPolicy `json:"redaction"`
	Summary       *ReportSummary        `json:"summary,omitempty"`
	Comparison    any                   `json:"comparison,omitempty"`
	Data          any                   `json:"data"`
	Branding      *WorkspaceBranding    `json:"branding,omitempty"`
}

var defaultReportRedactionPolicy = ReportRedactionPolicy{
	Applied: true,
	Scope: []string{
		"embedded URL credentials (userinfo)",
		"sensitive URL query parameters and fragments",
		"sensitive result keys (password, secret, token, authorization, cookie, credential, session, api key variants)",
	},
	Note: "Bounded best-effort redaction; not a complete guarantee. Review exports for remaining sensitive data before sharing.",
}

func inferReportType(defaultFilename string, data any) string {
	name := strings.ToLower(strings.TrimSpace(defaultFilename))
	switch {
	case strings.Contains(name, "engagement"):
		return "engagement"
	case strings.Contains(name, "scan_history"):
		return "scan-history"
	case strings.Contains(name, "http"), strings.Contains(name, "web"):
		return "web-audit"
	case strings.Contains(name, "port"):
		return "port-scan"
	case strings.Contains(name, "dns"):
		return "dns"
	case strings.Contains(name, "tls"):
		return "tls"
	case strings.Contains(name, "subdomain"):
		return "subdomains"
	case strings.Contains(name, "fuzz"), strings.Contains(name, "path"):
		return "path-fuzzer"
	case strings.Contains(name, "ip"):
		return "ip-info"
	}
	if entries, ok := data.([]any); ok && len(entries) > 0 {
		if m, ok := entries[0].(map[string]any); ok {
			if _, hasScanType := m["scanType"]; hasScanType {
				if _, hasResult := m["result"]; hasResult {
					return "scan-history"
				}
			}
		}
	}
	return "scan-report"
}

func buildScanReportEnvelope(defaultFilename string, data any) ScanReportEnvelope {
	if m, ok := data.(map[string]any); ok {
		if _, hasVersion := m["reportVersion"]; hasVersion {
			if _, hasData := m["data"]; hasData {
				if _, hasTool := m["tool"]; hasTool {
					// Normalize existing envelope fields while preserving content.
					if _, ok := m["redaction"]; !ok {
						m["redaction"] = defaultReportRedactionPolicy
					}
					if _, ok := m["generatedAt"]; !ok {
						m["generatedAt"] = time.Now().UTC().Format(time.RFC3339)
					}
					if _, ok := m["reportType"]; !ok {
						m["reportType"] = inferReportType(defaultFilename, m["data"])
					}
					if b, err := json.Marshal(m); err == nil {
						var env ScanReportEnvelope
						if err := json.Unmarshal(b, &env); err == nil {
							if env.ReportVersion == "" {
								env.ReportVersion = reportSchemaVersion
							}
							if env.Tool == "" {
								env.Tool = reportGenerator
							}
							if env.GeneratedAt == "" {
								env.GeneratedAt = time.Now().UTC().Format(time.RFC3339)
							}
							if env.Metadata.DefaultFilename == "" {
								env.Metadata.DefaultFilename = defaultFilename
							}
							return env
						}
					}
				}
			}
		}
		// Allow callers to pass { "data": ..., "comparison": ..., "metadata": ... }
		if inner, hasData := m["data"]; hasData {
			reportType := inferReportType(defaultFilename, inner)
			env := ScanReportEnvelope{
				ReportVersion: reportSchemaVersion,
				GeneratedAt:   time.Now().UTC().Format(time.RFC3339),
				Tool:          reportGenerator,
				ReportType:    reportType,
				Metadata:      ReportMetadata{DefaultFilename: defaultFilename},
				Redaction:     defaultReportRedactionPolicy,
				Data:          inner,
				Comparison:    m["comparison"],
			}
			if meta, ok := m["metadata"].(map[string]any); ok {
				if b, err := json.Marshal(meta); err == nil {
					_ = json.Unmarshal(b, &env.Metadata)
				}
				if env.Metadata.DefaultFilename == "" {
					env.Metadata.DefaultFilename = defaultFilename
				}
			}
			env.Summary = deriveReportSummary(reportType, inner)
			return env
		}
	}
	reportType := inferReportType(defaultFilename, data)
	env := ScanReportEnvelope{
		ReportVersion: reportSchemaVersion,
		GeneratedAt:   time.Now().UTC().Format(time.RFC3339),
		Tool:          reportGenerator,
		ReportType:    reportType,
		Metadata: ReportMetadata{
			DefaultFilename: defaultFilename,
		},
		Redaction: defaultReportRedactionPolicy,
		Data:      data,
	}
	if arr, ok := data.([]any); ok {
		env.Metadata.RecordCount = len(arr)
	}
	env.Summary = deriveReportSummary(reportType, data)
	return env
}

func deriveReportSummary(reportType string, data any) *ReportSummary {
	switch reportType {
	case "web-audit":
		return deriveWebAuditSummary(data)
	case "engagement":
		return deriveEngagementSummary(data)
	case "scan-history":
		return deriveHistorySummary(data)
	default:
		return &ReportSummary{
			Title:    "Scan Report",
			Overview: "Shared, versioned scan report generated by Codexa Scanner. Review findings and redact remaining sensitive data before sharing.",
		}
	}
}

func deriveHistorySummary(data any) *ReportSummary {
	arr, ok := data.([]any)
	if !ok {
		return &ReportSummary{
			Title:    "Scan History Report",
			Overview: "Locally stored scan history export. Entries may include different scan types; review before sharing.",
		}
	}
	types := map[string]int{}
	targets := map[string]bool{}
	for _, item := range arr {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if t := asString(m["scanType"]); t != "" {
			types[t]++
		}
		if t := asString(m["target"]); t != "" {
			targets[t] = true
		}
	}
	top := make([]string, 0, len(types))
	for k, v := range types {
		top = append(top, fmt.Sprintf("%s: %d", k, v))
	}
	// stable-ish small output
	if len(top) > 5 {
		top = top[:5]
	}
	return &ReportSummary{
		Title:           "Scan History Report",
		Overview:        "Shared, versioned export of locally stored scan history. Contains bounded, redacted records from the History view; review before sharing.",
		Targets:         len(targets),
		TopFindings:     top,
		Recommendations: []string{"Review exported history for sensitive targets or internal context before sharing externally."},
	}
}

func deriveEngagementSummary(data any) *ReportSummary {
	summary := deriveHistorySummary(data)
	summary.Title = "Consolidated Engagement Report"
	summary.Overview = "Shared, versioned report of selected authorized assessment records across multiple targets and scan types. Review and redact remaining sensitive data before sharing."
	return summary
}

func deriveWebAuditSummary(data any) *ReportSummary {
	results, ok := normalizeWebAuditResults(data)
	if !ok {
		return &ReportSummary{
			Title:    "Web Audit Report",
			Overview: "Bounded passive Web Audit results. Findings are heuristics, not proof of exploitability.",
		}
	}
	breakdown := &ReportSeverityBreakdown{}
	top := make([]string, 0, 5)
	recs := make([]string, 0, 5)
	seenRec := map[string]bool{}
	riskTotal, graded, errorsCount := 0, 0, 0
	for _, r := range results {
		errText, _ := r["error"].(string)
		if strings.TrimSpace(errText) != "" {
			errorsCount++
			continue
		}
		if rs, ok := numberToInt(r["riskScore"]); ok {
			riskTotal += rs
			graded++
		}
		findings, _ := r["findings"].([]any)
		for _, f := range findings {
			fm, ok := f.(map[string]any)
			if !ok {
				continue
			}
			sev := strings.ToLower(strings.TrimSpace(asString(fm["severity"])))
			switch sev {
			case "critical":
				breakdown.Critical++
			case "high":
				breakdown.High++
			case "medium":
				breakdown.Medium++
			case "low":
				breakdown.Low++
			default:
				breakdown.Info++
			}
			breakdown.Total++
			title := asString(fm["title"])
			if title != "" && len(top) < 5 {
				label := fmt.Sprintf("[%s] %s", strings.ToUpper(sevOrInfo(sev)), title)
				dup := false
				for _, t := range top {
					if t == label {
						dup = true
						break
					}
				}
				if !dup {
					top = append(top, label)
				}
			}
			rec := strings.TrimSpace(asString(fm["recommendation"]))
			if rec != "" && !seenRec[rec] && len(recs) < 6 {
				seenRec[rec] = true
				recs = append(recs, rec)
			}
		}
	}
	avg := 0
	if graded > 0 {
		avg = riskTotal / graded
	}
	return &ReportSummary{
		Title:    "Web Audit Summary Report",
		Overview: "Executive summary of bounded passive Web Audit observations. Findings are heuristics and should be validated in authorized context before remediation prioritization.",
		Targets:  len(results), Errors: errorsCount, AverageRiskScore: avg,
		SeverityBreakdown: breakdown, TopFindings: top, Recommendations: recs,
	}
}

func sevOrInfo(sev string) string {
	if sev == "" {
		return "info"
	}
	return sev
}

func asString(v any) string {
	s, _ := v.(string)
	return s
}

func numberToInt(v any) (int, bool) {
	switch n := v.(type) {
	case float64:
		return int(n), true
	case int:
		return n, true
	case int64:
		return int(n), true
	case json.Number:
		i, err := n.Int64()
		if err == nil {
			return int(i), true
		}
	}
	return 0, false
}

func normalizeWebAuditResults(data any) ([]map[string]any, bool) {
	arr, ok := data.([]any)
	if !ok {
		return nil, false
	}
	out := make([]map[string]any, 0, len(arr))
	for _, item := range arr {
		if m, ok := item.(map[string]any); ok {
			// Heuristic: web audit result usually has url/finalUrl/findings/statusCode
			if _, hasURL := m["url"]; hasURL {
				out = append(out, m)
				continue
			}
			if _, hasFindings := m["findings"]; hasFindings {
				out = append(out, m)
			}
		}
	}
	if len(out) == 0 && len(arr) > 0 {
		// try to coerce all maps anyway
		for _, item := range arr {
			if m, ok := item.(map[string]any); ok {
				out = append(out, m)
			}
		}
	}
	return out, len(out) > 0
}

func prepareScanReportEnvelope(defaultFilename string, jsonData string, branding *WorkspaceBranding) (ScanReportEnvelope, []byte, error) {
	if strings.TrimSpace(jsonData) == "" {
		jsonData = "null"
	}
	var raw interface{}
	if err := json.Unmarshal([]byte(jsonData), &raw); err != nil {
		raw = jsonData
	}
	redacted := redactHistoryResult(raw)
	env := buildScanReportEnvelope(defaultFilename, redacted)

	// Apply branding if provided
	if branding != nil {
		env.Branding = branding
	}

	// If caller passed an already-enveloped report, prefer normalized map to preserve extra fields.
	var outBytes []byte
	if m, ok := redacted.(map[string]any); ok {
		if _, hasVersion := m["reportVersion"]; hasVersion {
			if _, hasData := m["data"]; hasData {
				if _, hasTool := m["tool"]; hasTool {
					if _, ok := m["redaction"]; !ok {
						m["redaction"] = env.Redaction
					}
					if _, ok := m["generatedAt"]; !ok {
						m["generatedAt"] = env.GeneratedAt
					}
					if _, ok := m["reportType"]; !ok {
						m["reportType"] = env.ReportType
					}
					if _, ok := m["metadata"]; !ok {
						m["metadata"] = env.Metadata
					}
					if _, ok := m["summary"]; !ok && env.Summary != nil {
						m["summary"] = env.Summary
					}
					if _, ok := m["branding"]; !ok && env.Branding != nil {
						m["branding"] = env.Branding
					}
					if b, err := json.MarshalIndent(m, "", "  "); err == nil {
						outBytes = b
					}
				}
			}
		}
	}
	if outBytes == nil {
		b, err := json.MarshalIndent(env, "", "  ")
		if err != nil {
			b, err = json.Marshal(env)
			if err != nil {
				return ScanReportEnvelope{}, nil, err
			}
		}
		outBytes = b
	}
	return env, outBytes, nil
}

// GenerateSecurityTxtTemplate generates an RFC 9116 compliant security.txt template
// with optional workspace defaults. Returns the template content.
func (a *App) GenerateSecurityTxtTemplate(contact, expires, encryption, acknowledgments, preferredLanguages, canonical, policy, hiring string) string {
	gen := &SecurityTxtGenerator{
		Contact:            contact,
		Expires:            expires,
		Encryption:         encryption,
		Acknowledgments:    acknowledgments,
		PreferredLanguages: preferredLanguages,
		Canonical:          canonical,
		Policy:             policy,
		Hiring:             hiring,
	}
	return gen.GenerateSecurityTxt()
}

// ExportSecurityTxt saves a generated security.txt template to a file.
func (a *App) ExportSecurityTxt(defaultFilename string, content string) (string, error) {
	path, err := runtime.SaveFileDialog(a.ctx, runtime.SaveDialogOptions{
		Title:           "Save security.txt Template",
		DefaultFilename: defaultFilename,
		Filters: []runtime.FileFilter{
			{DisplayName: "Text Files (*.txt)", Pattern: "*.txt"},
		},
	})
	if err != nil || path == "" {
		return "", err
	}
	err = os.WriteFile(path, []byte(content), 0644)
	return path, err
}

// ExportJSON saves scan data as a versioned, redacted JSON report envelope.
// Optional workspaceID fetches custom branding for the report.
func (a *App) ExportJSON(defaultFilename string, jsonData string, workspaceID int64) (string, error) {
	path, err := runtime.SaveFileDialog(a.ctx, runtime.SaveDialogOptions{
		Title:           "Save Scan Report (JSON)",
		DefaultFilename: defaultFilename,
		Filters: []runtime.FileFilter{
			{DisplayName: "JSON Files (*.json)", Pattern: "*.json"},
		},
	})
	if err != nil || path == "" {
		return "", err
	}

	var branding *WorkspaceBranding
	if workspaceID > 0 && a.historyDB != nil {
		branding, _ = a.GetWorkspaceBranding(workspaceID)
	}

	_, outBytes, err := prepareScanReportEnvelope(defaultFilename, jsonData, branding)
	if err != nil {
		return "", err
	}
	err = os.WriteFile(path, outBytes, 0644)
	return path, err
}

func (a *App) ExportPortsCSV(findings []PortFinding) (string, error) {
	path, err := runtime.SaveFileDialog(a.ctx, runtime.SaveDialogOptions{
		Title:           "Save Port Scan Report (CSV)",
		DefaultFilename: "port_scan_report.csv",
		Filters: []runtime.FileFilter{
			{DisplayName: "CSV Files (*.csv)", Pattern: "*.csv"},
		},
	})
	if err != nil || path == "" {
		return "", err
	}

	file, err := os.Create(path)
	if err != nil {
		return "", err
	}
	defer file.Close()

	writer := csv.NewWriter(file)
	defer writer.Flush()

	writer.Write([]string{"Port", "Protocol", "Service", "Banner"})
	for _, f := range findings {
		writer.Write([]string{strconv.Itoa(f.Port), "TCP", f.Service, f.Banner})
	}

	return path, nil
}

// ExportPDF saves a branded PDF report (executive summary, findings, severity,
// risk, recommendations, metadata, and optional supported historical comparison)
// using the manual standard-library PDF writer in report_pdf.go. Optional
// workspaceID fetches custom branding for the report. Non-Latin (e.g. Myanmar)
// text cannot be rendered by the built-in PDF core fonts; see report_pdf.go.
func (a *App) ExportPDF(defaultFilename string, jsonData string, workspaceID int64) (string, error) {
	path, err := runtime.SaveFileDialog(a.ctx, runtime.SaveDialogOptions{
		Title:           "Save Scan Report (PDF)",
		DefaultFilename: defaultFilename,
		Filters: []runtime.FileFilter{
			{DisplayName: "PDF Files (*.pdf)", Pattern: "*.pdf"},
		},
	})
	if err != nil || path == "" {
		return "", err
	}

	var branding *WorkspaceBranding
	if workspaceID > 0 && a.historyDB != nil {
		branding, _ = a.GetWorkspaceBranding(workspaceID)
	}

	env, _, err := prepareScanReportEnvelope(defaultFilename, jsonData, branding)
	if err != nil {
		return "", err
	}
	if err := writePDFReport(path, env); err != nil {
		return "", err
	}
	return path, nil
}

// ExportText saves text content (HTML/Markdown/etc.) to a user-selected file.
func (a *App) ExportText(defaultFilename string, content string, filterName string, pattern string) (string, error) {
	if strings.TrimSpace(filterName) == "" {
		filterName = "Text Files (*.*)"
	}
	if strings.TrimSpace(pattern) == "" {
		pattern = "*.*"
	}
	path, err := runtime.SaveFileDialog(a.ctx, runtime.SaveDialogOptions{
		Title:           "Save Report",
		DefaultFilename: defaultFilename,
		Filters: []runtime.FileFilter{
			{DisplayName: filterName, Pattern: pattern},
		},
	})
	if err != nil || path == "" {
		return "", err
	}
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		return "", err
	}
	return path, nil
}

func gradeOrDash(g string) string {
	if strings.TrimSpace(g) == "" {
		return "-"
	}
	return g
}

func truncateForPDF(s string, max int) string {
	s = strings.Join(strings.Fields(strings.ReplaceAll(strings.ReplaceAll(s, "\r", " "), "\n", " ")), " ")
	s = sanitizeForPDF(s)
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	if max <= 1 {
		return string(r[:max])
	}
	return string(r[:max-1]) + "..."
}

func splitPDFLines(s string, maxChars int) []string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = sanitizeForPDF(s)
	if len(s) > maxChars {
		s = s[:maxChars] + "\n... (truncated)"
	}
	return strings.Split(s, "\n")
}

func sanitizeForPDF(s string) string {
	if s == "" {
		return s
	}
	// PDF core fonts are single-byte (WinAnsi); replace common problematic Unicode with ASCII equivalents.
	repl := strings.NewReplacer(
		"\u2022", "-", "\u2023", "-", "\u25E6", "-", "\u2043", "-", "\u2219", "-",
		"\u2013", "-", "\u2014", "-", "\u2212", "-",
		"\u2018", "'", "\u2019", "'", "\u201A", "'", "\u2032", "'",
		"\u201C", "\"", "\u201D", "\"", "\u201E", "\"",
		"\u2026", "...", "\u00A0", " ", "\u2192", "->", "\u2190", "<-", "\u00B7", "-",
	)
	s = repl.Replace(s)
	// Normalize whitespace/control chars and drop other non-Latin-1 runes to avoid garbled output.
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	var b strings.Builder
	b.Grow(len(s))
	nonLatin := false
	for _, r := range s {
		switch {
		case r == '\n' || r == '\t':
			b.WriteRune(r)
			nonLatin = false
		case r < 0x20:
			b.WriteRune(' ')
			nonLatin = false
		case r <= 0xFF:
			b.WriteRune(r)
			nonLatin = false
		default:
			// Myanmar and other non-Latin scripts cannot be rendered by the
			// WinAnsi core fonts; mark each run once instead of garbling it.
			if !nonLatin {
				b.WriteString("[non-Latin text]")
				nonLatin = true
			}
		}
	}
	return b.String()
}
