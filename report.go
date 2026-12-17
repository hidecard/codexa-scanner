package main

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"github.com/go-pdf/fpdf"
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
// risk, recommendations, metadata, and optional supported historical comparison).
// Optional workspaceID fetches custom branding for the report.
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

func writePDFReport(path string, env ScanReportEnvelope) error {
	pdf := fpdf.New("P", "mm", "A4", "")
	pdf.SetTitle(reportBrandName+" Report", false)
	pdf.SetAuthor(reportBrandName, false)
	pdf.SetMargins(14, 14, 14)
	pdf.SetAutoPageBreak(true, 16)
	pdf.AddPage()

	left, _, right, _ := pdf.GetMargins()
	pageW, _ := pdf.GetPageSize()
	contentW := pageW - left - right

	// Branded header band
	pdf.SetFillColor(6, 78, 59) // emerald-900
	pdf.Rect(0, 0, pageW, 28, "F")
	pdf.SetXY(left, 8)
	pdf.SetFont("Helvetica", "B", 18)
	pdf.SetTextColor(236, 253, 245)
	pdf.CellFormat(0, 8, reportBrandName, "", 1, "L", false, 0, "")
	pdf.SetX(left)
	pdf.SetFont("Helvetica", "", 9)
	pdf.SetTextColor(167, 243, 208)
	pdf.CellFormat(0, 5, reportDeveloper+"  -  Bounded passive security assessment report", "", 1, "L", false, 0, "")
	pdf.SetTextColor(15, 23, 42)
	pdf.SetY(34)

	title := "Scan Report"
	if env.Summary != nil && strings.TrimSpace(env.Summary.Title) != "" {
		title = env.Summary.Title
	}
	pdf.SetFont("Helvetica", "B", 15)
	pdf.MultiCell(contentW, 7, title, "", "L", false)
	pdf.SetFont("Helvetica", "", 9)
	pdf.SetTextColor(71, 85, 105)
	pdf.MultiCell(contentW, 4.8, fmt.Sprintf("Generated: %s   -   Report type: %s   -   Schema: v%s", env.GeneratedAt, env.ReportType, env.ReportVersion), "", "L", false)
	if t := strings.TrimSpace(env.Metadata.Target); t != "" {
		pdf.MultiCell(contentW, 4.8, "Target: "+truncateForPDF(t, 140), "", "L", false)
	}
	if env.Metadata.RecordCount > 0 {
		pdf.MultiCell(contentW, 4.8, fmt.Sprintf("Records: %d", env.Metadata.RecordCount), "", "L", false)
	}
	pdf.SetTextColor(15, 23, 42)
	pdf.Ln(2)

	// Executive summary card
	overview := "Bounded assessment report. Review findings and redact remaining sensitive data before sharing."
	if env.Summary != nil && strings.TrimSpace(env.Summary.Overview) != "" {
		overview = env.Summary.Overview
	}
	pdfSectionTitle(pdf, contentW, "Executive Summary")
	pdfCardStart(pdf, contentW)
	pdf.SetFont("Helvetica", "", 10)
	pdf.MultiCell(contentW-6, 5.2, overview, "", "L", false)
	if env.Summary != nil {
		pdf.Ln(1)
		pdf.SetFont("Helvetica", "B", 9)
		pdf.MultiCell(contentW-6, 5, fmt.Sprintf("Targets analyzed: %d    Errors: %d    Average risk: %d/100", env.Summary.Targets, env.Summary.Errors, env.Summary.AverageRiskScore), "", "L", false)
	}
	pdfCardEnd(pdf)
	pdf.Ln(2)

	// Branding section (if available)
	if env.Branding != nil && (env.Branding.CompanyName != "" || env.Branding.AuditorName != "" || env.Branding.ClientName != "" || env.Branding.CustomFooter != "" || env.Branding.Disclaimer != "") {
		pdfSectionTitle(pdf, contentW, "Report Branding")
		pdfCardStart(pdf, contentW)
		pdf.SetFont("Helvetica", "", 10)
		if env.Branding.CompanyName != "" {
			pdfKeyValue(pdf, contentW-6, "Company", env.Branding.CompanyName)
		}
		if env.Branding.AuditorName != "" {
			pdfKeyValue(pdf, contentW-6, "Auditor", env.Branding.AuditorName)
		}
		if env.Branding.ClientName != "" {
			pdfKeyValue(pdf, contentW-6, "Client", env.Branding.ClientName)
		}
		if env.Branding.ExecutiveSummaryTmpl != "" {
			pdf.SetFont("Helvetica", "", 9.5)
			pdf.MultiCell(contentW-6, 5, sanitizeForPDF(truncateForPDF("Executive Summary Template: "+env.Branding.ExecutiveSummaryTmpl, 400)), "", "L", false)
		}
		if env.Branding.CustomFooter != "" {
			pdf.SetFont("Helvetica", "I", 9)
			pdf.MultiCell(contentW-6, 5, sanitizeForPDF("Custom Footer: "+env.Branding.CustomFooter), "", "L", false)
		}
		if env.Branding.Disclaimer != "" {
			pdf.SetFont("Helvetica", "I", 8)
			pdf.SetTextColor(100, 116, 139)
			pdf.MultiCell(contentW-6, 4.5, sanitizeForPDF("Disclaimer: "+env.Branding.Disclaimer), "", "L", false)
			pdf.SetTextColor(15, 23, 42)
		}
		pdfCardEnd(pdf)
		pdf.Ln(2)
	}

	// Severity breakdown
	if env.Summary != nil && env.Summary.SeverityBreakdown != nil {
		b := env.Summary.SeverityBreakdown
		pdfSectionTitle(pdf, contentW, "Severity Breakdown")
		cols := []struct {
			label string
			value int
			fill  [3]int
			text  [3]int
		}{
			{"Critical", b.Critical, [3]int{254, 226, 226}, [3]int{153, 27, 27}},
			{"High", b.High, [3]int{255, 237, 213}, [3]int{154, 52, 18}},
			{"Medium", b.Medium, [3]int{254, 249, 195}, [3]int{133, 77, 14}},
			{"Low", b.Low, [3]int{219, 234, 254}, [3]int{30, 64, 175}},
			{"Info", b.Info, [3]int{241, 245, 249}, [3]int{51, 65, 85}},
		}
		colW := (contentW - 8) / 5.0
		x := left
		y := pdf.GetY()
		for i, c := range cols {
			pdf.SetXY(x, y)
			pdf.SetFillColor(c.fill[0], c.fill[1], c.fill[2])
			pdf.SetDrawColor(226, 232, 240)
			pdf.Rect(x, y, colW, 16, "FD")
			pdf.SetXY(x, y+2.5)
			pdf.SetFont("Helvetica", "B", 12)
			pdf.SetTextColor(c.text[0], c.text[1], c.text[2])
			pdf.CellFormat(colW, 6, fmt.Sprintf("%d", c.value), "", 0, "C", false, 0, "")
			pdf.SetXY(x, y+9)
			pdf.SetFont("Helvetica", "", 8)
			pdf.CellFormat(colW, 4, c.label, "", 0, "C", false, 0, "")
			x += colW + 2
			if i == 4 {
				_ = i
			}
		}
		pdf.SetTextColor(15, 23, 42)
		pdf.SetDrawColor(0, 0, 0)
		pdf.SetY(y + 19)
		pdf.SetFont("Helvetica", "", 9)
		pdf.SetTextColor(71, 85, 105)
		pdf.CellFormat(contentW, 5, fmt.Sprintf("Total findings: %d", b.Total), "", 1, "L", false, 0, "")
		pdf.SetTextColor(15, 23, 42)
		pdf.Ln(2)
	}

	// Key findings
	if env.Summary != nil && len(env.Summary.TopFindings) > 0 {
		pdfSectionTitle(pdf, contentW, "Key Findings")
		pdfCardStart(pdf, contentW)
		pdf.SetFont("Helvetica", "", 9.5)
		for _, f := range env.Summary.TopFindings {
			pdfBullet(pdf, contentW-6, sanitizeForPDF(truncateForPDF(f, 180)))
		}
		pdfCardEnd(pdf)
		pdf.Ln(2)
	}

	// Recommendations
	if env.Summary != nil && len(env.Summary.Recommendations) > 0 {
		pdfSectionTitle(pdf, contentW, "Recommendations")
		pdfCardStart(pdf, contentW)
		pdf.SetFont("Helvetica", "", 9.5)
		for _, r := range env.Summary.Recommendations {
			pdfBullet(pdf, contentW-6, sanitizeForPDF(truncateForPDF(r, 220)))
		}
		pdfCardEnd(pdf)
		pdf.Ln(2)
	}

	// Historical comparison
	if env.Comparison != nil {
		pdfSectionTitle(pdf, contentW, "Historical Comparison (Supported)")
		pdfCardStart(pdf, contentW)
		compBytes, err := json.MarshalIndent(env.Comparison, "", "  ")
		if err == nil {
			pdf.SetFont("Courier", "", 8)
			for _, line := range splitPDFLines(string(compBytes), 4000) {
				pdf.MultiCell(contentW-6, 4.2, sanitizeForPDF(truncateForPDF(line, 180)), "", "L", false)
			}
		} else {
			pdf.SetFont("Helvetica", "", 9)
			pdf.MultiCell(contentW-6, 5, "Comparison data available but could not be rendered.", "", "L", false)
		}
		pdfCardEnd(pdf)
		pdf.Ln(2)
	}

	// Technical findings
	if env.ReportType == "web-audit" {
		writeWebAuditPDFDetails(pdf, env.Data)
		pdf.Ln(1)
	}

	// Metadata & redaction
	pdfSectionTitle(pdf, contentW, "Metadata & Redaction Policy")
	pdfCardStart(pdf, contentW)
	pdf.SetFont("Helvetica", "", 9)
	pdfKeyValue(pdf, contentW-6, "Tool", env.Tool)
	pdfKeyValue(pdf, contentW-6, "Report version", env.ReportVersion)
	pdfKeyValue(pdf, contentW-6, "Report type", env.ReportType)
	if strings.TrimSpace(env.Metadata.DefaultFilename) != "" {
		pdfKeyValue(pdf, contentW-6, "Suggested file", env.Metadata.DefaultFilename)
	}
	pdfKeyValue(pdf, contentW-6, "Redaction applied", fmt.Sprintf("%v", env.Redaction.Applied))
	if len(env.Redaction.Scope) > 0 {
		pdf.MultiCell(contentW-6, 4.8, sanitizeForPDF("Scope: "+strings.Join(env.Redaction.Scope, "; ")), "", "L", false)
	}
	if env.Redaction.Note != "" {
		pdf.MultiCell(contentW-6, 4.8, sanitizeForPDF("Note: "+env.Redaction.Note), "", "L", false)
	}
	pdfCardEnd(pdf)

	pdf.Ln(3)
	pdf.SetFont("Helvetica", "I", 8)
	pdf.SetTextColor(100, 116, 139)
	pdf.MultiCell(contentW, 4, sanitizeForPDF("Bounded passive observations. Grades and risk scores are heuristics, not CVSS and not proof of exploitability. Use only on explicitly authorized targets. Review and manually redact remaining sensitive data before sharing."), "", "L", false)

	if err := pdf.Error(); err != nil {
		return err
	}
	return pdf.OutputFileAndClose(path)
}

func pdfSectionTitle(pdf *fpdf.Fpdf, contentW float64, title string) {
	pdf.SetFont("Helvetica", "B", 12)
	pdf.SetTextColor(15, 23, 42)
	pdf.CellFormat(0, 7, sanitizeForPDF(title), "", 1, "L", false, 0, "")
	x := pdf.GetX()
	y := pdf.GetY() - 0.5
	pdf.SetDrawColor(16, 185, 129)
	pdf.SetLineWidth(0.6)
	pdf.Line(x, y, x+22, y)
	pdf.SetLineWidth(0.2)
	pdf.SetDrawColor(0, 0, 0)
	pdf.Ln(1.5)
}

func pdfCardStart(pdf *fpdf.Fpdf, contentW float64) {
	y := pdf.GetY()
	pdf.SetFillColor(248, 250, 252)
	pdf.SetDrawColor(226, 232, 240)
	pdf.Rect(pdf.GetX(), y, contentW, 0.1, "")
	pdf.SetXY(pdf.GetX()+3, y+2.5)
}

func pdfCardEnd(pdf *fpdf.Fpdf) {
	// draw a light bottom spacer line by moving cursor; fpdf lacks easy dynamic card height, so add spacing
	pdf.SetDrawColor(0, 0, 0)
	pdf.Ln(2)
}

func pdfBullet(pdf *fpdf.Fpdf, w float64, text string) {
	x := pdf.GetX()
	pdf.CellFormat(4, 5, "-", "", 0, "L", false, 0, "")
	pdf.MultiCell(w-4, 5, text, "", "L", false)
	pdf.SetX(x)
}

func pdfKeyValue(pdf *fpdf.Fpdf, w float64, key, value string) {
	if strings.TrimSpace(value) == "" {
		return
	}
	x := pdf.GetX()
	pdf.SetFont("Helvetica", "B", 9)
	pdf.CellFormat(36, 5, key+":", "", 0, "L", false, 0, "")
	pdf.SetFont("Helvetica", "", 9)
	pdf.MultiCell(w-36, 5, sanitizeForPDF(truncateForPDF(value, 220)), "", "L", false)
	pdf.SetX(x)
}

func writeWebAuditPDFDetails(pdf *fpdf.Fpdf, data any) {
	results, ok := normalizeWebAuditResults(data)
	if !ok || len(results) == 0 {
		return
	}
	left, _, right, _ := pdf.GetMargins()
	pageW, _ := pdf.GetPageSize()
	contentW := pageW - left - right
	pdfSectionTitle(pdf, contentW, "Technical Findings (Web Audit)")
	maxTargets := 50
	for i, r := range results {
		if i >= maxTargets {
			pdf.SetFont("Helvetica", "I", 9)
			pdf.SetTextColor(71, 85, 105)
			pdf.MultiCell(contentW, 5, sanitizeForPDF(fmt.Sprintf("... %d additional targets omitted from PDF detail (see JSON export for full data).", len(results)-maxTargets)), "", "L", false)
			pdf.SetTextColor(15, 23, 42)
			break
		}
		url := asString(r["url"])
		if url == "" {
			url = asString(r["finalUrl"])
		}
		if url == "" {
			url = fmt.Sprintf("Target %d", i+1)
		}
		status, _ := numberToInt(r["statusCode"])
		risk, _ := numberToInt(r["riskScore"])
		grade := asString(r["grade"])
		errText := asString(r["error"])
		findings, _ := r["findings"].([]any)

		// target header bar
		y := pdf.GetY()
		if y > 250 {
			pdf.AddPage()
			y = pdf.GetY()
		}
		pdf.SetFillColor(241, 245, 249)
		pdf.SetDrawColor(226, 232, 240)
		pdf.Rect(left, y, contentW, 8, "FD")
		pdf.SetXY(left+2, y+1.5)
		pdf.SetFont("Helvetica", "B", 9.5)
		pdf.SetTextColor(15, 23, 42)
		pdf.CellFormat(contentW-4, 5, sanitizeForPDF(truncateForPDF(url, 120)), "", 1, "L", false, 0, "")
		pdf.SetXY(left+2, pdf.GetY()+0.5)

		if strings.TrimSpace(errText) != "" {
			pdf.SetFont("Helvetica", "", 9)
			pdf.SetTextColor(185, 28, 28)
			pdf.MultiCell(contentW-4, 4.8, sanitizeForPDF("Error: "+truncateForPDF(errText, 240)), "", "L", false)
			pdf.SetTextColor(15, 23, 42)
			pdf.Ln(2)
			continue
		}

		pdf.SetFont("Helvetica", "", 9)
		pdf.SetTextColor(51, 65, 85)
		meta := fmt.Sprintf("Status: %d   Grade: %s   Risk: %d/100   Findings: %d", status, gradeOrDash(grade), risk, len(findings))
		pdf.MultiCell(contentW-4, 4.8, sanitizeForPDF(meta), "", "L", false)
		if final := asString(r["finalUrl"]); final != "" && final != url {
			pdf.MultiCell(contentW-4, 4.8, sanitizeForPDF("Final URL: "+truncateForPDF(final, 140)), "", "L", false)
		}
		pdf.SetTextColor(15, 23, 42)

		if len(findings) == 0 {
			pdf.SetFont("Helvetica", "I", 9)
			pdf.SetTextColor(71, 85, 105)
			pdf.MultiCell(contentW-4, 4.8, "No passive findings reported for this target.", "", "L", false)
			pdf.SetTextColor(15, 23, 42)
			pdf.Ln(1.5)
			continue
		}

		limit := len(findings)
		if limit > 20 {
			limit = 20
		}
		for j := 0; j < limit; j++ {
			fm, _ := findings[j].(map[string]any)
			if fm == nil {
				continue
			}
			sev := strings.ToUpper(sevOrInfo(asString(fm["severity"])))
			title := asString(fm["title"])
			desc := asString(fm["description"])
			rec := asString(fm["recommendation"])
			ev := asString(fm["evidence"])
			pdf.SetFont("Helvetica", "B", 9)
			pdf.MultiCell(contentW-4, 4.8, sanitizeForPDF(fmt.Sprintf("[%s] %s", sev, truncateForPDF(title, 150))), "", "L", false)
			pdf.SetFont("Helvetica", "", 8.8)
			if desc != "" {
				pdf.MultiCell(contentW-4, 4.5, sanitizeForPDF(truncateForPDF(desc, 260)), "", "L", false)
			}
			if ev != "" {
				pdf.SetTextColor(71, 85, 105)
				pdf.MultiCell(contentW-4, 4.3, sanitizeForPDF("Evidence: "+truncateForPDF(ev, 220)), "", "L", false)
				pdf.SetTextColor(15, 23, 42)
			}
			if rec != "" {
				pdf.SetTextColor(6, 95, 70)
				pdf.MultiCell(contentW-4, 4.3, sanitizeForPDF("Remediation: "+truncateForPDF(rec, 240)), "", "L", false)
				pdf.SetTextColor(15, 23, 42)
			}
			pdf.Ln(0.8)
		}
		if len(findings) > limit {
			pdf.SetFont("Helvetica", "I", 8.5)
			pdf.SetTextColor(71, 85, 105)
			pdf.MultiCell(contentW-4, 4.5, sanitizeForPDF(fmt.Sprintf("... %d additional findings omitted for this target in PDF (see JSON).", len(findings)-limit)), "", "L", false)
			pdf.SetTextColor(15, 23, 42)
		}
		pdf.Ln(2)
	}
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
	// fpdf core fonts are single-byte; replace common problematic Unicode with ASCII equivalents.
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
	for _, r := range s {
		switch {
		case r == '\n' || r == '\t':
			b.WriteRune(r)
		case r < 0x20:
			b.WriteRune(' ')
		case r <= 0xFF:
			b.WriteRune(r)
		default:
			b.WriteRune('?')
		}
	}
	return b.String()
}
