package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
)

// Manual, dependency-free PDF export.
//
// The writer below uses only the Go standard library: it lays report text out
// as wrapped lines, paginates them, and emits a plain PDF 1.4 document with
// the built-in Helvetica / Helvetica-Bold core fonts and uncompressed content
// streams. No third-party PDF library is involved.
//
// Text-encoding limitation (documented honestly, and repeated inside every
// exported PDF): the PDF core fonts use WinAnsi (Latin) encoding, so Myanmar
// and other non-Latin characters cannot be rendered. sanitizeForPDF replaces
// each run of non-Latin text with "[non-Latin text]" instead of emitting
// garbled glyphs; the JSON export keeps the full original text. Embedding a
// Myanmar font would be required to lift this limitation.

const pdfNonLatinNote = "Text encoding limitation: this PDF uses the built-in Helvetica font (WinAnsi/Latin), so Myanmar and other non-Latin characters cannot be rendered and appear as [non-Latin text]. Use the JSON export for the full original text."

type pdfLine struct {
	text        string
	size        float64
	bold        bool
	r, g, b     float64
	spaceBefore float64
}

func pdfHeading(text string) pdfLine {
	return pdfLine{text: text, size: 13, bold: true, r: 0.02, g: 0.30, b: 0.20, spaceBefore: 14}
}

func pdfBody(text string) pdfLine {
	return pdfLine{text: text, size: 10, r: 0.06, g: 0.09, b: 0.16, spaceBefore: 2}
}

func pdfSmall(text string) pdfLine {
	return pdfLine{text: text, size: 9, r: 0.28, g: 0.33, b: 0.41, spaceBefore: 2}
}

func pdfBulletLine(text string) pdfLine {
	return pdfLine{text: "- " + text, size: 10, r: 0.06, g: 0.09, b: 0.16, spaceBefore: 2}
}

// buildPDFLines turns the shared report envelope into printable lines:
// title, generated date, target, executive summary, severity breakdown,
// findings, recommendations, per-entry / per-target detail, and metadata.
func buildPDFLines(env ScanReportEnvelope) []pdfLine {
	lines := []pdfLine{
		{text: reportBrandName, size: 20, bold: true, r: 0.02, g: 0.30, b: 0.20},
		pdfSmall(reportDeveloper + " - Bounded passive security assessment report"),
	}
	title := "Scan Report"
	if env.Summary != nil && strings.TrimSpace(env.Summary.Title) != "" {
		title = env.Summary.Title
	}
	lines = append(lines, pdfLine{text: title, size: 16, bold: true, r: 0.06, g: 0.09, b: 0.16, spaceBefore: 16})
	lines = append(lines, pdfSmall(fmt.Sprintf("Generated: %s   -   Report type: %s   -   Schema: v%s", env.GeneratedAt, env.ReportType, env.ReportVersion)))
	if t := strings.TrimSpace(env.Metadata.Target); t != "" {
		lines = append(lines, pdfSmall("Target: "+t))
	}
	if env.Metadata.RecordCount > 0 {
		lines = append(lines, pdfSmall(fmt.Sprintf("Records: %d", env.Metadata.RecordCount)))
	}

	overview := "Bounded assessment report. Review findings and redact remaining sensitive data before sharing."
	if env.Summary != nil && strings.TrimSpace(env.Summary.Overview) != "" {
		overview = env.Summary.Overview
	}
	lines = append(lines, pdfHeading("Executive Summary"), pdfBody(overview))
	if env.Summary != nil {
		lines = append(lines, pdfBody(fmt.Sprintf("Targets analyzed: %d    Errors: %d    Average risk: %d/100",
			env.Summary.Targets, env.Summary.Errors, env.Summary.AverageRiskScore)))
	}

	if env.Branding != nil && (env.Branding.CompanyName != "" || env.Branding.AuditorName != "" || env.Branding.ClientName != "" || env.Branding.CustomFooter != "" || env.Branding.Disclaimer != "") {
		lines = append(lines, pdfHeading("Report Branding"))
		for _, kv := range [][2]string{
			{"Company", env.Branding.CompanyName},
			{"Auditor", env.Branding.AuditorName},
			{"Client", env.Branding.ClientName},
			{"Custom Footer", env.Branding.CustomFooter},
			{"Disclaimer", env.Branding.Disclaimer},
		} {
			if strings.TrimSpace(kv[1]) != "" {
				lines = append(lines, pdfBody(kv[0]+": "+kv[1]))
			}
		}
	}

	if env.Summary != nil && env.Summary.SeverityBreakdown != nil {
		b := env.Summary.SeverityBreakdown
		lines = append(lines, pdfHeading("Severity Breakdown"))
		lines = append(lines, pdfBody(fmt.Sprintf("Critical: %d    High: %d    Medium: %d    Low: %d    Info: %d    Total findings: %d",
			b.Critical, b.High, b.Medium, b.Low, b.Info, b.Total)))
	}

	if env.Summary != nil && len(env.Summary.TopFindings) > 0 {
		lines = append(lines, pdfHeading("Key Findings"))
		for _, f := range env.Summary.TopFindings {
			lines = append(lines, pdfBulletLine(f))
		}
	}
	if env.Summary != nil && len(env.Summary.Recommendations) > 0 {
		lines = append(lines, pdfHeading("Recommendations"))
		for _, r := range env.Summary.Recommendations {
			lines = append(lines, pdfBulletLine(r))
		}
	}

	if env.Comparison != nil {
		lines = append(lines, pdfHeading("Historical Comparison (Supported)"))
		if compBytes, err := json.MarshalIndent(env.Comparison, "", "  "); err == nil {
			for _, l := range splitPDFLines(string(compBytes), 4000) {
				lines = append(lines, pdfSmall(l))
			}
		} else {
			lines = append(lines, pdfBody("Comparison data available but could not be rendered."))
		}
	}

	lines = append(lines, pdfDetailLines(env)...)

	lines = append(lines, pdfHeading("Metadata & Redaction Policy"))
	lines = append(lines, pdfBody("Tool: "+env.Tool))
	lines = append(lines, pdfBody("Report version: "+env.ReportVersion))
	lines = append(lines, pdfBody("Report type: "+env.ReportType))
	if strings.TrimSpace(env.Metadata.DefaultFilename) != "" {
		lines = append(lines, pdfBody("Suggested file: "+env.Metadata.DefaultFilename))
	}
	lines = append(lines, pdfBody(fmt.Sprintf("Redaction applied: %v", env.Redaction.Applied)))
	if len(env.Redaction.Scope) > 0 {
		lines = append(lines, pdfBody("Scope: "+strings.Join(env.Redaction.Scope, "; ")))
	}
	if env.Redaction.Note != "" {
		lines = append(lines, pdfBody("Note: "+env.Redaction.Note))
	}
	lines = append(lines, pdfLine{text: pdfNonLatinNote, size: 8.5, r: 0.39, g: 0.45, b: 0.55, spaceBefore: 12})
	lines = append(lines, pdfLine{text: "Bounded passive observations. Grades and risk scores are heuristics, not CVSS and not proof of exploitability. Use only on explicitly authorized targets. Review and manually redact remaining sensitive data before sharing.", size: 8.5, r: 0.39, g: 0.45, b: 0.55, spaceBefore: 4})
	return lines
}

// pdfDetailLines renders per-target web-audit findings, per-entry history
// records (scan type, target, date), or a bounded JSON dump as a fallback.
func pdfDetailLines(env ScanReportEnvelope) []pdfLine {
	if env.ReportType == "web-audit" {
		if lines := webAuditPDFLines(env.Data); len(lines) > 0 {
			return lines
		}
	}
	if lines := historyPDFLines(env.Data); len(lines) > 0 {
		return lines
	}
	if env.Data == nil {
		return nil
	}
	raw, err := json.MarshalIndent(env.Data, "", "  ")
	if err != nil {
		return nil
	}
	lines := []pdfLine{pdfHeading("Report Data")}
	for _, l := range splitPDFLines(string(raw), 12000) {
		lines = append(lines, pdfSmall(l))
	}
	return lines
}

func webAuditPDFLines(data any) []pdfLine {
	results, ok := normalizeWebAuditResults(data)
	if !ok || len(results) == 0 {
		return nil
	}
	lines := []pdfLine{pdfHeading("Technical Findings (Web Audit)")}
	const maxTargets = 50
	for i, r := range results {
		if i >= maxTargets {
			lines = append(lines, pdfSmall(fmt.Sprintf("... %d additional targets omitted from PDF detail (see JSON export for full data).", len(results)-maxTargets)))
			break
		}
		target := asString(r["url"])
		if target == "" {
			target = asString(r["finalUrl"])
		}
		if target == "" {
			target = fmt.Sprintf("Target %d", i+1)
		}
		lines = append(lines, pdfLine{text: target, size: 11, bold: true, r: 0.06, g: 0.09, b: 0.16, spaceBefore: 10})
		if errText := strings.TrimSpace(asString(r["error"])); errText != "" {
			lines = append(lines, pdfLine{text: "Error: " + errText, size: 10, r: 0.73, g: 0.11, b: 0.11, spaceBefore: 2})
			continue
		}
		status, _ := numberToInt(r["statusCode"])
		risk, _ := numberToInt(r["riskScore"])
		findings, _ := r["findings"].([]any)
		lines = append(lines, pdfSmall(fmt.Sprintf("Status: %d   Grade: %s   Risk: %d/100   Findings: %d",
			status, gradeOrDash(asString(r["grade"])), risk, len(findings))))
		if final := asString(r["finalUrl"]); final != "" && final != target {
			lines = append(lines, pdfSmall("Final URL: "+final))
		}
		if len(findings) == 0 {
			lines = append(lines, pdfSmall("No passive findings reported for this target."))
			continue
		}
		const maxFindings = 20
		for j, f := range findings {
			if j >= maxFindings {
				lines = append(lines, pdfSmall(fmt.Sprintf("... %d additional findings omitted for this target in PDF (see JSON).", len(findings)-maxFindings)))
				break
			}
			fm, _ := f.(map[string]any)
			if fm == nil {
				continue
			}
			sev := strings.ToUpper(sevOrInfo(asString(fm["severity"])))
			lines = append(lines, pdfLine{text: fmt.Sprintf("[%s] %s", sev, asString(fm["title"])), size: 10, bold: true, r: 0.06, g: 0.09, b: 0.16, spaceBefore: 6})
			if desc := asString(fm["description"]); desc != "" {
				lines = append(lines, pdfBody(desc))
			}
			if ev := asString(fm["evidence"]); ev != "" {
				lines = append(lines, pdfSmall("Evidence: "+ev))
			}
			if rec := asString(fm["recommendation"]); rec != "" {
				lines = append(lines, pdfLine{text: "Remediation: " + rec, size: 10, r: 0.02, g: 0.37, b: 0.27, spaceBefore: 2})
			}
		}
	}
	return lines
}

func historyPDFLines(data any) []pdfLine {
	arr, ok := data.([]any)
	if !ok || len(arr) == 0 {
		return nil
	}
	type entry struct{ scanType, target, date string }
	entries := make([]entry, 0, len(arr))
	for _, item := range arr {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		scanType, target := asString(m["scanType"]), asString(m["target"])
		if scanType == "" && target == "" {
			continue
		}
		date := asString(m["createdAt"])
		if date == "" {
			date = asString(m["date"])
		}
		entries = append(entries, entry{scanType, target, date})
	}
	if len(entries) == 0 {
		return nil
	}
	sort.SliceStable(entries, func(i, j int) bool { return entries[i].date > entries[j].date })
	lines := []pdfLine{pdfHeading("History Entries")}
	const maxEntries = 200
	for i, e := range entries {
		if i >= maxEntries {
			lines = append(lines, pdfSmall(fmt.Sprintf("... %d additional entries omitted from PDF detail (see JSON export for full data).", len(entries)-maxEntries)))
			break
		}
		label := e.target
		if e.scanType != "" {
			label = "[" + e.scanType + "] " + label
		}
		if e.date != "" {
			label += "   -   " + e.date
		}
		lines = append(lines, pdfBulletLine(label))
	}
	return lines
}

// wrapPDFText wraps one logical line to maxChars columns, breaking over-long
// words (URLs, hashes) instead of overflowing the page.
func wrapPDFText(text string, maxChars int) []string {
	if maxChars < 10 {
		maxChars = 10
	}
	text = sanitizeForPDF(strings.ReplaceAll(strings.ReplaceAll(text, "\r", " "), "\t", " "))
	var out []string
	for _, para := range strings.Split(text, "\n") {
		words := strings.Fields(para)
		if len(words) == 0 {
			out = append(out, "")
			continue
		}
		cur := ""
		for _, w := range words {
			for len([]rune(w)) > maxChars {
				if cur != "" {
					out = append(out, cur)
					cur = ""
				}
				r := []rune(w)
				out = append(out, string(r[:maxChars]))
				w = string(r[maxChars:])
			}
			switch {
			case cur == "":
				cur = w
			case len([]rune(cur))+1+len([]rune(w)) <= maxChars:
				cur += " " + w
			default:
				out = append(out, cur)
				cur = w
			}
		}
		if cur != "" {
			out = append(out, cur)
		}
	}
	if len(out) == 0 {
		return []string{""}
	}
	return out
}

// escapePDFString escapes a sanitized string for a PDF literal string:
// backslash and parentheses are backslash-escaped, and Latin-1 bytes above
// ASCII are written as octal escapes.
func escapePDFString(s string) string {
	var b strings.Builder
	for _, r := range sanitizeForPDF(s) {
		switch {
		case r == '\\' || r == '(' || r == ')':
			b.WriteByte('\\')
			b.WriteRune(r)
		case r < 0x20:
			b.WriteByte(' ')
		case r > 0x7e:
			fmt.Fprintf(&b, "\\%03o", r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

const (
	pdfPageW   = 595.28 // A4 points
	pdfPageH   = 841.89
	pdfMargin  = 42.0
	pdfTopY    = pdfPageH - 48
	pdfBottomY = 56.0
)

// paginatePDFLines wraps every line to the printable width for its font size
// and splits the result into pages.
func paginatePDFLines(lines []pdfLine) [][]pdfLine {
	var pages [][]pdfLine
	var page []pdfLine
	y := pdfTopY
	flush := func() {
		pages = append(pages, page)
		page = nil
		y = pdfTopY
	}
	for _, line := range lines {
		// Helvetica averages roughly 0.52em per character at these sizes.
		maxChars := int((pdfPageW - 2*pdfMargin) / (line.size * 0.52))
		wrapped := wrapPDFText(line.text, maxChars)
		for i, w := range wrapped {
			seg := line
			seg.text = w
			if i > 0 {
				seg.spaceBefore = 0
			}
			height := seg.size*1.35 + seg.spaceBefore
			if y-height < pdfBottomY && len(page) > 0 {
				flush()
				seg.spaceBefore = 0
				height = seg.size * 1.35
			}
			page = append(page, seg)
			y -= height
		}
	}
	if len(page) > 0 || len(pages) == 0 {
		pages = append(pages, page)
	}
	return pages
}

func pdfPageContent(page []pdfLine, pageNum, pageCount int) []byte {
	var b bytes.Buffer
	// Header band on every page.
	fmt.Fprintf(&b, "0.02 0.30 0.20 rg 0 %.2f %.2f 30 re f\n", pdfPageH-30, pdfPageW)
	fmt.Fprintf(&b, "BT /F2 10 Tf 0.93 0.99 0.96 rg %.2f %.2f Td (%s) Tj ET\n",
		pdfMargin, pdfPageH-20, escapePDFString(reportBrandName+" Report"))
	y := pdfTopY
	for _, line := range page {
		y -= line.spaceBefore + line.size
		font := "/F1"
		if line.bold {
			font = "/F2"
		}
		fmt.Fprintf(&b, "BT %s %.1f Tf %.2f %.2f %.2f rg %.2f %.2f Td (%s) Tj ET\n",
			font, line.size, line.r, line.g, line.b, pdfMargin, y, escapePDFString(line.text))
		y -= line.size * 0.35
	}
	footer := fmt.Sprintf("Page %d of %d - %s", pageNum, pageCount, reportBrandName)
	fmt.Fprintf(&b, "BT /F1 8 Tf 0.39 0.45 0.55 rg %.2f 32 Td (%s) Tj ET\n", pdfMargin, escapePDFString(footer))
	return b.Bytes()
}

// renderPDF assembles the complete PDF document (catalog, pages, fonts,
// content streams, xref table) for the given lines.
func renderPDF(lines []pdfLine) []byte {
	pages := paginatePDFLines(lines)
	// Object plan: 1 catalog, 2 pages, 3 Helvetica, 4 Helvetica-Bold,
	// then (page, content) pairs starting at 5.
	kids := make([]string, len(pages))
	for i := range pages {
		kids[i] = fmt.Sprintf("%d 0 R", 5+2*i)
	}
	objects := []string{
		"<< /Type /Catalog /Pages 2 0 R >>",
		fmt.Sprintf("<< /Type /Pages /Kids [%s] /Count %d >>", strings.Join(kids, " "), len(pages)),
		"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>",
		"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>",
	}
	for i, page := range pages {
		contentObj := 6 + 2*i
		objects = append(objects, fmt.Sprintf(
			"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %.2f %.2f] /Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents %d 0 R >>",
			pdfPageW, pdfPageH, contentObj))
		content := pdfPageContent(page, i+1, len(pages))
		objects = append(objects, fmt.Sprintf("<< /Length %d >>\nstream\n%s\nendstream", len(content), content))
	}

	var buf bytes.Buffer
	buf.WriteString("%PDF-1.4\n")
	offsets := make([]int, len(objects)+1)
	for i, obj := range objects {
		offsets[i+1] = buf.Len()
		fmt.Fprintf(&buf, "%d 0 obj\n%s\nendobj\n", i+1, obj)
	}
	xref := buf.Len()
	fmt.Fprintf(&buf, "xref\n0 %d\n0000000000 65535 f \n", len(objects)+1)
	for i := 1; i <= len(objects); i++ {
		fmt.Fprintf(&buf, "%010d 00000 n \n", offsets[i])
	}
	fmt.Fprintf(&buf, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(objects)+1, xref)
	return buf.Bytes()
}

// writePDFReport writes the manual PDF for env to path.
func writePDFReport(path string, env ScanReportEnvelope) error {
	return os.WriteFile(path, renderPDF(buildPDFLines(env)), 0644)
}
