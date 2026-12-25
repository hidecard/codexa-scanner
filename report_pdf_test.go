package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestManualPDFHeaderFooterAndText(t *testing.T) {
	input := `[{"url":"https://example.test","statusCode":200,"grade":"B","riskScore":25,"findings":[{"severity":"high","title":"Missing CSP (strict)","description":"No policy \\ header","recommendation":"Add a policy","evidence":"header absent"}],"error":""}]`
	env, _, err := prepareScanReportEnvelope("http_security_audit.pdf", input, nil)
	if err != nil {
		t.Fatalf("prepare: %v", err)
	}
	path := filepath.Join(t.TempDir(), "report.pdf")
	if err := writePDFReport(path, env); err != nil {
		t.Fatalf("writePDFReport: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	s := string(data)
	if !strings.HasPrefix(s, "%PDF-1.4") {
		t.Fatalf("expected %%PDF header, got %q", s[:min(16, len(s))])
	}
	if !strings.HasSuffix(strings.TrimSpace(s), "%%EOF") {
		t.Fatalf("expected %%%%EOF trailer, got tail %q", s[max(0, len(s)-32):])
	}
	for _, want := range []string{
		"Codexa Scanner", "Generated:", "Severity Breakdown", "High: 1",
		"https://example.test", "[HIGH] Missing CSP \\(strict\\)",
		"Remediation: Add a policy", "Page 1 of 1",
		"Text encoding limitation:", "[non-Latin text]. Use the JSON export",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("PDF missing %q", want)
		}
	}
	if !strings.Contains(s, `No policy \\ header`) {
		t.Errorf("backslash was not escaped in PDF text")
	}
}

func TestManualPDFMultiPageHistory(t *testing.T) {
	var entries strings.Builder
	entries.WriteString("[")
	for i := 0; i < 120; i++ {
		if i > 0 {
			entries.WriteString(",")
		}
		fmt.Fprintf(&entries, `{"id":%d,"scanType":"http","target":"host-%03d.example.test","createdAt":"2026-12-%02dT00:00:00Z","result":"{}"}`,
			i+1, i, i%28+1)
	}
	entries.WriteString("]")
	env, _, err := prepareScanReportEnvelope("scan_history.pdf", entries.String(), nil)
	if err != nil {
		t.Fatalf("prepare: %v", err)
	}
	pdf := string(renderPDF(buildPDFLines(env)))
	if got := strings.Count(pdf, "/Type /Page "); got < 2 {
		t.Fatalf("expected multi-page PDF, got %d page objects", got)
	}
	if !strings.Contains(pdf, "History Entries") || !strings.Contains(pdf, "host-119.example.test") {
		t.Errorf("history target/date detail missing from PDF")
	}
	if !strings.Contains(pdf, "2026-12-") {
		t.Errorf("history dates missing from PDF")
	}
}

func TestWrapAndEscapePDFText(t *testing.T) {
	long := strings.Repeat("word ", 40) + strings.Repeat("x", 120)
	for _, line := range wrapPDFText(long, 40) {
		if len([]rune(line)) > 40 {
			t.Fatalf("wrapped line too long (%d): %q", len([]rune(line)), line)
		}
	}
	if got := escapePDFString(`a(b)c\d`); got != `a\(b\)c\\d` {
		t.Fatalf("escapePDFString = %q", got)
	}
	// Myanmar text is honestly marked, never emitted as raw glyphs.
	got := sanitizeForPDF("target မြန်မာ end")
	if got != "target [non-Latin text] end" {
		t.Fatalf("sanitizeForPDF Myanmar = %q", got)
	}
	if strings.Contains(escapePDFString("မြန်မာ"), "မြ") {
		t.Fatalf("raw Myanmar bytes leaked into PDF string")
	}
}
