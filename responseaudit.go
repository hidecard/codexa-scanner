package main

import (
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strings"
)

func auditHTTPResponse(resp *http.Response, body []byte, customRules *CustomRulesFile) []SecurityFinding {
	findings := make([]SecurityFinding, 0, 12)
	add := func(id, severity, title, description, recommendation, evidence string) {
		findings = append(findings, SecurityFinding{ID: id, Severity: severity, Title: title, Description: description, Recommendation: recommendation, Evidence: evidence})
	}
	secure := resp.Request != nil && resp.Request.URL.Scheme == "https"
	if !secure {
		add("https-not-enforced", "high", "Page is served over plain HTTP", "The final page URL is not protected by HTTPS; network observers may read or alter traffic.", "Enable HTTPS with a valid certificate and redirect HTTP requests to HTTPS.", resp.Request.URL.String())
	} else if resp.Header.Get("Strict-Transport-Security") == "" {
		add("hsts-missing", "medium", "HSTS header is missing", "HTTPS responses do not instruct browsers to prefer secure transport on future visits.", "After confirming HTTPS works for all subdomains, set an appropriate Strict-Transport-Security max-age and consider includeSubDomains.", "Strict-Transport-Security absent")
	}
	if resp.Header.Get("Content-Security-Policy") == "" {
		add("csp-missing", "medium", "Content Security Policy is missing", "No CSP was observed in the response; this removes a browser-side mitigation against injected content.", "Define a restrictive Content-Security-Policy based on the site's required resources; test in report-only mode first.", "Content-Security-Policy absent")
	} else {
		cspValue := strings.Join(resp.Header.Values("Content-Security-Policy"), ", ")
		findings = append(findings, auditCSPDirectives(cspValue)...)
	}
	csp := strings.ToLower(resp.Header.Get("Content-Security-Policy"))
	if resp.Header.Get("X-Frame-Options") == "" && !strings.Contains(csp, "frame-ancestors") {
		add("clickjacking-protection-missing", "medium", "Clickjacking protection is missing", "Neither X-Frame-Options nor CSP frame-ancestors was observed.", "Set Content-Security-Policy frame-ancestors; use X-Frame-Options for legacy browser support if needed.", "No frame-ancestors or X-Frame-Options")
	}
	if !strings.EqualFold(strings.TrimSpace(resp.Header.Get("X-Content-Type-Options")), "nosniff") {
		add("nosniff-missing", "low", "MIME sniffing protection is missing", "X-Content-Type-Options is absent or is not set to nosniff.", "Set X-Content-Type-Options: nosniff and serve accurate Content-Type values.", resp.Header.Get("X-Content-Type-Options"))
	}
	if resp.Header.Get("Referrer-Policy") == "" {
		add("referrer-policy-missing", "low", "Referrer-Policy is missing", "The response does not define a referrer policy.", "Set a policy such as strict-origin-when-cross-origin, adjusted to application requirements.", "Referrer-Policy absent")
	}
	if resp.Header.Get("Permissions-Policy") == "" {
		add("permissions-policy-missing", "info", "Permissions-Policy is missing", "No browser feature policy was observed.", "Consider disabling browser features the application does not need.", "Permissions-Policy absent")
	}
	for cookieIndex, cookie := range resp.Cookies() {
		findingSuffix := fmt.Sprintf("-%d", cookieIndex+1)
		if !cookie.Secure {
			severity := "medium"
			if !secure {
				severity = "high"
			}
			add("cookie-secure-missing"+findingSuffix, severity, "Cookie lacks Secure attribute", "A Set-Cookie value was returned without the Secure flag.", "Set Secure on cookies intended for HTTPS-only delivery.", cookie.Name)
		}
		if !cookie.HttpOnly {
			add("cookie-httponly-missing"+findingSuffix, "low", "Cookie lacks HttpOnly attribute", "A Set-Cookie value was returned without HttpOnly; client-side scripts may be able to read it.", "Set HttpOnly unless browser-side access is explicitly required.", cookie.Name)
		}
		if cookie.SameSite == 0 {
			add("cookie-samesite-missing"+findingSuffix, "low", "Cookie lacks an explicit SameSite policy", "A Set-Cookie value did not specify SameSite.", "Choose an explicit SameSite policy (Lax or Strict where compatible; None requires Secure).", cookie.Name)
		}
	}
	if secure && mixedContentRegex.Match(body) {
		add("mixed-content-reference", "medium", "HTTPS page references an HTTP resource", "The sampled HTML contains a resource src/poster URL using plain HTTP.", "Load active resources over HTTPS or remove the insecure reference.", "HTTP resource URL found in first 64 KiB of response")
	}
	if resp.Header.Get("X-Powered-By") != "" || resp.Header.Get("Server") != "" {
		evidence := strings.TrimSpace(resp.Header.Get("Server") + " " + resp.Header.Get("X-Powered-By"))
		add("technology-disclosure", "info", "Server technology headers are exposed", "Response headers disclose implementation details that may help fingerprint the stack.", "Remove unnecessary product/version tokens; this is informational and is not proof of a vulnerability.", evidence)
	}
	findings = append(findings, auditCORSPolicy(resp, resp.Request)...)
	findings = append(findings, auditDBErrorDisclosure(body)...)
	findings = append(findings, auditJWTPayloadClues(resp)...)

	// WAF Detection findings
	if _, _, wafDetections := fingerprintResponse(resp, body); len(wafDetections) > 0 {
		for _, waf := range wafDetections {
			severity := "info"
			if waf.Category == "WAF" {
				if waf.Confidence == "high" {
					severity = "medium"
				} else {
					severity = "low"
				}
			}
			evidenceParts := []string{}
			if len(waf.Headers) > 0 {
				evidenceParts = append(evidenceParts, "Headers: "+strings.Join(waf.Headers, ", "))
			}
			if len(waf.Cookies) > 0 {
				evidenceParts = append(evidenceParts, "Cookies: "+strings.Join(waf.Cookies, ", "))
			}
			if len(waf.BodyMatches) > 0 {
				evidenceParts = append(evidenceParts, "Body matches: "+strings.Join(waf.BodyMatches, ", "))
			}
			evidence := strings.Join(evidenceParts, "; ")
			if waf.Note != "" {
				evidence += "; " + waf.Note
			}
			add("waf-detection-"+sanitizeIDFragment(waf.Name), severity, waf.Name+" detected", "A "+waf.Category+" was detected: "+waf.Name, "Review WAF/CDN configuration; ensure it is properly tuned and does not leak sensitive information.", evidence)
		}
	}

	// Apply custom header rules
	if customRules != nil {
		for _, hr := range customRules.HeaderRules {
			if hr.Header != "" && hr.Match != "" {
				headerValue := resp.Header.Get(hr.Header)
				if headerValue != "" {
					matched, err := regexp.MatchString(hr.Match, headerValue)
					if err == nil && matched {
						severity := hr.Severity
						if severity == "" {
							severity = "medium"
						}
						add("custom-header-"+sanitizeIDFragment(hr.ID), severity, hr.Name, hr.Description, "Review the header configuration based on the custom rule.", fmt.Sprintf("Header %s matched pattern: %s", hr.Header, headerValue))
					}
				}
			}
		}
	}

	return findings
}

func auditCORSPolicy(resp *http.Response, request *http.Request) []SecurityFinding {
	if resp == nil {
		return nil
	}
	acao := strings.TrimSpace(resp.Header.Get("Access-Control-Allow-Origin"))
	acac := strings.EqualFold(strings.TrimSpace(resp.Header.Get("Access-Control-Allow-Credentials")), "true")
	if acao == "" {
		return nil
	}
	findings := make([]SecurityFinding, 0, 3)
	if acao == "*" && acac {
		findings = append(findings, SecurityFinding{
			ID:             "cors-wildcard-credentials",
			Severity:       "high",
			Title:          "CORS allows wildcard origin with credentials",
			Description:    "Access-Control-Allow-Origin is '*' while Access-Control-Allow-Credentials is true. Browsers block this combination, but it indicates a misconfigured cross-origin policy.",
			Recommendation: "Set a specific trusted origin for Access-Control-Allow-Origin when credentials are required, and avoid wildcard origins with credentials.",
			Evidence:       "Access-Control-Allow-Origin: *; Access-Control-Allow-Credentials: true",
		})
		return findings
	}
	if acao == "*" {
		findings = append(findings, SecurityFinding{
			ID:             "cors-wildcard-origin",
			Severity:       "info",
			Title:          "CORS allows any origin",
			Description:    "Access-Control-Allow-Origin is '*', allowing cross-origin reads from any origin for responses eligible under CORS rules.",
			Recommendation: "Restrict allowed origins to trusted domains if the response contains non-public data or authenticated operations.",
			Evidence:       "Access-Control-Allow-Origin: *",
		})
		return findings
	}
	reqOrigin := ""
	if request != nil {
		reqOrigin = strings.TrimSpace(request.Header.Get("Origin"))
	}
	varyHasOrigin := strings.Contains(strings.ToLower(resp.Header.Get("Vary")), "origin")
	if reqOrigin != "" && strings.EqualFold(acao, reqOrigin) && !varyHasOrigin {
		sev := "medium"
		desc := "Access-Control-Allow-Origin echoes the request Origin without Vary: Origin. This can indicate unsafe origin reflection if the server does not strictly validate an allowlist."
		if acac {
			sev = "high"
			desc = "Access-Control-Allow-Origin echoes the request Origin with credentials enabled and without Vary: Origin. This is a strong passive clue of unsafe CORS origin reflection."
		}
		findings = append(findings, SecurityFinding{
			ID:             "cors-origin-reflection",
			Severity:       sev,
			Title:          "CORS origin reflection clue (passive)",
			Description:    desc,
			Recommendation: "Validate request origins against an explicit allowlist, return a fixed trusted origin (not arbitrary reflection), and include Vary: Origin when responses differ by origin.",
			Evidence:       "Observed ACAO echoed request Origin; Vary did not include Origin",
		})
	}
	return findings
}

func auditDBErrorDisclosure(body []byte) []SecurityFinding {
	if len(body) == 0 {
		return nil
	}
	sample := body
	if len(sample) > 8192 {
		sample = sample[:8192]
	}
	lower := strings.ToLower(string(sample))
	patterns := []struct {
		id    string
		match string
		label string
	}{
		{"db-error-sql-syntax", "sql syntax", "SQL syntax error"},
		{"db-error-mysql", "mysql_fetch", "MySQL error string"},
		{"db-error-postgres", "pg::syntaxerror", "PostgreSQL syntax error"},
		{"db-error-oracle", "ora-", "Oracle error code"},
		{"db-error-sqlite", "sqlite3::sqlexception", "SQLite exception"},
		{"db-error-sqlstate", "sqlstate[", "SQLSTATE error"},
		{"db-error-pdo", "pdoexception", "PDO exception"},
		{"db-error-mongodb", "mongoerror", "MongoDB error"},
	}
	for _, p := range patterns {
		idx := strings.Index(lower, p.match)
		if idx < 0 {
			continue
		}
		start := idx - 40
		if start < 0 {
			start = 0
		}
		end := idx + len(p.match) + 60
		if end > len(sample) {
			end = len(sample)
		}
		snippet := strings.Join(strings.Fields(string(sample[start:end])), " ")
		if len(snippet) > 160 {
			snippet = snippet[:160] + "..."
		}
		return []SecurityFinding{{
			ID:             p.id,
			Severity:       "medium",
			Title:          "Possible database error disclosure in response",
			Description:    "The sampled response body contains text resembling a database error (" + p.label + "). This may expose internal query or schema details.",
			Recommendation: "Return generic error messages to clients and log detailed database errors server-side only.",
			Evidence:       snippet,
		}}
	}
	return nil
}

func auditJWTPayloadClues(resp *http.Response) []SecurityFinding {
	if resp == nil {
		return nil
	}
	candidates := make([]string, 0, 4)
	for _, values := range resp.Header {
		for _, v := range values {
			candidates = append(candidates, v)
		}
	}
	for _, c := range resp.Cookies() {
		if c != nil && c.Value != "" {
			candidates = append(candidates, c.Value)
		}
	}
	for _, cand := range candidates {
		for _, token := range extractJWTCandidates(cand) {
			if finding, ok := inspectJWTClue(token); ok {
				return []SecurityFinding{finding}
			}
		}
	}
	return nil
}

func extractJWTCandidates(s string) []string {
	out := make([]string, 0, 2)
	for _, part := range strings.FieldsFunc(s, func(r rune) bool {
		return r == ' ' || r == ';' || r == ',' || r == '"' || r == '\'' || r == '(' || r == ')' || r == '\t' || r == '\n' || r == '\r'
	}) {
		if strings.HasPrefix(part, "Bearer ") {
			part = strings.TrimPrefix(part, "Bearer ")
		}
		if strings.Count(part, ".") != 2 || !strings.HasPrefix(part, "eyJ") {
			continue
		}
		out = append(out, part)
		if len(out) >= 3 {
			break
		}
	}
	return out
}

func inspectJWTClue(token string) (SecurityFinding, bool) {
	parts := strings.Split(token, ".")
	if len(parts) != 2+1 {
		return SecurityFinding{}, false
	}
	decode := func(seg string) ([]byte, error) {
		if m := len(seg) % 4; m != 0 {
			seg += strings.Repeat("=", 4-m)
		}
		seg = strings.ReplaceAll(seg, "-", "+")
		seg = strings.ReplaceAll(seg, "_", "/")
		return base64.StdEncoding.DecodeString(seg)
	}
	headerBytes, err := decode(parts[0])
	if err != nil {
		return SecurityFinding{}, false
	}
	payloadBytes, err := decode(parts[1])
	if err != nil {
		return SecurityFinding{}, false
	}
	var header map[string]any
	var payload map[string]any
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		return SecurityFinding{}, false
	}
	if err := json.Unmarshal(payloadBytes, &payload); err != nil {
		return SecurityFinding{}, false
	}
	alg, _ := header["alg"].(string)
	_, hasExp := payload["exp"]
	_, hasNbf := payload["nbf"]
	if strings.EqualFold(strings.TrimSpace(alg), "none") {
		return SecurityFinding{
			ID:             "jwt-alg-none",
			Severity:       "high",
			Title:          "JWT header indicates alg:none",
			Description:    "A JWT observed in response headers/cookies declares algorithm 'none' in its header metadata. This is a common misconfiguration clue (passive decode only; signature not verified).",
			Recommendation: "Reject tokens with alg 'none' server-side and require a strong signing algorithm (e.g., RS256/ES256/HS256 as appropriate).",
			Evidence:       "Decoded JWT header alg=none (token value redacted)",
		}, true
	}
	if !hasExp && !hasNbf {
		return SecurityFinding{
			ID:             "jwt-missing-exp",
			Severity:       "info",
			Title:          "JWT payload has no exp/nbf claim",
			Description:    "A JWT observed in response headers/cookies does not include 'exp' or 'nbf' claims in decoded payload metadata. This may indicate long-lived tokens depending on context (passive decode only).",
			Recommendation: "Include appropriate expiration (exp) and, where relevant, not-before (nbf) claims and enforce them server-side.",
			Evidence:       "Decoded JWT payload missing exp/nbf (token value redacted)",
		}, true
	}
	return SecurityFinding{}, false
}

func auditCSPDirectives(raw string) []SecurityFinding {
	directives := parseCSPDirectives(raw)
	if len(directives) == 0 {
		return nil
	}
	findings := make([]SecurityFinding, 0, 4)
	add := func(id, severity, title, description, recommendation, evidence string) {
		findings = append(findings, SecurityFinding{ID: id, Severity: severity, Title: title, Description: description, Recommendation: recommendation, Evidence: evidence})
	}
	scriptSources := cspDirectiveSources(directives, "script-src", "default-src")
	if hasCSPToken(scriptSources, "'unsafe-inline'") {
		add("csp-script-unsafe-inline", "medium", "CSP allows unsafe inline scripts", "script-src (or default-src fallback) includes 'unsafe-inline', which weakens protection against injected scripts.", "Avoid 'unsafe-inline' for scripts where possible; prefer nonces/hashes and refactor inline handlers.", "Directive allows: 'unsafe-inline'")
	}
	if hasCSPToken(scriptSources, "'unsafe-eval'") {
		add("csp-script-unsafe-eval", "medium", "CSP allows unsafe script evaluation", "script-src (or default-src fallback) includes 'unsafe-eval', which permits string-to-code APIs.", "Remove 'unsafe-eval' unless strictly required and isolate any remaining dynamic evaluation.", "Directive allows: 'unsafe-eval'")
	}
	if hasCSPToken(scriptSources, "*") {
		add("csp-script-wildcard-source", "medium", "CSP script sources include a wildcard", "script-src (or default-src fallback) allows '*', which broadly permits script origins.", "Restrict script-src to specific trusted origins and avoid wildcard script sources.", "Directive allows: *")
	}
	if _, ok := directives["default-src"]; !ok {
		add("csp-default-src-missing", "info", "CSP has no default-src directive", "No default-src directive was observed; unspecified fetch directives do not inherit a restrictive baseline.", "Consider adding a restrictive default-src (for example 'self' or 'none') and override only required directives.", "Observed directives: "+cspDirectiveNames(directives))
	}
	if !hasCSPDirective(directives, "object-src") && !cspDirectiveRestrictsObjects(directives) {
		add("csp-object-src-missing", "info", "CSP does not restrict object sources", "No object-src directive or restrictive default-src baseline was observed for plugin/object embeddings.", "Consider setting object-src 'none' unless plugins are explicitly required.", "Observed directives: "+cspDirectiveNames(directives))
	}
	if !hasCSPDirective(directives, "base-uri") {
		add("csp-base-uri-missing", "info", "CSP does not define base-uri", "No base-uri directive was observed; this leaves document base URL changes less constrained.", "Consider setting base-uri to trusted origins (often 'self' or 'none') based on application needs.", "Observed directives: "+cspDirectiveNames(directives))
	}
	return findings
}

func parseCSPDirectives(raw string) map[string][]string {
	out := make(map[string][]string)
	for _, part := range strings.Split(raw, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		fields := strings.Fields(part)
		if len(fields) == 0 {
			continue
		}
		name := strings.ToLower(fields[0])
		if name == "" {
			continue
		}
		values := make([]string, 0, len(fields)-1)
		for _, value := range fields[1:] {
			values = append(values, strings.ToLower(value))
		}
		out[name] = values
	}
	return out
}

func cspDirectiveSources(directives map[string][]string, names ...string) []string {
	for _, name := range names {
		if values, ok := directives[name]; ok {
			return values
		}
	}
	return nil
}

func hasCSPDirective(directives map[string][]string, name string) bool {
	_, ok := directives[name]
	return ok
}

func hasCSPToken(values []string, token string) bool {
	token = strings.ToLower(token)
	for _, value := range values {
		if value == token {
			return true
		}
	}
	return false
}

func cspDirectiveRestrictsObjects(directives map[string][]string) bool {
	values, ok := directives["default-src"]
	if !ok {
		return false
	}
	return hasCSPToken(values, "'none'") || hasCSPToken(values, "'self'")
}

func cspDirectiveNames(directives map[string][]string) string {
	if len(directives) == 0 {
		return "(none)"
	}
	names := make([]string, 0, len(directives))
	for name := range directives {
		names = append(names, name)
	}
	sort.Strings(names)
	return strings.Join(names, ", ")
}

func gradeFindings(findings []SecurityFinding) (int, string) {
	score := 0
	for _, finding := range findings {
		switch finding.Severity {
		case "critical":
			score += 40
		case "high":
			score += 25
		case "medium":
			score += 15
		case "low":
			score += 5
		default:
			score++
		}
	}
	if score > 100 {
		score = 100
	}
	switch {
	case score == 0:
		return score, "A+"
	case score <= 10:
		return score, "A"
	case score <= 25:
		return score, "B"
	case score <= 50:
		return score, "C"
	case score <= 75:
		return score, "D"
	default:
		return score, "F"
	}
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "TLS 1.0"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	default:
		return "Unknown"
	}
}
