package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ==========================================
// 2. BULK HTTP SECURITY & TECH ANALYZER
// ==========================================

type WAFDetection struct {
	Name        string   `json:"name"`
	Category    string   `json:"category"`
	Headers     []string `json:"headers,omitempty"`
	Cookies     []string `json:"cookies,omitempty"`
	BodyMatches []string `json:"bodyMatches,omitempty"`
	StatusCodes []int    `json:"statusCodes,omitempty"`
	Confidence  string   `json:"confidence"`
	Note        string   `json:"note,omitempty"`
}

type BulkHeaderResult struct {
	URL             string                `json:"url"`
	FinalURL        string                `json:"finalUrl"`
	Assessment      string                `json:"assessment,omitempty"`
	Redirects       []RedirectHop         `json:"redirects,omitempty"`
	StatusCode      int                   `json:"statusCode"`
	Title           string                `json:"title"`
	Server          string                `json:"server"`
	PoweredBy       string                `json:"poweredBy"`
	Technologies    []string              `json:"technologies"`
	EdgeServices    []string              `json:"edgeServices"`
	WAFDetections   []WAFDetection        `json:"wafDetections,omitempty"`
	Grade           string                `json:"grade"`
	RiskScore       int                   `json:"riskScore"`
	Missing         []string              `json:"missing"`
	Present         map[string]string     `json:"present"`
	TLS             *TLSDetails           `json:"tls,omitempty"`
	SecurityTxt     *WebResourceInspector `json:"securityTxt,omitempty"`
	RobotsTxt       *WebResourceInspector `json:"robotsTxt,omitempty"`
	GraphQL         *WebResourceInspector `json:"graphql,omitempty"`
	Swagger         *WebResourceInspector `json:"swagger,omitempty"`
	OpenAPI         *WebResourceInspector `json:"openapi,omitempty"`
	CloudStorage    []CloudStorageFinding `json:"cloudStorage,omitempty"`
	RateLimitAudit  *RateLimitAuditResult `json:"rateLimitAudit,omitempty"`
	WebhookOAuth    *WebhookOAuthAudit    `json:"webhookOAuth,omitempty"`
	AttackSurface   *AttackSurfaceSummary `json:"attackSurface,omitempty"`
	ClientSideAudit *ClientSideAudit      `json:"clientSideAudit,omitempty"`
	ConfigLeaks     []ConfigLeakFinding   `json:"configLeaks,omitempty"`
	Findings        []SecurityFinding     `json:"findings"`
	AdvisoryMatches []AdvisoryMatch       `json:"advisoryMatches,omitempty"`
	Error           string                `json:"error"`
}

type WebResourceInspector struct {
	URL        string `json:"url"`
	StatusCode int    `json:"statusCode"`
	Found      bool   `json:"found"`
	Body       string `json:"body,omitempty"`
	Error      string `json:"error,omitempty"`
	Note       string `json:"note,omitempty"`
}

// CloudStorageFinding captures publicly listable cloud storage bucket exposure.
type CloudStorageFinding struct {
	URL         string `json:"url"`
	Provider    string `json:"provider"`
	Bucket      string `json:"bucket,omitempty"`
	Listable    bool   `json:"listable"`
	StatusCode  int    `json:"statusCode"`
	Error       string `json:"error,omitempty"`
	Evidence    string `json:"evidence,omitempty"`
	Remediation string `json:"remediation,omitempty"`
}

// RateLimitAuditResult captures rate-limiting and cache-control header posture.
type RateLimitAuditResult struct {
	HasRateLimitHeaders bool   `json:"hasRateLimitHeaders"`
	RateLimitHeaders    string `json:"rateLimitHeaders,omitempty"`
	HasRetryAfter       bool   `json:"hasRetryAfter"`
	RetryAfter          string `json:"retryAfter,omitempty"`
	CacheControl        string `json:"cacheControl,omitempty"`
	MissingNoStore      bool   `json:"missingNoStore"`
	IsSensitiveEndpoint bool   `json:"isSensitiveEndpoint"`
	Note                string `json:"note,omitempty"`
}

// WebhookOAuthAudit captures exposed webhook URLs and OAuth configuration parameters.
type WebhookOAuthAudit struct {
	Webhooks []WebhookFinding `json:"webhooks,omitempty"`
	OAuth    []OAuthFinding   `json:"oauth,omitempty"`
}

// ConfigLeakFinding captures leaked frontend configuration (API keys, project IDs, etc.) from known config endpoints.
type ConfigLeakFinding struct {
	Endpoint    string `json:"endpoint"`
	Provider    string `json:"provider"`
	Key         string `json:"key"`
	Redacted    string `json:"redacted"`
	Severity    string `json:"severity"`
	Description string `json:"description"`
}

type WebhookFinding struct {
	Platform string `json:"platform"`
	URL      string `json:"url"`
	Redacted string `json:"redacted"`
	Note     string `json:"note,omitempty"`
}

type OAuthFinding struct {
	Parameter string `json:"parameter"`
	Value     string `json:"value,omitempty"`
	Redacted  string `json:"redacted"`
	Context   string `json:"context,omitempty"`
	Note      string `json:"note,omitempty"`
}

// AttackSurfaceSummary captures passive page form, parameter, and storage surface mapping.
type AttackSurfaceSummary struct {
	Forms             []FormFinding         `json:"forms,omitempty"`
	QueryParameters   []QueryParamFinding   `json:"queryParameters,omitempty"`
	ThirdPartyScripts []ScriptOriginFinding `json:"thirdPartyScripts,omitempty"`
	StorageKeys       []StorageKeyFinding   `json:"storageKeys,omitempty"`
}

type FormFinding struct {
	Action  string         `json:"action"`
	Method  string         `json:"method"`
	Inputs  []InputFinding `json:"inputs,omitempty"`
	IsLogin bool           `json:"isLogin"`
	Context string         `json:"context,omitempty"`
}

type InputFinding struct {
	Name         string `json:"name"`
	Type         string `json:"type"`
	Autocomplete string `json:"autocomplete,omitempty"`
}

type QueryParamFinding struct {
	Name   string `json:"name"`
	Source string `json:"source"` // "url", "form", "js"
}

type ScriptOriginFinding struct {
	Origin       string `json:"origin"`
	IsThirdParty bool   `json:"isThirdParty"`
	URL          string `json:"url"`
}

type StorageKeyFinding struct {
	Type   string `json:"type"` // "localStorage", "sessionStorage"
	Key    string `json:"key"`
	Source string `json:"source"` // "js", "html"
}

// ClientSideClue captures bounded, redacted client-side exposure indicators.
type ClientSideClue struct {
	Kind       string `json:"kind"`
	Value      string `json:"value,omitempty"`
	Context    string `json:"context,omitempty"`
	ScriptURL  string `json:"scriptUrl,omitempty"`
	Line       int    `json:"line,omitempty"`
	Note       string `json:"note,omitempty"`
	Reachable  *bool  `json:"reachable,omitempty"`
	StatusCode int    `json:"statusCode,omitempty"`
}

// ClientSideAudit summarizes bounded passive JS/bundle and parameter reflection checks.
type ClientSideAudit struct {
	ScriptsFetched      int              `json:"scriptsFetched"`
	ScriptsScanned      int              `json:"scriptsScanned"`
	Truncated           bool             `json:"truncated,omitempty"`
	SecretFindings      []ClientSideClue `json:"secretFindings,omitempty"`
	SourceMapClues      []ClientSideClue `json:"sourceMapClues,omitempty"`
	EndpointClues       []ClientSideClue `json:"endpointClues,omitempty"`
	DOMSinks            []ClientSideClue `json:"domSinks,omitempty"`
	ReflectedParamProbe *ClientSideClue  `json:"reflectedParamProbe,omitempty"`
	Notes               []string         `json:"notes,omitempty"`
}

// SecurityTxtGenerator represents a security.txt template configuration.
type SecurityTxtGenerator struct {
	Contact            string `json:"contact"`                      // mailto: or tel: or URL
	Expires            string `json:"expires,omitempty"`            // ISO 8601 date
	Encryption         string `json:"encryption,omitempty"`         // URL to PGP key
	Acknowledgments    string `json:"acknowledgments,omitempty"`    // URL to hall of fame
	PreferredLanguages string `json:"preferredLanguages,omitempty"` // comma-separated
	Canonical          string `json:"canonical,omitempty"`          // canonical URL
	Policy             string `json:"policy,omitempty"`             // URL to disclosure policy
	Hiring             string `json:"hiring,omitempty"`             // URL to hiring page
}

// GenerateSecurityTxt creates an RFC 9116 compliant security.txt content.
func (g *SecurityTxtGenerator) GenerateSecurityTxt() string {
	var lines []string

	if g.Contact != "" {
		lines = append(lines, "Contact: "+g.Contact)
	}
	if g.Expires != "" {
		lines = append(lines, "Expires: "+g.Expires)
	}
	if g.Encryption != "" {
		lines = append(lines, "Encryption: "+g.Encryption)
	}
	if g.Acknowledgments != "" {
		lines = append(lines, "Acknowledgments: "+g.Acknowledgments)
	}
	if g.PreferredLanguages != "" {
		lines = append(lines, "Preferred-Languages: "+g.PreferredLanguages)
	}
	if g.Canonical != "" {
		lines = append(lines, "Canonical: "+g.Canonical)
	}
	if g.Policy != "" {
		lines = append(lines, "Policy: "+g.Policy)
	}
	if g.Hiring != "" {
		lines = append(lines, "Hiring: "+g.Hiring)
	}

	// Add bilingual guidance comments
	lines = append(lines, "")
	lines = append(lines, "# ---")
	lines = append(lines, "# Generated by Codexa Scanner")
	lines = append(lines, "# Myanmar guidance: security.txt ရေးသားနည်းနဲ့ vulnerability disclosure policy ထည့်သွင်းရန်")
	lines = append(lines, "# English guidance: Include this file at /.well-known/security.txt for vulnerability disclosure")
	lines = append(lines, "# See RFC 9116: https://www.rfc-editor.org/rfc/rfc9116")
	lines = append(lines, "# Codexa Scanner: https://arkaryan.net/")

	return strings.Join(lines, "\n") + "\n"
}

// GenerateSecurityTxtFromWorkspace creates a security.txt template using workspace defaults.
func (a *App) GenerateSecurityTxtFromWorkspace(workspaceID int64) (*SecurityTxtGenerator, string) {
	// Default values - in a real implementation, these would come from workspace settings
	gen := &SecurityTxtGenerator{
		Contact:            "mailto:security@example.com",
		Expires:            time.Now().AddDate(1, 0, 0).Format(time.RFC3339),
		PreferredLanguages: "en, my",
		Canonical:          "https://example.com/.well-known/security.txt",
	}
	content := gen.GenerateSecurityTxt()
	return gen, content
}

type RedirectHop struct {
	From       string `json:"from"`
	To         string `json:"to"`
	StatusCode int    `json:"statusCode"`
}

type TLSDetails struct {
	Version             string    `json:"version"`
	CipherSuite         string    `json:"cipherSuite"`
	Subject             string    `json:"subject"`
	Issuer              string    `json:"issuer"`
	ExpiresAt           time.Time `json:"expiresAt"`
	DaysRemaining       int       `json:"daysRemaining"`
	Verified            bool      `json:"verified"`
	VerificationSummary string    `json:"verificationSummary,omitempty"`
	ChainSubjects       []string  `json:"chainSubjects,omitempty"`
	NotBefore           time.Time `json:"notBefore,omitempty"`
	SANCount            int       `json:"sanCount,omitempty"`
}

type SecurityFinding struct {
	ID             string `json:"id"`
	Severity       string `json:"severity"`
	Title          string `json:"title"`
	Description    string `json:"description"`
	Recommendation string `json:"recommendation"`
	Evidence       string `json:"evidence,omitempty"`
}

var titleRegex = regexp.MustCompile(`(?i)<title[^>]*>(.*?)</title>`)
var mixedContentRegex = regexp.MustCompile(`(?i)(?:src|poster)\s*=\s*["']http://`)
var scriptSrcRegex = regexp.MustCompile(`(?is)<script\b[^>]*\bsrc\s*=\s*["']([^"']+)["'][^>]*>`)
var sourceMapRegex = regexp.MustCompile(`(?m)//[#@]\s*sourceMappingURL\s*=\s*(\S+)`)
var domSinkRegex = regexp.MustCompile(`\b(dangerouslySetInnerHTML|innerHTML|outerHTML|document\.write|eval)\b`)
var apiPathRegex = regexp.MustCompile(`(?i)(?:^|["'\(\s])(/(?:api|v1|v2|v3|trpc|graphql)(?:/[A-Za-z0-9._~\-/%]*)?)`)
var baasHostRegex = regexp.MustCompile(`(?i)\b([a-z0-9-]+\.supabase\.co|[a-z0-9-]+\.firebaseio\.com|[a-z0-9.-]+\.s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com|s3\.amazonaws\.com/[a-z0-9.\-]+)\b`)

const (
	webAuditAssessmentLabel       = "Bounded active HTTP requests (main GET, redirects, resource inspectors, and optional bounded client-side probes) with passive response analysis"
	maxClientScripts              = 5
	maxClientScriptBytes    int64 = 512 * 1024
	reflectedProbeMarker          = "codexa_probe_123"
)

func parseTargetRules(raw string) []string {
	var rules []string
	scanner := bufio.NewScanner(strings.NewReader(raw))
	scanner.Buffer(make([]byte, 1024), 64*1024)
	seen := map[string]bool{}
	for scanner.Scan() {
		line := strings.TrimSpace(strings.SplitN(scanner.Text(), "#", 2)[0])
		if line == "" {
			continue
		}
		if u, err := url.Parse(line); err == nil && u.Hostname() != "" {
			line = u.Hostname()
		}
		line = strings.Trim(strings.ToLower(line), ".")
		if line == "" || strings.ContainsAny(line, "/\\\r\n") || seen[line] {
			continue
		}
		seen[line] = true
		rules = append(rules, line)
	}
	return rules
}

func targetMatchesRule(rawTarget string, rule string) bool {
	u, err := url.Parse(strings.TrimSpace(rawTarget))
	if err != nil || u.Hostname() == "" {
		return false
	}
	host := strings.Trim(strings.ToLower(u.Hostname()), ".")
	rule = strings.Trim(strings.ToLower(rule), ".")
	if strings.HasPrefix(rule, "*.") {
		return strings.HasSuffix(host, rule[1:]) && host != strings.TrimPrefix(rule, "*.")
	}
	return host == rule
}

func filterBulkTargets(rawInput, scopeInput, excludeInput string) []string {
	scopeRules := parseTargetRules(scopeInput)
	excludeRules := parseTargetRules(excludeInput)
	var urls []string
	scanner := bufio.NewScanner(strings.NewReader(rawInput))
	scanner.Buffer(make([]byte, 1024), 64*1024)
	seen := map[string]bool{}
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || seen[line] {
			continue
		}
		if len(scopeRules) > 0 {
			inScope := false
			for _, rule := range scopeRules {
				if targetMatchesRule(line, rule) {
					inScope = true
					break
				}
			}
			if !inScope {
				continue
			}
		}
		excluded := false
		for _, rule := range excludeRules {
			if targetMatchesRule(line, rule) {
				excluded = true
				break
			}
		}
		if excluded {
			continue
		}
		seen[line] = true
		urls = append(urls, line)
		if len(urls) >= 100 {
			break
		}
	}
	return urls
}

func (a *App) AnalyzeBulkURLs(rawInput string, concurrency int, allowPrivateTargets bool, requestDelayMs int, rps int, jitterMs int, userAgent string, timeoutSeconds int, customHeaders map[string]string, proxyURL string, scopeInput string, excludeInput string, customRules *CustomRulesFile) []BulkHeaderResult {
	urls := filterBulkTargets(rawInput, scopeInput, excludeInput)

	if len(urls) == 0 {
		return nil
	}
	if concurrency <= 0 {
		concurrency = 10
	}
	if concurrency > 20 {
		concurrency = 20
	}
	if requestDelayMs < 0 {
		requestDelayMs = 0
	}
	if requestDelayMs > 5000 {
		requestDelayMs = 5000
	}
	rate := ScanRateControl{RPS: rps, JitterMs: jitterMs}.normalized()
	profile := resolveHTTPRequestProfile(HTTPRequestProfile{UserAgent: userAgent, TimeoutSeconds: timeoutSeconds, CustomHeaders: customHeaders, ProxyURL: proxyURL})

	secHeaders := []string{
		"Strict-Transport-Security",
		"Content-Security-Policy",
		"X-Frame-Options",
		"X-Content-Type-Options",
		"Referrer-Policy",
		"Permissions-Policy",
	}

	results := make([]BulkHeaderResult, len(urls))
	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup
	ctx := a.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	var gateMu sync.Mutex
	var last time.Time
	nextSlot := func() bool {
		gateMu.Lock()
		defer gateMu.Unlock()
		t, ok := a.waitForRateSlot(ctx, last, rate)
		last = t
		return ok
	}

	for idx, rawURL := range urls {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(i int, target string) {
			defer wg.Done()
			defer func() { <-sem }()
			if !nextSlot() {
				inputURL := analysisURLForDisplay(target)
				results[i] = BulkHeaderResult{URL: inputURL, FinalURL: inputURL, Assessment: webAuditAssessmentLabel, Redirects: []RedirectHop{}, Error: "Scan paused/stopped before request"}
				return
			}
			if requestDelayMs > 0 {
				select {
				case <-ctx.Done():
					inputURL := analysisURLForDisplay(target)
					results[i] = BulkHeaderResult{URL: inputURL, FinalURL: inputURL, Assessment: webAuditAssessmentLabel, Redirects: []RedirectHop{}, Error: "Scan stopped"}
					return
				case <-time.After(time.Duration(requestDelayMs) * time.Millisecond):
				}
			}
			client, err := newScopedHTTPClientWithProfile(target, allowPrivateTargets, net.DefaultResolver, profile)
			if err != nil {
				inputURL := analysisURLForDisplay(target)
				results[i] = BulkHeaderResult{URL: inputURL, FinalURL: inputURL, Assessment: webAuditAssessmentLabel, Redirects: []RedirectHop{}, Error: err.Error()}
				return
			}
			results[i] = analyzeURL(target, client, secHeaders, profile, customRules)
			client.CloseIdleConnections()
		}(idx, rawURL)
	}

	wg.Wait()
	for _, res := range results {
		targetKey := res.URL
		if targetKey == "" {
			targetKey = res.FinalURL
		}
		targetKey = redactHistoryTarget(targetKey)
		if targetKey != "" {
			if err := a.saveHistory("http", targetKey, res, 0); err != nil {
				log.Printf("Codexa Scanner: saving HTTP target history: %v", err)
			}
		}
	}
	if err := a.saveHistory("http-bulk", fmt.Sprintf("bulk HTTP (%d targets)", len(urls)), results, 0); err != nil {
		log.Printf("Codexa Scanner: saving HTTP scan history: %v", err)
	}
	return results
}

func analyzeURL(target string, client *http.Client, secHeaders []string, profile HTTPRequestProfile, customRules *CustomRulesFile) BulkHeaderResult {
	inputURL, parsed, _, err := parseHTTPAnalysisURL(target)
	if err != nil {
		return BulkHeaderResult{URL: inputURL, Assessment: webAuditAssessmentLabel, Redirects: []RedirectHop{}, Error: err.Error()}
	}
	result := BulkHeaderResult{URL: inputURL, FinalURL: inputURL, Assessment: webAuditAssessmentLabel, Redirects: []RedirectHop{}, Present: make(map[string]string), Findings: []SecurityFinding{}}
	req, err := http.NewRequest(http.MethodGet, parsed.String(), nil)
	if err != nil {
		result.Error = "Invalid URL."
		result.Assessment = webAuditAssessmentLabel
		return result
	}
	ua := profile.resolvedUserAgent()
	req.Header.Set("User-Agent", ua)
	req.Header.Set("Origin", "https://probe.codexa.invalid")
	for name, value := range profile.CustomHeaders {
		req.Header.Set(name, value)
	}
	resp, err := client.Do(req)
	result.Redirects = snapshotRedirectHops(client)
	if err != nil {
		result.Error = httpAnalysisErrorMessage(err)
		var certErr x509.UnknownAuthorityError
		var hostnameErr x509.HostnameError
		var invalidErr x509.CertificateInvalidError
		switch {
		case errors.As(err, &certErr):
			result.Findings = append(result.Findings, SecurityFinding{ID: "tls-untrusted", Severity: "high", Title: "TLS certificate is not trusted", Description: "The system trust store rejected the remote certificate.", Recommendation: "Install a certificate issued by a trusted CA and serve the complete certificate chain."})
		case errors.As(err, &hostnameErr):
			result.Findings = append(result.Findings, SecurityFinding{ID: "tls-hostname", Severity: "high", Title: "TLS certificate hostname mismatch", Description: "The certificate does not match the requested hostname.", Recommendation: "Issue and serve a certificate whose subject alternative names include this hostname."})
		case errors.As(err, &invalidErr):
			result.Findings = append(result.Findings, SecurityFinding{ID: "tls-invalid", Severity: "high", Title: "TLS certificate is invalid", Description: "The system trust store rejected the certificate validity or constraints.", Recommendation: "Renew or correctly configure the certificate and its chain."})
		}
		inspectBase := *parsed
		inspectBase.Path = ""
		inspectBase.RawPath = ""
		inspectBase.RawQuery = ""
		inspectBase.Fragment = ""
		result.SecurityTxt = inspectWebResource(client, &inspectBase, "/.well-known/security.txt", 8192, "", ua)
		result.RobotsTxt = inspectWebResource(client, &inspectBase, "/robots.txt", 8192, "robots.txt is discovery guidance, not a security control.", ua)

		// Finding for missing security.txt (RFC 9116) - generate template for remediation
		if result.SecurityTxt != nil && !result.SecurityTxt.Found {
			templateGen := &SecurityTxtGenerator{
				Contact:            "mailto:security@" + inspectBase.Hostname(),
				Expires:            time.Now().AddDate(1, 0, 0).Format(time.RFC3339),
				PreferredLanguages: "en, my",
				Canonical:          inspectBase.Scheme + "://" + inspectBase.Host + "/.well-known/security.txt",
			}
			template := templateGen.GenerateSecurityTxt()
			result.Findings = append(result.Findings, SecurityFinding{
				ID:             "security-txt-missing",
				Severity:       "info",
				Title:          "Missing security.txt (RFC 9116)",
				Description:    "The /.well-known/security.txt file was not found. This file provides a standardized way for security researchers to report vulnerabilities. Consider adding one with contact information.",
				Recommendation: "Create a security.txt file at /.well-known/security.txt with at minimum a Contact field. Use the generated template below as a starting point.",
				Evidence:       "Template:\n" + template,
			})
		}

		result.GraphQL = inspectWebResource(client, &inspectBase, "/graphql", 4096, "GraphQL introspection endpoint; check if schema introspection is enabled.", ua)
		result.Swagger = inspectWebResource(client, &inspectBase, "/swagger.json", 8192, "Swagger/OpenAPI 2.0 spec endpoint; unauthenticated exposure may leak API structure.", ua)
		result.OpenAPI = inspectWebResource(client, &inspectBase, "/openapi.json", 8192, "OpenAPI 3.x spec endpoint; unauthenticated exposure may leak API structure.", ua)
		result.RiskScore, result.Grade = gradeFindings(result.Findings)
		return result
	}
	defer resp.Body.Close()
	bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	result.FinalURL = resp.Request.URL.String()
	result.StatusCode = resp.StatusCode
	if matches := titleRegex.FindSubmatch(bodyBytes); len(matches) > 1 {
		result.Title = strings.TrimSpace(string(matches[1]))
	}
	result.Server = resp.Header.Get("Server")
	result.PoweredBy = resp.Header.Get("X-Powered-By")
	result.Technologies, result.EdgeServices, result.WAFDetections = fingerprintResponse(resp, bodyBytes)
	for _, h := range secHeaders {
		if value := resp.Header.Get(h); value == "" {
			result.Missing = append(result.Missing, h)
		} else {
			result.Present[h] = value
		}
	}
	result.Findings = auditHTTPResponse(resp, bodyBytes, customRules)
	if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
		cert := resp.TLS.PeerCertificates[0]
		days := int(time.Until(cert.NotAfter).Hours() / 24)
		verified := len(resp.TLS.VerifiedChains) > 0
		chainSubjects := make([]string, 0, len(resp.TLS.PeerCertificates))
		for _, peerCert := range resp.TLS.PeerCertificates {
			if peerCert == nil {
				continue
			}
			name := peerCert.Subject.CommonName
			if name == "" {
				name = peerCert.Subject.String()
			}
			chainSubjects = append(chainSubjects, name)
		}
		result.TLS = &TLSDetails{
			Version:             tlsVersionName(resp.TLS.Version),
			CipherSuite:         tls.CipherSuiteName(resp.TLS.CipherSuite),
			Subject:             cert.Subject.CommonName,
			Issuer:              cert.Issuer.CommonName,
			ExpiresAt:           cert.NotAfter,
			NotBefore:           cert.NotBefore,
			DaysRemaining:       days,
			Verified:            verified,
			VerificationSummary: tlsVerificationSummary(verified, resp.TLS.VerifiedChains),
			ChainSubjects:       chainSubjects,
			SANCount:            len(cert.DNSNames) + len(cert.IPAddresses) + len(cert.EmailAddresses) + len(cert.URIs),
		}
		if days <= 30 {
			severity := "medium"
			if days <= 7 {
				severity = "high"
			}
			result.Findings = append(result.Findings, SecurityFinding{ID: "tls-expiring", Severity: severity, Title: "TLS certificate expires soon", Description: fmt.Sprintf("The verified certificate expires in %d day(s).", days), Recommendation: "Renew the certificate before its expiry and verify automated renewal."})
		}
	}
	inspectBase := *resp.Request.URL
	inspectBase.Path = ""
	inspectBase.RawPath = ""
	inspectBase.RawQuery = ""
	inspectBase.Fragment = ""
	result.SecurityTxt = inspectWebResource(client, &inspectBase, "/.well-known/security.txt", 8192, "", ua)
	result.RobotsTxt = inspectWebResource(client, &inspectBase, "/robots.txt", 8192, "robots.txt is discovery guidance, not a security control.", ua)

	// Finding for missing security.txt (RFC 9116) - generate template for remediation
	if result.SecurityTxt != nil && !result.SecurityTxt.Found {
		// Generate a basic template for the finding
		templateGen := &SecurityTxtGenerator{
			Contact:            "mailto:security@" + inspectBase.Hostname(),
			Expires:            time.Now().AddDate(1, 0, 0).Format(time.RFC3339),
			PreferredLanguages: "en, my",
			Canonical:          inspectBase.Scheme + "://" + inspectBase.Host + "/.well-known/security.txt",
		}
		template := templateGen.GenerateSecurityTxt()
		result.Findings = append(result.Findings, SecurityFinding{
			ID:             "security-txt-missing",
			Severity:       "info",
			Title:          "Missing security.txt (RFC 9116)",
			Description:    "The /.well-known/security.txt file was not found. This file provides a standardized way for security researchers to report vulnerabilities. Consider adding one with contact information.",
			Recommendation: "Create a security.txt file at /.well-known/security.txt with at minimum a Contact field. Use the generated template below as a starting point.",
			Evidence:       "Template:\n" + template,
		})
	}

	result.GraphQL = inspectWebResource(client, &inspectBase, "/graphql", 4096, "GraphQL introspection endpoint; check if schema introspection is enabled.", ua)
	result.Swagger = inspectWebResource(client, &inspectBase, "/swagger.json", 8192, "Swagger/OpenAPI 2.0 spec endpoint; unauthenticated exposure may leak API structure.", ua)
	result.OpenAPI = inspectWebResource(client, &inspectBase, "/openapi.json", 8192, "OpenAPI 3.x spec endpoint; unauthenticated exposure may leak API structure.", ua)

	// Generate findings for exposed API documentation endpoints
	if result.GraphQL != nil && result.GraphQL.Found {
		body := strings.ToLower(result.GraphQL.Body)
		if strings.Contains(body, "__schema") || strings.Contains(body, "introspection") || result.GraphQL.StatusCode == 200 {
			result.Findings = append(result.Findings, SecurityFinding{
				ID:             "graphql-introspection-enabled",
				Severity:       "medium",
				Title:          "GraphQL introspection endpoint accessible",
				Description:    "The /graphql endpoint responded and may allow schema introspection. This can expose the full API schema to unauthenticated users.",
				Recommendation: "Disable introspection in production or restrict access to authenticated/authorized users only.",
				Evidence:       "GET " + result.GraphQL.URL + " returned " + strconv.Itoa(result.GraphQL.StatusCode),
			})
		}
	}
	if result.Swagger != nil && result.Swagger.Found && result.Swagger.StatusCode == 200 {
		result.Findings = append(result.Findings, SecurityFinding{
			ID:             "swagger-spec-exposed",
			Severity:       "low",
			Title:          "Swagger/OpenAPI 2.0 specification publicly accessible",
			Description:    "The /swagger.json endpoint returned a 200 OK response, potentially exposing the full API specification without authentication.",
			Recommendation: "Restrict access to API documentation endpoints to authorized users or internal networks only.",
			Evidence:       "GET " + result.Swagger.URL + " returned 200 OK",
		})
	}
	if result.OpenAPI != nil && result.OpenAPI.Found && result.OpenAPI.StatusCode == 200 {
		result.Findings = append(result.Findings, SecurityFinding{
			ID:             "openapi-spec-exposed",
			Severity:       "low",
			Title:          "OpenAPI 3.x specification publicly accessible",
			Description:    "The /openapi.json endpoint returned a 200 OK response, potentially exposing the full API specification without authentication.",
			Recommendation: "Restrict access to API documentation endpoints to authorized users or internal networks only.",
			Evidence:       "GET " + result.OpenAPI.URL + " returned 200 OK",
		})
	}

	clientSide, csFindings := auditClientSideExposure(client, resp.Request.URL, bodyBytes, result.Findings, ua, customRules)
	if clientSide != nil {
		result.ClientSideAudit = clientSide
	}
	if len(csFindings) > 0 {
		result.Findings = append(result.Findings, csFindings...)
	}

	// Cloud storage bucket exposure audit
	cloudFindings := auditCloudStorageExposure(client, bodyBytes, resp.Request.URL, ua)
	if len(cloudFindings) > 0 {
		result.CloudStorage = cloudFindings
		for _, cf := range cloudFindings {
			severity := "info"
			titleSuffix := ""
			descSuffix := ""
			if cf.Listable {
				severity = "high"
				titleSuffix = " (publicly listable)"
				descSuffix = "The bucket allows public listing of objects."
			} else if cf.StatusCode == 200 {
				severity = "medium"
				titleSuffix = " (accessible)"
				descSuffix = "The bucket was accessible but listing was not confirmed."
			} else {
				descSuffix = "The bucket was referenced but not accessible."
			}
			evidence := "URL: " + cf.URL
			if cf.Evidence != "" {
				evidence += "; " + cf.Evidence
			}
			result.Findings = append(result.Findings, SecurityFinding{
				ID:             "cloud-storage-" + strings.ToLower(strings.ReplaceAll(cf.Provider, " ", "-")) + "-" + sanitizeIDFragment(cf.Bucket),
				Severity:       severity,
				Title:          cf.Provider + " bucket referenced" + titleSuffix,
				Description:    "A reference to " + cf.Provider + " bucket " + cf.Bucket + " was found in the response. " + descSuffix,
				Recommendation: cf.Remediation,
				Evidence:       evidence,
			})
		}
	}

	// Rate-limiting and cache-control header audit
	rateLimitAudit := auditRateLimitAndCacheControl(resp)
	if rateLimitAudit != nil {
		result.RateLimitAudit = rateLimitAudit
		if rateLimitAudit.IsSensitiveEndpoint {
			if !rateLimitAudit.HasRateLimitHeaders {
				result.Findings = append(result.Findings, SecurityFinding{
					ID:             "rate-limit-headers-missing",
					Severity:       "medium",
					Title:          "Rate-limit headers missing on sensitive endpoint",
					Description:    "The sensitive endpoint did not return standard rate-limiting headers (X-RateLimit-*, RateLimit-*, Retry-After). This makes it harder for clients to respect rate limits and increases abuse risk.",
					Recommendation: "Implement rate limiting and return appropriate headers (X-RateLimit-Limit, X-RateLimit-Remaining, X-RateLimit-Reset, Retry-After) on sensitive endpoints.",
					Evidence:       "Path: " + resp.Request.URL.Path + "; Headers checked: X-RateLimit-Limit, X-RateLimit-Remaining, X-RateLimit-Reset, RateLimit-Limit, RateLimit-Remaining, RateLimit-Reset, X-Rate-Limit-Limit, X-Rate-Limit-Remaining, X-Rate-Limit-Reset, Retry-After",
				})
			}
			if rateLimitAudit.MissingNoStore {
				result.Findings = append(result.Findings, SecurityFinding{
					ID:             "cache-control-no-store-missing",
					Severity:       "medium",
					Title:          "Cache-Control: no-store missing on sensitive response",
					Description:    "The sensitive response does not include Cache-Control: no-store, which may allow browsers or proxies to cache sensitive data.",
					Recommendation: "Add Cache-Control: no-store, no-cache, must-revalidate to sensitive responses to prevent caching.",
					Evidence:       "Path: " + resp.Request.URL.Path + "; Cache-Control: " + resp.Header.Get("Cache-Control"),
				})
			}
		}
	}

	// Webhook and OAuth posture audit
	scriptURLs := extractFirstPartyScriptURLs(resp.Request.URL, bodyBytes, maxClientScripts)
	webhookOAuth := auditWebhookAndOAuth(client, bodyBytes, resp.Request.URL, ua, scriptURLs)
	if webhookOAuth != nil && (len(webhookOAuth.Webhooks) > 0 || len(webhookOAuth.OAuth) > 0) {
		result.WebhookOAuth = webhookOAuth
		for _, wf := range webhookOAuth.Webhooks {
			result.Findings = append(result.Findings, SecurityFinding{
				ID:             "webhook-exposed-" + strings.ToLower(wf.Platform),
				Severity:       "high",
				Title:          wf.Platform + " webhook URL exposed in client-side code",
				Description:    "An exposed " + wf.Platform + " webhook URL was found in client-side JavaScript. This may allow unauthorized message sending or data exfiltration.",
				Recommendation: "Move webhook URLs to server-side code. Use server-side proxies with proper authentication and rate limiting.",
				Evidence:       "Redacted URL: " + wf.Redacted,
			})
		}
		for _, of := range webhookOAuth.OAuth {
			severity := "info"
			if of.Parameter == "client_secret" {
				severity = "high"
			} else if of.Parameter == "redirect_uri" {
				severity = "medium"
			}
			result.Findings = append(result.Findings, SecurityFinding{
				ID:             "oauth-param-" + of.Parameter,
				Severity:       severity,
				Title:          "OAuth " + of.Parameter + " exposed in client-side code",
				Description:    "An OAuth " + of.Parameter + " parameter was found in client-side JavaScript. " + of.Note,
				Recommendation: "Review OAuth parameter exposure. Public client_id is expected for SPAs, but client_secret and redirect_uri should not be in client-side code. Use PKCE for public clients.",
				Evidence:       "Parameter: " + of.Parameter + ", Redacted value: " + of.Redacted + ", Context: " + of.Context,
			})
		}
	}

	// Attack surface mapping (forms, params, scripts, storage)
	attackSurface := auditAttackSurface(client, bodyBytes, resp.Request.URL, ua, scriptURLs)
	if attackSurface != nil && (len(attackSurface.Forms) > 0 || len(attackSurface.QueryParameters) > 0 || len(attackSurface.ThirdPartyScripts) > 0 || len(attackSurface.StorageKeys) > 0) {
		result.AttackSurface = attackSurface
		// Generate findings for notable attack surface elements
		for _, form := range attackSurface.Forms {
			severity := "info"
			if form.IsLogin {
				severity = "medium"
			}
			loginSuffix := ""
			if form.IsLogin {
				loginSuffix = " (likely login)"
			}
			result.Findings = append(result.Findings, SecurityFinding{
				ID:             "attack-surface-form-" + sanitizeIDFragment(form.Action),
				Severity:       severity,
				Title:          "HTML form discovered" + loginSuffix,
				Description:    "An HTML form was found with action=" + form.Action + " and method=" + form.Method + ". It contains " + strconv.Itoa(len(form.Inputs)) + " input field(s).",
				Recommendation: "Review form inputs for sensitive data handling. Ensure CSRF protection, input validation, and appropriate autocomplete settings. Login forms should use HTTPS and have proper rate limiting.",
				Evidence:       "Action: " + form.Action + ", Method: " + form.Method + ", Inputs: " + strconv.Itoa(len(form.Inputs)),
			})
		}
		if len(attackSurface.QueryParameters) > 0 {
			result.Findings = append(result.Findings, SecurityFinding{
				ID:             "attack-surface-query-params",
				Severity:       "info",
				Title:          "Query parameters discovered",
				Description:    strconv.Itoa(len(attackSurface.QueryParameters)) + " unique query parameter(s) found in URL and form actions. These are potential input vectors for testing.",
				Recommendation: "Review each parameter for input validation, encoding, and authorization checks.",
				Evidence:       "Parameters: " + joinParamNames(attackSurface.QueryParameters),
			})
		}
		if tpScripts := thirdPartyOnlyScripts(attackSurface.ThirdPartyScripts); len(tpScripts) > 0 {
			result.Findings = append(result.Findings, SecurityFinding{
				ID:             "attack-surface-third-party-scripts",
				Severity:       "info",
				Title:          "Third-party scripts loaded (" + strconv.Itoa(len(tpScripts)) + " third-party)",
				Description:    strconv.Itoa(len(tpScripts)) + " third-party script origin(s) found. Third-party scripts can introduce supply chain risks.",
				Recommendation: "Review third-party script origins for trustworthiness. Consider using Subresource Integrity (SRI) and Content Security Policy to mitigate risks.",
				Evidence:       "Script origins: " + joinScriptOrigins(tpScripts),
			})
		}
		if len(attackSurface.StorageKeys) > 0 {
			result.Findings = append(result.Findings, SecurityFinding{
				ID:             "attack-surface-storage-keys",
				Severity:       "info",
				Title:          "Client-side storage keys discovered",
				Description:    strconv.Itoa(len(attackSurface.StorageKeys)) + " localStorage/sessionStorage key(s) referenced in JavaScript. These may store sensitive data.",
				Recommendation: "Review stored data for sensitivity. Avoid storing tokens, PII, or secrets in client-side storage. Use secure, HttpOnly cookies for sensitive session data.",
				Evidence:       "Keys: " + joinStorageKeys(attackSurface.StorageKeys),
			})
		}
	}

	// Frontend config leak audit (P19.1)
	configLeaks := auditConfigLeaks(client, resp.Request.URL, ua)
	if len(configLeaks) > 0 {
		result.ConfigLeaks = configLeaks
		for _, cl := range configLeaks {
			result.Findings = append(result.Findings, SecurityFinding{
				ID:             "config-leak-" + strings.ToLower(cl.Provider) + "-" + strings.ToLower(cl.Key),
				Severity:       cl.Severity,
				Title:          cl.Provider + " config leak: " + cl.Key,
				Description:    cl.Description + " (value redacted: " + cl.Redacted + ")",
				Recommendation: "Remove sensitive configuration from client-side code. Use server-side environment variables and backend proxies for API calls. Rotate any exposed credentials immediately.",
				Evidence:       "Endpoint: " + cl.Endpoint + ", Key: " + cl.Key + ", Redacted value: " + cl.Redacted,
			})
		}
	}

	// Collect advisory matches
	tlsVersion := ""
	cipherSuite := ""
	if result.TLS != nil {
		tlsVersion = result.TLS.Version
		cipherSuite = result.TLS.CipherSuite
	}
	result.AdvisoryMatches = collectAdvisoryMatches("", result.Server, result.PoweredBy, result.Technologies, tlsVersion, cipherSuite)

	result.RiskScore, result.Grade = gradeFindings(result.Findings)
	return result
}
