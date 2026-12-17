package main

import (
	"crypto/x509"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

func auditCloudStorageExposure(client *http.Client, body []byte, baseURL *url.URL, ua string) []CloudStorageFinding {
	if client == nil || baseURL == nil || len(body) == 0 {
		return nil
	}
	var findings []CloudStorageFinding

	// Cloud storage URL patterns
	patterns := []struct {
		regex     *regexp.Regexp
		provider  string
		bucketExt func(string) string
	}{
		{regexp.MustCompile(`https?://([a-z0-9.-]+)\.s3\.amazonaws\.com`), "AWS S3", func(s string) string { return extractBetween(s, "https://", ".s3.amazonaws.com") }},
		{regexp.MustCompile(`https?://s3\.amazonaws\.com/([a-z0-9.-]+)`), "AWS S3", func(s string) string { return extractBetween(s, "s3.amazonaws.com/", "/") }},
		{regexp.MustCompile(`https?://([a-z0-9.-]+)\.storage\.googleapis\.com`), "Google Cloud Storage", func(s string) string { return extractBetween(s, "https://", ".storage.googleapis.com") }},
		{regexp.MustCompile(`https?://storage\.googleapis\.com/([a-z0-9.-]+)`), "Google Cloud Storage", func(s string) string { return extractBetween(s, "storage.googleapis.com/", "/") }},
		{regexp.MustCompile(`https?://([a-z0-9.-]+)\.blob\.core\.windows\.net`), "Azure Blob Storage", func(s string) string { return extractBetween(s, "https://", ".blob.core.windows.net") }},
	}

	seen := make(map[string]bool)
	bodyStr := string(body)

	for _, p := range patterns {
		matches := p.regex.FindAllString(bodyStr, -1)
		for _, match := range matches {
			key := p.provider + "|" + match
			if seen[key] {
				continue
			}
			seen[key] = true

			bucket := p.bucketExt(match)
			finding := CloudStorageFinding{
				URL:      match,
				Provider: p.provider,
				Bucket:   bucket,
			}

			// Check if bucket is publicly listable with a bounded HEAD request
			checkClient := &http.Client{
				Timeout:   client.Timeout,
				Transport: client.Transport,
			}
			req, err := http.NewRequest(http.MethodHead, match, nil)
			if err == nil {
				req.Header.Set("User-Agent", ua)
				resp, err := checkClient.Do(req)
				if err == nil {
					finding.StatusCode = resp.StatusCode
					resp.Body.Close()
					if resp.StatusCode == 200 {
						// Try a GET to see if it returns ListBucketResult XML
						reqGet, _ := http.NewRequest(http.MethodGet, match+"?list-type=2", nil)
						reqGet.Header.Set("User-Agent", ua)
						respGet, err := checkClient.Do(reqGet)
						if err == nil {
							bodyBytes, _ := io.ReadAll(io.LimitReader(respGet.Body, 16*1024))
							respGet.Body.Close()
							bodyStr := string(bodyBytes)
							if strings.Contains(bodyStr, "<ListBucketResult") || strings.Contains(bodyStr, "Contents>") {
								finding.Listable = true
								finding.Evidence = "Returned ListBucketResult XML"
							} else if respGet.StatusCode == 200 && (strings.Contains(strings.ToLower(bodyStr), "index") || strings.Contains(strings.ToLower(bodyStr), "contents")) {
								finding.Listable = true
								finding.Evidence = "Publicly accessible bucket listing"
							}
						}
					}
				}
			}

			if finding.Listable {
				finding.Remediation = "Restrict bucket ACL/policy to remove public list permissions. Use bucket policies or IAM to limit access to authorized principals only."
			} else if finding.StatusCode == 200 {
				finding.Remediation = "Bucket returned 200 OK but listing not confirmed. Verify bucket permissions and consider restricting public access."
			} else {
				finding.Remediation = "Bucket not publicly listable. Monitor for configuration changes."
			}

			findings = append(findings, finding)
		}
	}

	return findings
}

func extractBetween(s, start, end string) string {
	startIdx := strings.Index(s, start)
	if startIdx == -1 {
		return ""
	}
	startIdx += len(start)
	endIdx := strings.Index(s[startIdx:], end)
	if endIdx == -1 {
		return s[startIdx:]
	}
	return s[startIdx : startIdx+endIdx]
}

func auditRateLimitAndCacheControl(resp *http.Response) *RateLimitAuditResult {
	if resp == nil || resp.Request == nil {
		return nil
	}
	result := &RateLimitAuditResult{}

	// Check for rate limit headers
	rateLimitHeaders := []string{
		"X-RateLimit-Limit",
		"X-RateLimit-Remaining",
		"X-RateLimit-Reset",
		"RateLimit-Limit",
		"RateLimit-Remaining",
		"RateLimit-Reset",
		"X-Rate-Limit-Limit",
		"X-Rate-Limit-Remaining",
		"X-Rate-Limit-Reset",
	}
	var foundRateLimit []string
	for _, h := range rateLimitHeaders {
		if v := resp.Header.Get(h); v != "" {
			foundRateLimit = append(foundRateLimit, h+": "+v)
		}
	}
	if len(foundRateLimit) > 0 {
		result.HasRateLimitHeaders = true
		result.RateLimitHeaders = strings.Join(foundRateLimit, "; ")
	}

	// Check for Retry-After header
	if v := resp.Header.Get("Retry-After"); v != "" {
		result.HasRetryAfter = true
		result.RetryAfter = v
	}

	// Check Cache-Control
	cc := resp.Header.Get("Cache-Control")
	result.CacheControl = cc
	result.MissingNoStore = cc == "" || !strings.Contains(strings.ToLower(cc), "no-store")

	// Heuristic: sensitive endpoint if path contains auth, login, api, password, token, session
	path := resp.Request.URL.Path
	sensitivePaths := []string{"/login", "/auth", "/api/", "/password", "/token", "/session", "/credential", "/secret", "/key", "/admin"}
	result.IsSensitiveEndpoint = false
	for _, sp := range sensitivePaths {
		if strings.Contains(strings.ToLower(path), sp) {
			result.IsSensitiveEndpoint = true
			break
		}
	}

	// Note
	if result.IsSensitiveEndpoint {
		if !result.HasRateLimitHeaders {
			result.Note = "Sensitive endpoint missing rate-limit headers (X-RateLimit-*, RateLimit-*, Retry-After). Consider implementing rate limiting to prevent abuse."
		}
		if result.MissingNoStore {
			result.Note += " Missing Cache-Control: no-store on sensitive response. Sensitive data should not be cached."
		}
	}

	return result
}

func auditWebhookAndOAuth(client *http.Client, body []byte, baseURL *url.URL, ua string, scriptURLs []string) *WebhookOAuthAudit {
	if len(body) == 0 && len(scriptURLs) == 0 {
		return nil
	}
	result := &WebhookOAuthAudit{}

	// Webhook URL patterns
	webhookPatterns := []struct {
		platform string
		regex    *regexp.Regexp
	}{
		{"Slack", regexp.MustCompile(`https://hooks\.slack\.com/services/[A-Z0-9/]+`)},
		{"Slack", regexp.MustCompile(`https://hooks\.slack\.com/workflows/[A-Z0-9/]+`)},
		{"Discord", regexp.MustCompile(`https://discord(?:app)?\.com/api/webhooks/[0-9]+/[A-Za-z0-9_-]+`)},
		{"Telegram", regexp.MustCompile(`https://api\.telegram\.org/bot[0-9]+:[A-Za-z0-9_-]+/sendMessage`)},
		{"Microsoft Teams", regexp.MustCompile(`https://[a-z0-9-]+\.webhook\.office\.com/webhookb2/[a-zA-Z0-9/]+`)},
		{"Generic Webhook", regexp.MustCompile(`https?://[a-z0-9.-]+/(webhook|webhooks?|callback)[^"'\s<>]*`)},
	}

	seenWebhooks := make(map[string]bool)

	// Scan response body
	allContent := string(body)
	for _, scriptURL := range scriptURLs {
		content, ok := fetchBoundedTextResource(client, scriptURL, 512*1024, ua)
		if ok {
			allContent += "\n" + content
		}
	}

	// Find webhooks
	for _, wp := range webhookPatterns {
		matches := wp.regex.FindAllString(allContent, -1)
		for _, match := range matches {
			key := wp.platform + "|" + match
			if seenWebhooks[key] {
				continue
			}
			seenWebhooks[key] = true

			redacted := redactWebhookURL(match)
			result.Webhooks = append(result.Webhooks, WebhookFinding{
				Platform: wp.platform,
				URL:      match,
				Redacted: redacted,
				Note:     "Exposed " + wp.platform + " webhook URL found in client-side code. This may allow unauthorized message sending or data exfiltration.",
			})
		}
	}

	result.OAuth = findOAuthParams(allContent)

	return result
}

// findOAuthParams detects OAuth parameters in client-side content.
//
// Distinctive parameter names (client_id, client_secret, redirect_uri,
// response_type, grant_type) fire on their own. Generic names (scope, state)
// are common words in minified bundles ("state:this", "scope:fn") and caused
// duplicate false positives in the atuthin.com demo scan (2026-12-17), so
// they only fire when real OAuth context (another OAuth parameter or an
// authorize/oauth marker) appears near the match. At most one finding per
// parameter is returned.
func findOAuthParams(content string) []OAuthFinding {
	patterns := []struct {
		param   string
		regex   *regexp.Regexp
		generic bool
	}{
		{"client_id", regexp.MustCompile(`client_id["']?\s*[:=]\s*["']?([a-zA-Z0-9_-]+)["']?`), false},
		{"redirect_uri", regexp.MustCompile(`redirect_uri["']?\s*[:=]\s*["']?([^"'\s&]+)["']?`), false},
		{"client_secret", regexp.MustCompile(`client_secret["']?\s*[:=]\s*["']?([a-zA-Z0-9_-]+)["']?`), false},
		{"response_type", regexp.MustCompile(`response_type["']?\s*[:=]\s*["']?([^"'\s]+)["']?`), false},
		{"grant_type", regexp.MustCompile(`grant_type["']?\s*[:=]\s*["']?([^"'\s]+)["']?`), false},
		{"scope", regexp.MustCompile(`scope["']?\s*[:=]\s*["']?([^"'\s&]+)["']?`), true},
		{"state", regexp.MustCompile(`state["']?\s*[:=]\s*["']?([a-zA-Z0-9_-]+)["']?`), true},
	}
	contextMarkers := []string{"client_id", "redirect_uri", "response_type", "grant_type", "oauth", "authorize"}

	var findings []OAuthFinding
	for _, op := range patterns {
		for _, loc := range op.regex.FindAllStringSubmatchIndex(content, -1) {
			if len(loc) < 4 || loc[2] < 0 {
				continue
			}
			if op.generic && !oauthContextNearby(content, loc[0], loc[1], contextMarkers) {
				continue
			}
			value := content[loc[2]:loc[3]]
			findings = append(findings, OAuthFinding{
				Parameter: op.param,
				Value:     value,
				Redacted:  redactValue(value),
				Context:   "Found in client-side JavaScript bundle",
				Note:      "OAuth " + op.param + " exposed in client-side code. Review if this is intentional (e.g., public client_id for SPA) or accidental leakage.",
			})
			break // one finding per parameter
		}
	}
	return findings
}

// oauthContextNearby reports whether an OAuth context marker appears within
// a window around the match, excluding the matched text itself.
func oauthContextNearby(content string, start, end int, markers []string) bool {
	const window = 300
	lo := start - window
	if lo < 0 {
		lo = 0
	}
	hi := end + window
	if hi > len(content) {
		hi = len(content)
	}
	surrounding := strings.ToLower(content[lo:start] + content[end:hi])
	for _, marker := range markers {
		if strings.Contains(surrounding, marker) {
			return true
		}
	}
	return false
}

func redactWebhookURL(url string) string {
	// Redact tokens in webhook URLs
	for _, prefix := range []string{"/services/", "/webhooks/", "/api/webhooks/", "bot", "sendMessage"} {
		idx := strings.Index(url, prefix)
		if idx >= 0 {
			// Keep the prefix and domain, redact the token part
			keep := url[:idx+len(prefix)]
			return keep + "[REDACTED]"
		}
	}
	// Generic redaction for tokens after last /
	lastSlash := strings.LastIndex(url, "/")
	if lastSlash >= 0 && lastSlash < len(url)-1 {
		return url[:lastSlash+1] + "[REDACTED]"
	}
	return "[REDACTED]"
}

func redactValue(value string) string {
	if len(value) <= 8 {
		return "[REDACTED]"
	}
	return value[:4] + strings.Repeat("*", len(value)-8) + value[len(value)-4:]
}

func auditAttackSurface(client *http.Client, body []byte, baseURL *url.URL, ua string, scriptURLs []string) *AttackSurfaceSummary {
	if len(body) == 0 && len(scriptURLs) == 0 {
		return nil
	}
	result := &AttackSurfaceSummary{}

	bodyStr := string(body)

	// 1. Extract HTML forms
	formRegex := regexp.MustCompile(`(?i)<form[^>]*action=["']?([^"'>\s]+)["']?[^>]*method=["']?([^"'>\s]+)["']?[^>]*>(.*?)</form>`)
	formMatches := formRegex.FindAllStringSubmatch(bodyStr, -1)
	for _, match := range formMatches {
		if len(match) >= 4 {
			action := match[1]
			method := strings.ToUpper(match[2])
			formContent := match[3]

			// Extract inputs
			inputRegex := regexp.MustCompile(`(?i)<input[^>]*name=["']?([^"'>\s]+)["']?[^>]*type=["']?([^"'>\s]+)["']?[^>]*autocomplete=["']?([^"'>\s]+)["']?`)
			inputMatches := inputRegex.FindAllStringSubmatch(formContent, -1)
			var inputs []InputFinding
			isLogin := false
			for _, in := range inputMatches {
				if len(in) >= 3 {
					inputType := strings.ToLower(in[2])
					inputs = append(inputs, InputFinding{
						Name:         in[1],
						Type:         inputType,
						Autocomplete: in[3],
					})
					if inputType == "password" || strings.Contains(strings.ToLower(in[1]), "pass") || strings.Contains(strings.ToLower(in[1]), "user") || strings.Contains(strings.ToLower(in[1]), "email") {
						isLogin = true
					}
				}
			}

			// Also check for textarea and select
			textareaRegex := regexp.MustCompile(`(?i)<textarea[^>]*name=["']?([^"'>\s]+)["']?`)
			textareaMatches := textareaRegex.FindAllStringSubmatch(formContent, -1)
			for _, tm := range textareaMatches {
				if len(tm) >= 2 {
					inputs = append(inputs, InputFinding{Name: tm[1], Type: "textarea"})
				}
			}

			result.Forms = append(result.Forms, FormFinding{
				Action:  action,
				Method:  method,
				Inputs:  inputs,
				IsLogin: isLogin,
				Context: "HTML form",
			})
		}
	}

	// 2. Extract query parameters from URL
	if baseURL != nil {
		q := baseURL.Query()
		for name := range q {
			result.QueryParameters = append(result.QueryParameters, QueryParamFinding{
				Name:   name,
				Source: "url",
			})
		}
	}

	// 3. Extract query parameters from form actions
	formActionRegex := regexp.MustCompile(`(?i)action=["']?([^"'>\s]+)["']?`)
	actionMatches := formActionRegex.FindAllStringSubmatch(bodyStr, -1)
	for _, match := range actionMatches {
		if len(match) >= 2 {
			actionURL := match[1]
			if parsed, err := url.Parse(actionURL); err == nil {
				q := parsed.Query()
				for name := range q {
					result.QueryParameters = append(result.QueryParameters, QueryParamFinding{
						Name:   name,
						Source: "form",
					})
				}
			}
		}
	}

	// 4. Extract third-party script origins
	scriptRegex := regexp.MustCompile(`(?i)<script[^>]*src=["']?([^"'>\s]+)["']?`)
	scriptMatches := scriptRegex.FindAllStringSubmatch(bodyStr, -1)
	pageOrigin := baseURL.Scheme + "://" + baseURL.Host
	for _, match := range scriptMatches {
		if len(match) >= 2 {
			scriptURL := match[1]
			parsed, err := url.Parse(scriptURL)
			if err == nil {
				isThirdParty := parsed.Scheme != "" && parsed.Host != "" && (parsed.Scheme+"://"+parsed.Host) != pageOrigin
				result.ThirdPartyScripts = append(result.ThirdPartyScripts, ScriptOriginFinding{
					Origin:       parsed.Host,
					IsThirdParty: isThirdParty,
					URL:          scriptURL,
				})
			}
		}
	}

	// 5. Extract storage keys from JS bundles
	storagePatterns := []struct {
		regex *regexp.Regexp
		stype string
	}{
		{regexp.MustCompile(`localStorage\.(?:getItem|setItem|removeItem)\s*\(\s*["']([^"']+)["']`), "localStorage"},
		{regexp.MustCompile(`sessionStorage\.(?:getItem|setItem|removeItem)\s*\(\s*["']([^"']+)["']`), "sessionStorage"},
		{regexp.MustCompile(`localStorage\[["']([^"']+)["']\]`), "localStorage"},
		{regexp.MustCompile(`sessionStorage\[["']([^"']+)["']\]`), "sessionStorage"},
	}

	allContent := bodyStr
	for _, scriptURL := range scriptURLs {
		content, ok := fetchBoundedTextResource(client, scriptURL, 512*1024, ua)
		if ok {
			allContent += "\n" + content
		}
	}

	for _, sp := range storagePatterns {
		matches := sp.regex.FindAllStringSubmatch(allContent, -1)
		for _, match := range matches {
			if len(match) >= 2 {
				result.StorageKeys = append(result.StorageKeys, StorageKeyFinding{
					Type:   sp.stype,
					Key:    match[1],
					Source: "js",
				})
			}
		}
	}

	// Deduplicate
	seenForms := make(map[string]bool)
	uniqueForms := []FormFinding{}
	for _, f := range result.Forms {
		key := f.Action + "|" + f.Method
		if !seenForms[key] {
			seenForms[key] = true
			uniqueForms = append(uniqueForms, f)
		}
	}
	result.Forms = uniqueForms

	seenParams := make(map[string]bool)
	uniqueParams := []QueryParamFinding{}
	for _, p := range result.QueryParameters {
		key := p.Name + "|" + p.Source
		if !seenParams[key] {
			seenParams[key] = true
			uniqueParams = append(uniqueParams, p)
		}
	}
	result.QueryParameters = uniqueParams

	seenScripts := make(map[string]bool)
	uniqueScripts := []ScriptOriginFinding{}
	for _, s := range result.ThirdPartyScripts {
		key := s.Origin + "|" + s.URL
		if !seenScripts[key] {
			seenScripts[key] = true
			uniqueScripts = append(uniqueScripts, s)
		}
	}
	result.ThirdPartyScripts = uniqueScripts

	seenStorage := make(map[string]bool)
	uniqueStorage := []StorageKeyFinding{}
	for _, s := range result.StorageKeys {
		key := s.Type + "|" + s.Key
		if !seenStorage[key] {
			seenStorage[key] = true
			uniqueStorage = append(uniqueStorage, s)
		}
	}
	result.StorageKeys = uniqueStorage

	return result
}

// auditConfigLeaks checks known frontend config endpoints for leaked credentials and configuration.
func auditConfigLeaks(client *http.Client, baseURL *url.URL, ua string) []ConfigLeakFinding {
	if client == nil || baseURL == nil {
		return nil
	}

	var findings []ConfigLeakFinding
	seen := make(map[string]bool)

	// Known config endpoints to check (prioritized by likelihood and impact)
	configEndpoints := []struct {
		path        string
		provider    string
		description string
		keys        []string
		severity    string
	}{
		// Next.js / React config endpoints (most common)
		{"/env.js", "Generic", "Client-side env.js configuration file", []string{"apiKey", "api_key", "secret", "token", "password", "auth"}, "high"},
		{"/config.js", "Generic", "Client-side config.js configuration file", []string{"apiKey", "api_key", "secret", "token", "password", "auth"}, "high"},
		{"/runtime-config.js", "Generic", "Client-side runtime config", []string{"apiKey", "api_key", "secret", "token", "password", "auth"}, "high"},
		{"/__NEXT_DATA__", "Next.js", "Next.js embedded data (may contain config)", []string{"apiKey", "api_key", "secret", "token", "password", "auth", "projectId", "project_id"}, "high"},
		{"/build/manifest.json", "Next.js", "Next.js build manifest", []string{"apiKey", "api_key", "secret", "token", "password", "auth"}, "medium"},
		{"/asset-manifest.json", "Create React App", "CRA asset manifest", []string{"apiKey", "api_key", "secret", "token", "password", "auth"}, "medium"},

		// Firebase
		{"/firebase-config.js", "Firebase", "Firebase configuration file", []string{"apiKey", "authDomain", "projectId", "storageBucket", "messagingSenderId", "appId", "measurementId"}, "high"},

		// Supabase
		{"/supabase-config.js", "Supabase", "Supabase configuration file", []string{"supabaseUrl", "supabase_key", "supabaseKey", "anonKey", "anon_key", "serviceRole", "service_role"}, "high"},

		// Generic .env exposure (critical)
		{"/.env", "Generic", "Environment file exposure", []string{"api", "key", "secret", "token", "password", "auth"}, "critical"},
		{"/.env.local", "Generic", "Local environment file exposure", []string{"api", "key", "secret", "token", "password", "auth"}, "critical"},
	}

	for _, endpoint := range configEndpoints {
		target := joinFuzzURL(baseURL, endpoint.path)

		// Use a client with no redirect following to avoid scope drift
		transport := client.Transport
		if trace, ok := transport.(*redirectTraceTransport); ok && trace != nil {
			transport = trace.base
		}
		fetchClient := &http.Client{
			Timeout:   client.Timeout,
			Transport: transport,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}

		// First, use HEAD to check if endpoint exists (faster, no body)
		headReq, err := http.NewRequest(http.MethodHead, target, nil)
		if err != nil {
			continue
		}
		headReq.Header.Set("User-Agent", ua)
		headResp, err := fetchClient.Do(headReq)
		if err != nil {
			continue
		}
		headResp.Body.Close()

		// Only fetch body if HEAD returns 2xx
		if headResp.StatusCode >= 200 && headResp.StatusCode < 300 {
			getReq, _ := http.NewRequest(http.MethodGet, target, nil)
			getReq.Header.Set("User-Agent", ua)
			getResp, err := fetchClient.Do(getReq)
			if err != nil {
				continue
			}
			bodyBytes, _ := io.ReadAll(io.LimitReader(getResp.Body, 512*1024))
			getResp.Body.Close()

			if len(bodyBytes) > 0 {
				bodyStr := string(bodyBytes)
				// Check for leaked keys
				for _, key := range endpoint.keys {
					keyLower := strings.ToLower(key)
					// Look for key patterns in the response
					patterns := []string{
						fmt.Sprintf(`"%s"\s*:\s*"([^"]+)"`, keyLower),
						fmt.Sprintf(`'%s'\s*:\s*'([^']+)'`, keyLower),
						fmt.Sprintf(`%s\s*=\s*"([^"]+)"`, keyLower),
						fmt.Sprintf(`%s\s*=\s*'([^']+)'`, keyLower),
						fmt.Sprintf(`%s\s*:\s*"([^"]+)"`, keyLower),
						fmt.Sprintf(`%s\s*:\s*'([^']+)'`, keyLower),
					}

					for _, pattern := range patterns {
						re := regexp.MustCompile(`(?i)` + pattern)
						matches := re.FindAllStringSubmatch(bodyStr, -1)
						for _, match := range matches {
							if len(match) >= 2 {
								value := match[1]
								if value == "" || value == "your-api-key" || value == "your-key" || value == "CHANGE_ME" || value == "REPLACE_ME" {
									continue // Skip placeholder values
								}

								redacted := redactValue(value)
								keyID := endpoint.provider + "|" + endpoint.path + "|" + key + "|" + value
								if seen[keyID] {
									continue
								}
								seen[keyID] = true

								severity := endpoint.severity
								if endpoint.provider == "Generic" && (strings.Contains(strings.ToLower(key), "secret") || strings.Contains(strings.ToLower(key), "password") || strings.Contains(strings.ToLower(key), "token")) {
									severity = "high"
								}

								findings = append(findings, ConfigLeakFinding{
									Endpoint:    target,
									Provider:    endpoint.provider,
									Key:         key,
									Redacted:    redacted,
									Severity:    severity,
									Description: fmt.Sprintf("Leaked %s %s in %s endpoint", endpoint.provider, key, endpoint.path),
								})
							}
						}
					}
				}
			}
		}
	}

	return findings
}

func joinParamNames(params []QueryParamFinding) string {
	var names []string
	for _, p := range params {
		names = append(names, p.Name)
	}
	return strings.Join(names, ", ")
}

// thirdPartyOnlyScripts returns only scripts whose origin differs from the
// page host. First-party-only pages must not produce a third-party finding
// (atuthin.com demo scan false positive, 2026-12-17).
func thirdPartyOnlyScripts(scripts []ScriptOriginFinding) []ScriptOriginFinding {
	var out []ScriptOriginFinding
	for _, s := range scripts {
		if s.IsThirdParty && s.Origin != "" {
			out = append(out, s)
		}
	}
	return out
}

func joinScriptOrigins(scripts []ScriptOriginFinding) string {
	var origins []string
	for _, s := range scripts {
		origins = append(origins, s.Origin)
	}
	return strings.Join(origins, ", ")
}

func joinStorageKeys(keys []StorageKeyFinding) string {
	var keyStrs []string
	for _, k := range keys {
		keyStrs = append(keyStrs, k.Type+":"+k.Key)
	}
	return strings.Join(keyStrs, ", ")
}

func tlsVerificationSummary(verified bool, chains [][]*x509.Certificate) string {
	if verified && len(chains) > 0 {
		return fmt.Sprintf("Verified by system trust store (%d chain(s) presented)", len(chains))
	}
	if verified {
		return "Verified by system trust store"
	}
	return "Not verified by system trust store; peer certificate details are from the presented chain only"
}
