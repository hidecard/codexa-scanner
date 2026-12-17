package main

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

func auditClientSideExposure(client *http.Client, pageURL *url.URL, body []byte, existing []SecurityFinding, ua string, customRules *CustomRulesFile) (*ClientSideAudit, []SecurityFinding) {
	if client == nil || pageURL == nil || len(body) == 0 {
		return nil, nil
	}
	audit := &ClientSideAudit{}
	findings := make([]SecurityFinding, 0, 8)

	if probe := probeReflectedParameter(client, pageURL, existing, ua); probe != nil {
		audit.ReflectedParamProbe = probe
		if probe.Kind == "reflected" {
			findings = append(findings, SecurityFinding{
				ID:             "reflected-parameter-clue",
				Severity:       "info",
				Title:          "Harmless reflected parameter indicator (passive)",
				Description:    "A benign alphanumeric marker appended to an existing query parameter was echoed unencoded in the sampled HTML response. This is a passive reflection clue, not proof of exploitability. Review alongside CSP script restrictions and cookie HttpOnly posture.",
				Recommendation: "Contextually encode user-controlled parameter values on output and review input handling in authorized context; combine with restrictive CSP and appropriate cookie protections.",
				Evidence:       "Benign marker reflected in sampled response body (marker not stored as secret evidence)",
			})
		}
	}

	scriptURLs := extractFirstPartyScriptURLs(pageURL, body, maxClientScripts)
	audit.ScriptsFetched = len(scriptURLs)
	if len(scriptURLs) == 0 {
		return audit, findings
	}
	seenSecrets := map[string]bool{}
	seenEndpoints := map[string]bool{}
	seenSinks := map[string]bool{}
	seenMaps := map[string]bool{}

	for _, scriptURL := range scriptURLs {
		content, ok := fetchBoundedTextResource(client, scriptURL, maxClientScriptBytes, ua)
		if !ok {
			audit.Notes = append(audit.Notes, "Could not fetch bounded script: "+truncateForPDF(scriptURL, 120))
			continue
		}
		audit.ScriptsScanned++

		for _, clue := range scanScriptSecrets(scriptURL, content, customRules) {
			key := clue.Kind + "|" + clue.ScriptURL + "|" + clue.Value
			if seenSecrets[key] {
				continue
			}
			seenSecrets[key] = true
			audit.SecretFindings = append(audit.SecretFindings, clue)
			findings = append(findings, SecurityFinding{
				ID:             "client-secret-pattern-" + sanitizeIDFragment(clue.Kind),
				Severity:       "high",
				Title:          "Possible client-side secret/token pattern in script (passive, redacted)",
				Description:    "A bounded passive scan found text matching a common credential/token pattern in a fetched first-party script. Pattern/entropy heuristics may produce false positives.",
				Recommendation: "If real, rotate exposed credentials immediately, remove secrets from client-side bundles, and use server-side proxies or scoped public tokens.",
				Evidence:       fmt.Sprintf("%s in %s: %s", clue.Kind, truncateForPDF(clue.ScriptURL, 100), clue.Value),
			})
		}

		if mapClue := detectSourceMap(client, pageURL, scriptURL, content, ua); mapClue != nil {
			mkey := mapClue.ScriptURL + "|" + mapClue.Value
			if !seenMaps[mkey] {
				seenMaps[mkey] = true
				audit.SourceMapClues = append(audit.SourceMapClues, *mapClue)
				if mapClue.Reachable != nil && *mapClue.Reachable {
					findings = append(findings, SecurityFinding{
						ID:             "source-map-reachable",
						Severity:       "medium",
						Title:          "Publicly reachable source map clue",
						Description:    "A fetched script references a source map and a bounded same-origin HEAD request indicates the map URL is reachable. Source maps can expose original source and implementation details.",
						Recommendation: "Remove production source maps from public access or restrict access if not required.",
						Evidence:       fmt.Sprintf("Script %s references %s (HEAD status %d)", truncateForPDF(mapClue.ScriptURL, 90), truncateForPDF(mapClue.Value, 90), mapClue.StatusCode),
					})
				}
			}
		}

		for _, clue := range extractEndpointClues(pageURL, scriptURL, content) {
			key := clue.Kind + "|" + clue.Value
			if seenEndpoints[key] {
				continue
			}
			seenEndpoints[key] = true
			audit.EndpointClues = append(audit.EndpointClues, clue)
		}

		for _, clue := range scanDOMSinks(scriptURL, content) {
			key := clue.Kind + "|" + clue.ScriptURL + "|" + strconv.Itoa(clue.Line)
			if seenSinks[key] {
				continue
			}
			seenSinks[key] = true
			audit.DOMSinks = append(audit.DOMSinks, clue)
		}
	}

	if len(audit.EndpointClues) > 0 {
		findings = append(findings, SecurityFinding{
			ID:             "client-endpoint-clues",
			Severity:       "info",
			Title:          "Frontend API/BaaS endpoint clues discovered (passive)",
			Description:    "Bounded parsing of fetched scripts found internal API paths or cloud/BaaS host references. Discovery clues only, not proof of exposure or vulnerability.",
			Recommendation: "Review discovered endpoints for intended exposure, authentication, and authorization. Same-origin paths may be candidates for Web Audit or Path Discovery within authorized scope.",
			Evidence:       fmt.Sprintf("%d unique endpoint clue(s) extracted from bounded scripts", len(audit.EndpointClues)),
		})
	}
	if len(audit.DOMSinks) > 0 {
		findings = append(findings, SecurityFinding{
			ID:             "dom-xss-sink-clues",
			Severity:       "info",
			Title:          "Potential DOM XSS sink usage in client scripts (passive)",
			Description:    "Bounded passive scanning found DOM sink APIs (e.g. innerHTML/outerHTML/document.write/eval/dangerouslySetInnerHTML) in fetched scripts. Presence is a code clue, not proof of exploitable XSS.",
			Recommendation: "Review sink usage with untrusted data flow, prefer safe DOM APIs/text assignment, sanitize where necessary, and enforce a restrictive CSP.",
			Evidence:       fmt.Sprintf("%d sink clue(s) with script URL/line context", len(audit.DOMSinks)),
		})
	}
	if audit.ScriptsFetched >= maxClientScripts {
		audit.Truncated = true
		audit.Notes = append(audit.Notes, fmt.Sprintf("Script scan capped at %d first-party scripts and %d KiB each", maxClientScripts, maxClientScriptBytes/1024))
	}

	return audit, findings
}

func probeReflectedParameter(client *http.Client, pageURL *url.URL, existing []SecurityFinding, ua string) *ClientSideClue {
	if pageURL == nil || pageURL.RawQuery == "" {
		return nil
	}
	q := pageURL.Query()
	paramName := "codexa_probe"
	if _, exists := q[paramName]; exists {
		paramName = "codexa_probe_check"
	}
	q.Set(paramName, reflectedProbeMarker)
	probeURL := *pageURL
	probeURL.RawQuery = q.Encode()
	req, err := http.NewRequest(http.MethodGet, probeURL.String(), nil)
	if err != nil {
		return &ClientSideClue{Kind: "skipped", Note: "Could not build reflected-parameter probe request"}
	}
	req.Header.Set("User-Agent", ua)
	resp, err := client.Do(req)
	if err != nil {
		return &ClientSideClue{Kind: "skipped", Note: "Reflected-parameter probe request failed"}
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	clue := &ClientSideClue{Kind: "not-reflected", StatusCode: resp.StatusCode, Note: "Benign marker not observed unencoded in sampled response body"}
	if bytes.Contains(body, []byte(reflectedProbeMarker)) {
		clue.Kind = "reflected"
		clue.Value = "Marker reflected (value redacted)"
		posture := []string{}
		for _, f := range existing {
			id := strings.ToLower(f.ID)
			if strings.Contains(id, "csp") || strings.Contains(id, "cookie-httponly") {
				posture = append(posture, f.ID)
			}
		}
		if len(posture) > 0 {
			clue.Context = "Observed posture clues: " + strings.Join(posture, ", ")
		}
	}
	return clue
}

func extractFirstPartyScriptURLs(pageURL *url.URL, body []byte, limit int) []string {
	if pageURL == nil || len(body) == 0 || limit <= 0 {
		return nil
	}
	matches := scriptSrcRegex.FindAllSubmatch(body, -1)
	seen := map[string]bool{}
	out := make([]string, 0, limit)
	for _, m := range matches {
		if len(m) < 2 {
			continue
		}
		raw := strings.TrimSpace(string(m[1]))
		if raw == "" {
			continue
		}
		lr := strings.ToLower(raw)
		if strings.HasPrefix(lr, "data:") || strings.HasPrefix(lr, "javascript:") || strings.HasPrefix(lr, "blob:") {
			continue
		}
		ref, err := url.Parse(raw)
		if err != nil {
			continue
		}
		abs := pageURL.ResolveReference(ref)
		if !strings.EqualFold(abs.Scheme, "http") && !strings.EqualFold(abs.Scheme, "https") {
			continue
		}
		if !strings.EqualFold(abs.Hostname(), pageURL.Hostname()) {
			continue
		}
		abs.Fragment = ""
		u := abs.String()
		if seen[u] {
			continue
		}
		seen[u] = true
		out = append(out, u)
		if len(out) >= limit {
			break
		}
	}
	return out
}

func fetchBoundedTextResource(client *http.Client, target string, maxBytes int64, ua string) (string, bool) {
	req, err := http.NewRequest(http.MethodGet, target, nil)
	if err != nil {
		return "", false
	}
	req.Header.Set("User-Agent", ua)
	resp, err := client.Do(req)
	if err != nil {
		return "", false
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", false
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes))
	if err != nil && len(b) == 0 {
		return "", false
	}
	return string(b), true
}

func redactSecretPreview(s string) string {
	if len(s) <= 8 {
		return "[REDACTED]"
	}
	return s[:4] + "****" + s[len(s)-4:]
}

func scanScriptSecrets(scriptURL, content string, customRules *CustomRulesFile) []ClientSideClue {
	patterns := []struct {
		kind string
		re   *regexp.Regexp
	}{
		{"openai-like-key", regexp.MustCompile(`\bsk-(?:proj-)[A-Za-z0-9_-]{16,}\b|\bsk-[A-Za-z0-9]{20,}\b`)},
		{"stripe-live-key", regexp.MustCompile(`\bsk_live_[A-Za-z0-9]{16,}\b`)},
		{"google-api-key", regexp.MustCompile(`\bAIza[0-9A-Za-z\-_]{20,}\b`)},
		{"aws-access-key-id", regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`)},
		{"github-token", regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{20,}\b`)},
		{"supabase-service-role-clue", regexp.MustCompile(`(?i)service_role.{0,20}eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+`)},
	}
	if customRules != nil {
		for _, sp := range customRules.SecretPatterns {
			if sp.Pattern != "" {
				re, err := regexp.Compile(sp.Pattern)
				if err == nil {
					patterns = append(patterns, struct {
						kind string
						re   *regexp.Regexp
					}{kind: sp.ID, re: re})
				}
			}
		}
	}
	seen := map[string]bool{}
	clues := make([]ClientSideClue, 0, 4)
	for _, p := range patterns {
		ms := p.re.FindAllString(content, 3)
		for _, m := range ms {
			key := p.kind + "|" + m
			if seen[key] {
				continue
			}
			seen[key] = true
			clues = append(clues, ClientSideClue{Kind: p.kind, Value: redactSecretPreview(m), ScriptURL: scriptURL, Note: "Pattern/heuristic match (passive, redacted preview)"})
		}
	}
	return clues
}

func detectSourceMap(client *http.Client, pageURL *url.URL, scriptURL, content string, ua string) *ClientSideClue {
	m := sourceMapRegex.FindStringSubmatch(content)
	if len(m) < 2 {
		return nil
	}
	raw := strings.TrimSpace(m[1])
	if raw == "" || strings.HasPrefix(strings.ToLower(raw), "data:") {
		return &ClientSideClue{Kind: "source-map", ScriptURL: scriptURL, Value: "(inline/data source map reference)", Note: "Inline source map reference observed"}
	}
	base, err := url.Parse(scriptURL)
	if err != nil {
		base = pageURL
	}
	ref, err := url.Parse(raw)
	if err != nil {
		return &ClientSideClue{Kind: "source-map", ScriptURL: scriptURL, Value: truncateForPDF(raw, 120), Note: "Source map directive found but URL could not be resolved"}
	}
	abs := base.ResolveReference(ref)
	if abs == nil || !strings.EqualFold(abs.Hostname(), pageURL.Hostname()) {
		if abs != nil {
			return &ClientSideClue{Kind: "source-map", ScriptURL: scriptURL, Value: truncateForPDF(abs.String(), 120), Note: "Cross-origin source map reference ignored (not probed)"}
		}
		return &ClientSideClue{Kind: "source-map", ScriptURL: scriptURL, Value: truncateForPDF(raw, 120), Note: "Source map reference could not be resolved"}
	}
	clue := &ClientSideClue{Kind: "source-map", ScriptURL: scriptURL, Value: abs.String(), Note: "Bounded same-origin HEAD check performed"}
	reachable, status := headReachable(client, abs.String(), ua)
	clue.Reachable = &reachable
	clue.StatusCode = status
	return clue
}

func headReachable(client *http.Client, target string, ua string) (bool, int) {
	req, err := http.NewRequest(http.MethodHead, target, nil)
	if err != nil {
		return false, 0
	}
	req.Header.Set("User-Agent", ua)
	resp, err := client.Do(req)
	if err != nil {
		return false, 0
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
	return resp.StatusCode >= 200 && resp.StatusCode < 400, resp.StatusCode
}

func extractEndpointClues(pageURL *url.URL, scriptURL, content string) []ClientSideClue {
	out := make([]ClientSideClue, 0, 8)
	seen := map[string]bool{}
	for _, m := range apiPathRegex.FindAllStringSubmatch(content, -1) {
		if len(m) < 2 {
			continue
		}
		p := strings.TrimSpace(m[1])
		if p == "" {
			continue
		}
		val := p
		kind := "api-path"
		if pageURL != nil {
			u := *pageURL
			u.Path = p
			u.RawPath = ""
			u.RawQuery = ""
			u.Fragment = ""
			val = u.String()
			kind = "same-origin-api-path"
		}
		key := kind + "|" + val
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, ClientSideClue{Kind: kind, Value: val, ScriptURL: scriptURL, Note: "Discovered in bounded script content; candidate for authorized review"})
		if len(out) >= 20 {
			return out
		}
	}
	for _, m := range baasHostRegex.FindAllStringSubmatch(content, -1) {
		if len(m) < 2 {
			continue
		}
		host := strings.ToLower(strings.TrimSpace(m[1]))
		if host == "" {
			continue
		}
		key := "baas-host|" + host
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, ClientSideClue{Kind: "baas-host", Value: host, ScriptURL: scriptURL, Note: "Cloud/BaaS host reference found in bounded script content"})
		if len(out) >= 20 {
			break
		}
	}
	return out
}

func scanDOMSinks(scriptURL, content string) []ClientSideClue {
	lines := strings.Split(content, "\n")
	out := make([]ClientSideClue, 0, 8)
	seen := map[string]bool{}
	for i, line := range lines {
		locs := domSinkRegex.FindAllString(line, -1)
		if len(locs) == 0 {
			continue
		}
		for _, sink := range locs {
			key := sink + "|" + strconv.Itoa(i+1)
			if seen[key] {
				continue
			}
			seen[key] = true
			ctx := strings.TrimSpace(line)
			if len(ctx) > 120 {
				ctx = ctx[:120] + "..."
			}
			out = append(out, ClientSideClue{Kind: "dom-sink", Value: sink, ScriptURL: scriptURL, Line: i + 1, Context: sanitizeForPDF(ctx), Note: "Passive sink usage clue; data-flow not analyzed"})
			if len(out) >= 20 {
				return out
			}
		}
	}
	return out
}

func sanitizeIDFragment(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
			b.WriteRune(r)
		} else if r == '_' || r == ' ' {
			b.WriteRune('-')
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		return "clue"
	}
	return out
}

func inspectWebResource(client *http.Client, base *url.URL, path string, maxBytes int64, note string, ua string) *WebResourceInspector {
	target := joinFuzzURL(base, path)
	inspector := &WebResourceInspector{URL: target, Note: note}
	fetchClient := client
	if client != nil {
		transport := client.Transport
		if trace, ok := transport.(*redirectTraceTransport); ok && trace != nil {
			transport = trace.base
		}
		fetchClient = &http.Client{
			Timeout:   client.Timeout,
			Transport: transport,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	req, err := http.NewRequest(http.MethodGet, target, nil)
	if err != nil {
		inspector.Error = "Invalid inspector URL."
		return inspector
	}
	req.Header.Set("User-Agent", ua)
	resp, err := fetchClient.Do(req)
	if err != nil {
		inspector.Error = httpAnalysisErrorMessage(err)
		return inspector
	}
	defer resp.Body.Close()
	inspector.StatusCode = resp.StatusCode
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, maxBytes))
		inspector.Found = true
		inspector.Body = strings.TrimSpace(string(body))
		if inspector.Body == "" {
			inspector.Body = "(empty response body)"
		}
	}
	return inspector
}
