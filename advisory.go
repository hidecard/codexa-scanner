package main

import (
	"encoding/json"
	"fmt"
	"gopkg.in/yaml.v3"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
)

// ==========================================
// 4. PASSIVE VERSION-TO-CVE ADVISORY MATCHER
// ==========================================

type AdvisoryCVE struct {
	CVE              string   `json:"cve"`
	Title            string   `json:"title"`
	AffectedVersions string   `json:"affectedVersions"`
	FixedVersion     string   `json:"fixedVersion"`
	Severity         string   `json:"severity"`
	Description      string   `json:"description"`
	References       []string `json:"references"`
}

type AdvisoryEntry struct {
	Product string        `json:"product"`
	CVEs    []AdvisoryCVE `json:"cves"`
}

type AdvisoryMatch struct {
	Product         string        `json:"product"`
	DetectedVersion string        `json:"detectedVersion,omitempty"`
	Matches         []AdvisoryCVE `json:"matches"`
	Source          string        `json:"source"` // "banner", "server-header", "powered-by", "technology", "tls"
}

type CustomSecretPattern struct {
	ID          string `json:"id" yaml:"id"`
	Name        string `json:"name" yaml:"name"`
	Pattern     string `json:"pattern" yaml:"pattern"`
	Severity    string `json:"severity" yaml:"severity"`
	Description string `json:"description" yaml:"description"`
}

type CustomHeaderRule struct {
	ID          string `json:"id" yaml:"id"`
	Name        string `json:"name" yaml:"name"`
	Header      string `json:"header" yaml:"header"`
	Match       string `json:"match" yaml:"match"`
	Severity    string `json:"severity" yaml:"severity"`
	Description string `json:"description" yaml:"description"`
}

type CustomPathWordlist struct {
	ID    string   `json:"id" yaml:"id"`
	Name  string   `json:"name" yaml:"name"`
	Paths []string `json:"paths" yaml:"paths"`
}

type CustomRulesFile struct {
	SecretPatterns []CustomSecretPattern `json:"secretPatterns" yaml:"secretPatterns"`
	HeaderRules    []CustomHeaderRule    `json:"headerRules" yaml:"headerRules"`
	PathWordlists  []CustomPathWordlist  `json:"pathWordlists" yaml:"pathWordlists"`
}

var (
	advisoryData     []AdvisoryEntry
	advisoryDataOnce sync.Once
	advisoryLoadErr  error
)

func loadAdvisoryData() ([]AdvisoryEntry, error) {
	advisoryDataOnce.Do(func() {
		data, err := os.ReadFile(filepath.Join("knowledge", "advisory.json"))
		if err != nil {
			advisoryLoadErr = fmt.Errorf("failed to read advisory data: %w", err)
			return
		}
		if err := json.Unmarshal(data, &advisoryData); err != nil {
			advisoryLoadErr = fmt.Errorf("failed to parse advisory data: %w", err)
			return
		}
	})
	return advisoryData, advisoryLoadErr
}

func loadCustomRules(path string) (*CustomRulesFile, error) {
	if strings.TrimSpace(path) == "" {
		return nil, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("failed to read custom rules file: cannot find the file %q", path)
		}
		return nil, fmt.Errorf("failed to read custom rules file: %w", err)
	}
	// File size limit: 100KB
	if len(data) > 100*1024 {
		return nil, fmt.Errorf("custom rules file too large (max 100KB): %d bytes", len(data))
	}
	var rules CustomRulesFile
	ext := strings.ToLower(filepath.Ext(path))
	if ext == ".yaml" || ext == ".yml" {
		if err := yaml.Unmarshal(data, &rules); err != nil {
			return nil, fmt.Errorf("failed to parse YAML custom rules: %w", err)
		}
	} else if ext == ".json" {
		if err := json.Unmarshal(data, &rules); err != nil {
			return nil, fmt.Errorf("failed to parse JSON custom rules: %w", err)
		}
	} else {
		return nil, fmt.Errorf("unsupported custom rules file format (use .yaml, .yml, or .json): %s", path)
	}

	// Validate and compile secret patterns
	if len(rules.SecretPatterns) > 50 {
		return nil, fmt.Errorf("too many secret patterns (max 50): %d", len(rules.SecretPatterns))
	}
	for i, sp := range rules.SecretPatterns {
		if len(sp.Pattern) > 500 {
			return nil, fmt.Errorf("secret pattern %d too long (max 500 chars): %d", i, len(sp.Pattern))
		}
		if err := validateRegexPattern(sp.Pattern); err != nil {
			return nil, fmt.Errorf("secret pattern %d (%s) invalid: %w", i, sp.ID, err)
		}
		// Pre-compile to verify it works and cache for performance
		_, err := regexp.Compile(sp.Pattern)
		if err != nil {
			return nil, fmt.Errorf("secret pattern %d (%s) failed to compile: %w", i, sp.ID, err)
		}
	}

	// Validate header rules
	if len(rules.HeaderRules) > 50 {
		return nil, fmt.Errorf("too many header rules (max 50): %d", len(rules.HeaderRules))
	}
	for i, hr := range rules.HeaderRules {
		if len(hr.Match) > 500 {
			return nil, fmt.Errorf("header rule %d match pattern too long (max 500 chars): %d", i, len(hr.Match))
		}
		if err := validateRegexPattern(hr.Match); err != nil {
			return nil, fmt.Errorf("header rule %d (%s) match pattern invalid: %w", i, hr.ID, err)
		}
		_, err := regexp.Compile(hr.Match)
		if err != nil {
			return nil, fmt.Errorf("header rule %d (%s) match pattern failed to compile: %w", i, hr.ID, err)
		}
	}

	// Validate path wordlists
	if len(rules.PathWordlists) > 20 {
		return nil, fmt.Errorf("too many path wordlists (max 20): %d", len(rules.PathWordlists))
	}
	for i, pw := range rules.PathWordlists {
		if len(pw.Paths) > 200 {
			return nil, fmt.Errorf("path wordlist %d (%s) too many paths (max 200): %d", i, pw.ID, len(pw.Paths))
		}
		for j, p := range pw.Paths {
			if len(p) > 500 {
				return nil, fmt.Errorf("path wordlist %d (%s) path %d too long (max 500 chars): %d", i, pw.ID, j, len(p))
			}
		}
	}

	return &rules, nil
}

// validateRegexPattern checks for patterns that could cause catastrophic backtracking (ReDoS).
// Go's regexp engine uses RE2 (linear-time guarantee), but we still reject obviously dangerous patterns.
func validateRegexPattern(pattern string) error {
	// Reject patterns with nested quantifiers on overlapping character classes
	// e.g., (a+)+, (a*)*, (.+)+ - these can cause exponential backtracking in backtracking engines
	// Note: RE2 handles these safely, but we reject them for defense in depth and portability
	dangerousPatterns := []string{
		`\(\?\:.*[+*]\)[+*]`,  // (?:...)+ or (?:...)*
		`\([^)]*[+*]\)[+*]`,   // (...) + or *
		`\(\?[^)]*[+*]\)[+*]`, // (?...) + or *
	}
	for _, dp := range dangerousPatterns {
		if matched, _ := regexp.MatchString(dp, pattern); matched {
			return fmt.Errorf("pattern contains potentially catastrophic nested quantifier")
		}
	}
	// Limit pattern complexity: reject patterns with excessive alternation or grouping
	if strings.Count(pattern, "|") > 20 {
		return fmt.Errorf("pattern has too many alternations (max 20)")
	}
	if strings.Count(pattern, "(") > 30 {
		return fmt.Errorf("pattern has too many capture groups (max 30)")
	}
	return nil
}

func extractVersionFromBanner(banner string) (product, version string) {
	bannerLower := strings.ToLower(banner)

	// SSH version extraction: SSH-2.0-OpenSSH_9.2p1
	if strings.HasPrefix(bannerLower, "ssh-") {
		if idx := strings.Index(bannerLower, "openssh_"); idx != -1 {
			versionPart := banner[idx+len("OpenSSH_"):]
			version = strings.TrimSpace(strings.Split(versionPart, " ")[0])
			return "OpenSSH", version
		}
		if idx := strings.Index(bannerLower, "dropbear"); idx != -1 {
			versionPart := banner[idx+len("Dropbear"):]
			version = strings.TrimSpace(strings.Split(versionPart, " ")[0])
			return "Dropbear", version
		}
	}

	// HTTP Server header: nginx/1.24.0, Apache/2.4.58, Microsoft-IIS/10.0
	if strings.Contains(bannerLower, "server:") || strings.Contains(bannerLower, "http/") {
		serverIdx := strings.Index(bannerLower, "server:")
		if serverIdx != -1 {
			serverLine := strings.TrimSpace(banner[serverIdx+len("server:"):])
			serverLine = strings.Split(serverLine, "\r")[0]
			serverLine = strings.Split(serverLine, "\n")[0]
			return parseServerHeader(serverLine)
		}
	}

	// FTP banner: 220 ProFTPD 1.3.7 Server
	if strings.HasPrefix(bannerLower, "220") || strings.HasPrefix(bannerLower, "230") {
		if strings.Contains(bannerLower, "proftpd") {
			return "ProFTPD", extractVersionAfter(banner, "ProFTPD")
		}
		if strings.Contains(bannerLower, "vsftpd") {
			return "vsftpd", extractVersionAfter(banner, "vsftpd")
		}
		if strings.Contains(bannerLower, "pure-ftpd") {
			return "Pure-FTPd", extractVersionAfter(banner, "Pure-FTPd")
		}
	}

	// SMTP banner: 220 mail.example.com ESMTP Postfix
	if strings.HasPrefix(bannerLower, "220") && strings.Contains(bannerLower, "postfix") {
		return "Postfix", extractVersionAfter(banner, "Postfix")
	}
	if strings.HasPrefix(bannerLower, "220") && strings.Contains(bannerLower, "exim") {
		return "Exim", extractVersionAfter(banner, "Exim")
	}

	// MySQL banner: 5.7.33-0ubuntu0.18.04.1
	if strings.Contains(bannerLower, "mysql") {
		return "MySQL", extractVersionAfter(banner, "MySQL")
	}

	// PostgreSQL banner
	if strings.Contains(bannerLower, "postgresql") {
		return "PostgreSQL", extractVersionAfter(banner, "PostgreSQL")
	}

	// Redis banner
	if strings.Contains(bannerLower, "redis") {
		return "Redis", extractVersionAfter(banner, "Redis")
	}

	// MongoDB banner
	if strings.Contains(bannerLower, "mongodb") {
		return "MongoDB", extractVersionAfter(banner, "MongoDB")
	}

	return "", ""
}

func parseServerHeader(server string) (product, version string) {
	server = strings.TrimSpace(server)
	parts := strings.Split(server, " ")
	for _, part := range parts {
		if strings.Contains(part, "/") {
			pv := strings.Split(part, "/")
			if len(pv) == 2 {
				return pv[0], pv[1]
			}
		}
	}
	// Try to extract product name from known patterns
	if strings.Contains(strings.ToLower(server), "nginx") {
		return "nginx", extractVersionAfter(server, "nginx/")
	}
	if strings.Contains(strings.ToLower(server), "apache") {
		return "Apache httpd", extractVersionAfter(server, "Apache/")
	}
	if strings.Contains(strings.ToLower(server), "iis") || strings.Contains(strings.ToLower(server), "microsoft") {
		return "Microsoft-IIS", extractVersionAfter(server, "Microsoft-IIS/")
	}
	if strings.Contains(strings.ToLower(server), "openresty") {
		return "OpenResty", extractVersionAfter(server, "openresty/")
	}
	return "", ""
}

func extractVersionAfter(haystack, needle string) string {
	idx := strings.Index(strings.ToLower(haystack), strings.ToLower(needle))
	if idx == -1 {
		return ""
	}
	after := haystack[idx+len(needle):]
	// Extract version-like pattern (numbers, dots, hyphens, letters)
	var version strings.Builder
	for i, r := range after {
		if (r >= '0' && r <= '9') || r == '.' || r == '-' || r == '_' || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') {
			version.WriteRune(r)
		} else if version.Len() > 0 {
			break
		} else if i > 0 {
			break
		}
	}
	v := strings.Trim(version.String(), "._-")
	return v
}

func extractVersionFromPoweredBy(poweredBy string) (product, version string) {
	poweredBy = strings.TrimSpace(poweredBy)
	if poweredBy == "" {
		return "", ""
	}
	// X-Powered-By: PHP/8.2.0, Express, ASP.NET, Next.js
	if strings.Contains(strings.ToLower(poweredBy), "php") {
		return "PHP", extractVersionAfter(poweredBy, "PHP/")
	}
	if strings.Contains(strings.ToLower(poweredBy), "express") {
		return "Express", extractVersionAfter(poweredBy, "Express/")
	}
	if strings.Contains(strings.ToLower(poweredBy), "asp.net") {
		return "ASP.NET", extractVersionAfter(poweredBy, "ASP.NET/")
	}
	if strings.Contains(strings.ToLower(poweredBy), "next.js") || strings.Contains(strings.ToLower(poweredBy), "nextjs") {
		return "Next.js", extractVersionAfter(poweredBy, "Next.js/")
	}
	// Generic: Product/Version
	parts := strings.Split(poweredBy, "/")
	if len(parts) == 2 {
		return parts[0], parts[1]
	}
	return "", ""
}

func extractVersionFromTechnology(tech string) (product, version string) {
	techLower := strings.ToLower(tech)
	// Technologies from fingerprinting: "WordPress", "Laravel", "Next.js", "PHP", "Express", "ASP.NET"
	// These don't typically include versions, but we can check for version patterns
	if strings.Contains(techLower, "wordpress") {
		return "WordPress", ""
	}
	if strings.Contains(techLower, "laravel") {
		return "Laravel", ""
	}
	if strings.Contains(techLower, "next.js") {
		return "Next.js", ""
	}
	if strings.Contains(techLower, "php") {
		return "PHP", ""
	}
	if strings.Contains(techLower, "express") {
		return "Express", ""
	}
	if strings.Contains(techLower, "asp.net") {
		return "ASP.NET", ""
	}
	if strings.Contains(techLower, "django") {
		return "Django", ""
	}
	if strings.Contains(techLower, "rails") {
		return "Ruby on Rails", ""
	}
	return "", ""
}

func versionLessThan(v1, v2 string) bool {
	// Simple version comparison for semantic versions
	// Handles formats like: 1.2.3, 1.2.3-p1, 9.8p1, 7.2.5, etc.
	v1Parts := parseVersionParts(v1)
	v2Parts := parseVersionParts(v2)

	maxLen := len(v1Parts)
	if len(v2Parts) > maxLen {
		maxLen = len(v2Parts)
	}

	for i := 0; i < maxLen; i++ {
		var p1, p2 int
		if i < len(v1Parts) {
			p1 = v1Parts[i]
		}
		if i < len(v2Parts) {
			p2 = v2Parts[i]
		}
		if p1 < p2 {
			return true
		}
		if p1 > p2 {
			return false
		}
	}
	return false
}

func parseVersionParts(version string) []int {
	var parts []int
	for _, part := range strings.Split(version, ".") {
		// Handle suffixes like "p1", "rc1", "-alpha"
		numStr := ""
		for _, r := range part {
			if r >= '0' && r <= '9' {
				numStr += string(r)
			} else {
				break
			}
		}
		if numStr != "" {
			if n, err := strconv.Atoi(numStr); err == nil {
				parts = append(parts, n)
			}
		} else {
			parts = append(parts, 0)
		}
	}
	return parts
}

func isVersionAffected(detectedVersion, affectedRange, fixedVersion string) bool {
	if detectedVersion == "" {
		return false
	}
	// affectedRange format: "< 9.8p1" or "< 3.0.16, < 3.1.6"
	// fixedVersion format: "9.8p1" or "3.0.16 / 3.1.6"

	// Check against fixed versions (more reliable)
	fixedVersions := strings.Split(fixedVersion, "/")
	for _, fv := range fixedVersions {
		fv = strings.TrimSpace(fv)
		if fv != "" && versionLessThan(detectedVersion, fv) {
			return true
		}
	}

	// Also check affected range
	ranges := strings.Split(affectedRange, ",")
	for _, r := range ranges {
		r = strings.TrimSpace(r)
		if strings.HasPrefix(r, "<") {
			threshold := strings.TrimSpace(r[1:])
			if threshold != "" && versionLessThan(detectedVersion, threshold) {
				return true
			}
		}
	}
	return false
}

func matchAdvisoriesForProduct(product, version string) []AdvisoryCVE {
	advisories, err := loadAdvisoryData()
	if err != nil {
		return nil
	}
	var matches []AdvisoryCVE
	for _, entry := range advisories {
		if strings.EqualFold(entry.Product, product) {
			for _, cve := range entry.CVEs {
				if isVersionAffected(version, cve.AffectedVersions, cve.FixedVersion) {
					matches = append(matches, cve)
				}
			}
		}
	}
	return matches
}

func collectAdvisoryMatches(banner, serverHeader, poweredBy string, technologies []string, tlsVersion, cipherSuite string) []AdvisoryMatch {
	var matches []AdvisoryMatch
	seen := make(map[string]bool) // product:version:source to dedupe

	// From banner
	if product, version := extractVersionFromBanner(banner); product != "" && version != "" {
		key := product + ":" + version + ":banner"
		if !seen[key] {
			advisoryMatches := matchAdvisoriesForProduct(product, version)
			if len(advisoryMatches) > 0 {
				matches = append(matches, AdvisoryMatch{
					Product:         product,
					DetectedVersion: version,
					Matches:         advisoryMatches,
					Source:          "banner",
				})
				seen[key] = true
			}
		}
	}

	// From Server header
	if product, version := parseServerHeader(serverHeader); product != "" && version != "" {
		key := product + ":" + version + ":server-header"
		if !seen[key] {
			advisoryMatches := matchAdvisoriesForProduct(product, version)
			if len(advisoryMatches) > 0 {
				matches = append(matches, AdvisoryMatch{
					Product:         product,
					DetectedVersion: version,
					Matches:         advisoryMatches,
					Source:          "server-header",
				})
				seen[key] = true
			}
		}
	}

	// From X-Powered-By
	if product, version := extractVersionFromPoweredBy(poweredBy); product != "" && version != "" {
		key := product + ":" + version + ":powered-by"
		if !seen[key] {
			advisoryMatches := matchAdvisoriesForProduct(product, version)
			if len(advisoryMatches) > 0 {
				matches = append(matches, AdvisoryMatch{
					Product:         product,
					DetectedVersion: version,
					Matches:         advisoryMatches,
					Source:          "powered-by",
				})
				seen[key] = true
			}
		}
	}

	// From technologies (no version, just product name matching for critical advisories)
	for _, tech := range technologies {
		if product, _ := extractVersionFromTechnology(tech); product != "" {
			key := product + "::technology"
			if !seen[key] {
				advisoryMatches := matchAdvisoriesForProduct(product, "")
				if len(advisoryMatches) > 0 {
					matches = append(matches, AdvisoryMatch{
						Product:         product,
						DetectedVersion: "",
						Matches:         advisoryMatches,
						Source:          "technology",
					})
					seen[key] = true
				}
			}
		}
	}

	// TLS/SSL version checks
	if tlsVersion != "" {
		if strings.Contains(strings.ToLower(tlsVersion), "ssl") || strings.Contains(strings.ToLower(tlsVersion), "tls 1.0") || strings.Contains(strings.ToLower(tlsVersion), "tls 1.1") {
			// Match against OpenSSL advisories for weak protocols
			key := "OpenSSL::tls"
			if !seen[key] {
				advisoryMatches := matchAdvisoriesForProduct("OpenSSL", "")
				if len(advisoryMatches) > 0 {
					matches = append(matches, AdvisoryMatch{
						Product:         "OpenSSL",
						DetectedVersion: tlsVersion,
						Matches:         advisoryMatches,
						Source:          "tls",
					})
					seen[key] = true
				}
			}
		}
	}

	return matches
}
