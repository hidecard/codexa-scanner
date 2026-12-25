package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// appVersion is the current release version; bump with each release.
const appVersion = "1.6.0"

const updateCheckURL = "https://api.github.com/repos/hidecard/codexa-scanner/releases/latest"
const updateCacheTTL = 24 * time.Hour

type UpdateInfo struct {
	Current         string `json:"current"`
	Latest          string `json:"latest"`
	UpdateAvailable bool   `json:"updateAvailable"`
	URL             string `json:"url"`
	CheckedAt       string `json:"checkedAt"`
	Error           string `json:"error,omitempty"`
}

var updateHTTPClient = &http.Client{Timeout: 8 * time.Second}
var updateEndpoint = updateCheckURL

func parseSemver(v string) ([3]int, bool) {
	v = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(v), "v"))
	if i := strings.IndexAny(v, "-+"); i >= 0 {
		v = v[:i]
	}
	parts := strings.Split(v, ".")
	if len(parts) != 3 {
		return [3]int{}, false
	}
	var out [3]int
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return [3]int{}, false
		}
		out[i] = n
	}
	return out, true
}

func semverNewer(latest, current string) bool {
	l, ok1 := parseSemver(latest)
	c, ok2 := parseSemver(current)
	if !ok1 || !ok2 {
		return false
	}
	for i := 0; i < 3; i++ {
		if l[i] != c[i] {
			return l[i] > c[i]
		}
	}
	return false
}

// CheckForUpdates queries GitHub for the latest release. It never downloads
// or installs anything. Auto checks (force=false) are throttled to once per
// 24h via app_settings; offline failures return Error instead of failing.
func (a *App) CheckForUpdates(force bool) UpdateInfo {
	info := UpdateInfo{Current: appVersion, CheckedAt: time.Now().UTC().Format(time.RFC3339)}
	if !force && a != nil && a.historyDB != nil {
		if last := a.getSetting("update_last_check"); last != "" {
			if t, err := time.Parse(time.RFC3339, last); err == nil && time.Since(t) < updateCacheTTL {
				if cached := a.getSetting("update_latest"); cached != "" {
					info.Latest = cached
					info.URL = a.getSetting("update_url")
					info.UpdateAvailable = semverNewer(cached, appVersion)
					info.CheckedAt = last
					return info
				}
			}
		}
	}
	req, err := http.NewRequest(http.MethodGet, updateEndpoint, nil)
	if err != nil {
		info.Error = err.Error()
		return info
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "CodexaScanner/"+appVersion)
	resp, err := updateHTTPClient.Do(req)
	if err != nil {
		info.Error = "offline or unreachable: " + err.Error()
		return info
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		info.Error = fmt.Sprintf("GitHub returned HTTP %d", resp.StatusCode)
		return info
	}
	var payload struct {
		TagName string `json:"tag_name"`
		HTMLURL string `json:"html_url"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil || payload.TagName == "" {
		info.Error = "unexpected response from GitHub"
		return info
	}
	info.Latest = strings.TrimPrefix(payload.TagName, "v")
	info.URL = payload.HTMLURL
	info.UpdateAvailable = semverNewer(info.Latest, appVersion)
	if a != nil && a.historyDB != nil {
		_ = a.setSetting("update_last_check", info.CheckedAt)
		_ = a.setSetting("update_latest", info.Latest)
		_ = a.setSetting("update_url", info.URL)
	}
	return info
}
