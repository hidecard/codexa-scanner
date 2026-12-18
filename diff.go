package main

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

// DiffChange is one value that changed between two snapshots.
type DiffChange struct {
	Label string `json:"label"`
	From  string `json:"from"`
	To    string `json:"to"`
}

// DiffSection groups added/removed/changed items under one heading.
type DiffSection struct {
	Title   string       `json:"title"`
	Added   []string     `json:"added"`
	Removed []string     `json:"removed"`
	Changed []DiffChange `json:"changed"`
}

// SnapshotDiff is the unified comparison of any two history entries of the
// same scan type, target, and workspace (P21.1).
type SnapshotDiff struct {
	ScanType string        `json:"scanType"`
	Target   string        `json:"target"`
	OlderID  int64         `json:"olderId"`
	NewerID  int64         `json:"newerId"`
	OlderAt  time.Time     `json:"olderAt"`
	NewerAt  time.Time     `json:"newerAt"`
	Sections []DiffSection `json:"sections"`
	Note     string        `json:"note,omitempty"`
}

type historySnapshot struct {
	id          int64
	scanType    string
	target      string
	workspaceID sql.NullInt64
	result      string
	createdAt   time.Time
}

func (a *App) loadHistorySnapshot(id int64) (historySnapshot, error) {
	var snap historySnapshot
	if a == nil || a.historyDB == nil {
		return snap, fmt.Errorf("history database is not available")
	}
	var created string
	err := a.historyDB.QueryRow(`SELECT id, scan_type, target, workspace_id, result_json, created_at
		FROM scan_history WHERE id = ?`, id).
		Scan(&snap.id, &snap.scanType, &snap.target, &snap.workspaceID, &snap.result, &created)
	if err == sql.ErrNoRows {
		return snap, fmt.Errorf("history entry %d not found", id)
	}
	if err != nil {
		return snap, err
	}
	snap.result = a.decField(snap.result)
	snap.createdAt, err = time.Parse(time.RFC3339Nano, created)
	return snap, err
}

// DiffHistoryEntries compares any two saved history entries. Both entries must
// share scan type, target, and workspace; order does not matter (the older
// snapshot is always the baseline). Supported types: port, http, dns,
// subdomain, tls, fuzzer, ip, cidr-sweep.
func (a *App) DiffHistoryEntries(firstID, secondID int64) (SnapshotDiff, error) {
	if firstID <= 0 || secondID <= 0 || firstID == secondID {
		return SnapshotDiff{}, fmt.Errorf("select two different history entries to compare")
	}
	first, err := a.loadHistorySnapshot(firstID)
	if err != nil {
		return SnapshotDiff{}, err
	}
	second, err := a.loadHistorySnapshot(secondID)
	if err != nil {
		return SnapshotDiff{}, err
	}
	if first.scanType != second.scanType {
		return SnapshotDiff{}, fmt.Errorf("cannot compare %s with %s: scan types must match", first.scanType, second.scanType)
	}
	if normalizeHistoryTarget(first.target) != normalizeHistoryTarget(second.target) {
		return SnapshotDiff{}, fmt.Errorf("cannot compare different targets (%s vs %s)", first.target, second.target)
	}
	if first.workspaceID != second.workspaceID {
		return SnapshotDiff{}, fmt.Errorf("cannot compare entries from different workspaces")
	}
	older, newer := first, second
	if second.createdAt.Before(first.createdAt) || (second.createdAt.Equal(first.createdAt) && second.id < first.id) {
		older, newer = second, first
	}
	diff := SnapshotDiff{
		ScanType: older.scanType,
		Target:   older.target,
		OlderID:  older.id,
		NewerID:  newer.id,
		OlderAt:  older.createdAt,
		NewerAt:  newer.createdAt,
		Sections: []DiffSection{},
	}
	switch older.scanType {
	case "port":
		diff.Sections, err = diffPortSnapshots(older.result, newer.result)
	case "http":
		diff.Sections, err = diffWebSnapshots(older.result, newer.result)
	case "dns":
		diff.Sections, err = diffDNSSnapshots(older.result, newer.result)
	case "subdomain":
		diff.Sections, err = diffSubdomainSnapshots(older.result, newer.result)
	case "tls":
		diff.Sections, err = diffTLSSnapshots(older.result, newer.result)
	case "fuzzer":
		diff.Sections, err = diffFuzzerSnapshots(older.result, newer.result)
	case "ip":
		diff.Sections, err = diffIPSnapshots(older.result, newer.result)
	case "cidr-sweep":
		diff.Sections, err = diffCIDRSnapshots(older.result, newer.result)
	default:
		return SnapshotDiff{}, fmt.Errorf("comparison is not supported for scan type %q", older.scanType)
	}
	if err != nil {
		return SnapshotDiff{}, fmt.Errorf("stored %s snapshot is unreadable: %w", older.scanType, err)
	}
	// Drop empty sections; a fully empty diff gets an explicit note.
	kept := diff.Sections[:0]
	for _, section := range diff.Sections {
		if len(section.Added)+len(section.Removed)+len(section.Changed) > 0 {
			kept = append(kept, section)
		}
	}
	diff.Sections = kept
	if len(diff.Sections) == 0 {
		diff.Note = "No differences between the two snapshots."
	}
	return diff, nil
}

func newSection(title string) DiffSection {
	return DiffSection{Title: title, Added: []string{}, Removed: []string{}, Changed: []DiffChange{}}
}

// setDiff returns sorted added (in newer only) and removed (in older only).
func setDiff(older, newer map[string]struct{}) (added, removed []string) {
	added, removed = []string{}, []string{}
	for v := range newer {
		if _, ok := older[v]; !ok {
			added = append(added, v)
		}
	}
	for v := range older {
		if _, ok := newer[v]; !ok {
			removed = append(removed, v)
		}
	}
	sort.Strings(added)
	sort.Strings(removed)
	return added, removed
}

func decodeObject(raw string) (map[string]any, error) {
	var obj map[string]any
	err := json.Unmarshal([]byte(raw), &obj)
	return obj, err
}

func diffPortSnapshots(olderRaw, newerRaw string) ([]DiffSection, error) {
	decode := func(raw string) (map[int]PortFinding, error) {
		var findings []PortFinding
		if err := json.Unmarshal([]byte(raw), &findings); err == nil && findings != nil {
			out := make(map[int]PortFinding, len(findings))
			for _, f := range findings {
				out[f.Port] = f
			}
			return out, nil
		}
		var numbers []int
		if err := json.Unmarshal([]byte(raw), &numbers); err != nil {
			return nil, err
		}
		out := make(map[int]PortFinding, len(numbers))
		for _, n := range numbers {
			out[n] = PortFinding{Port: n}
		}
		return out, nil
	}
	older, err := decode(olderRaw)
	if err != nil {
		return nil, err
	}
	newer, err := decode(newerRaw)
	if err != nil {
		return nil, err
	}
	ports := newSection("Ports")
	versions := newSection("Service version changed")
	label := func(f PortFinding) string {
		name := strconv.Itoa(f.Port)
		if f.Service != "" {
			name += "/" + f.Service
		}
		if f.Version != "" {
			name += " " + f.Version
		}
		return name
	}
	for port, f := range newer {
		old, ok := older[port]
		if !ok {
			ports.Added = append(ports.Added, "Port opened: "+label(f))
			continue
		}
		oldDesc := strings.TrimSpace(old.Service + " " + old.Version + " " + old.Protocol)
		newDesc := strings.TrimSpace(f.Service + " " + f.Version + " " + f.Protocol)
		if oldDesc != newDesc {
			versions.Changed = append(versions.Changed, DiffChange{
				Label: "Port " + strconv.Itoa(port), From: oldDesc, To: newDesc,
			})
		}
	}
	for port, f := range older {
		if _, ok := newer[port]; !ok {
			ports.Removed = append(ports.Removed, "Port closed: "+label(f))
		}
	}
	sort.Strings(ports.Added)
	sort.Strings(ports.Removed)
	sort.Slice(versions.Changed, func(i, j int) bool { return versions.Changed[i].Label < versions.Changed[j].Label })
	return []DiffSection{ports, versions}, nil
}

// webResults normalizes a stored http snapshot (single object or array) to a
// list keyed by URL.
func webResults(raw string) (map[string]map[string]any, error) {
	var list []map[string]any
	if err := json.Unmarshal([]byte(raw), &list); err == nil && list != nil {
		out := make(map[string]map[string]any, len(list))
		for _, item := range list {
			out[toStringValue(item["url"])] = item
		}
		return out, nil
	}
	obj, err := decodeObject(raw)
	if err != nil {
		return nil, err
	}
	return map[string]map[string]any{toStringValue(obj["url"]): obj}, nil
}

func diffWebSnapshots(olderRaw, newerRaw string) ([]DiffSection, error) {
	older, err := webResults(olderRaw)
	if err != nil {
		return nil, err
	}
	newer, err := webResults(newerRaw)
	if err != nil {
		return nil, err
	}
	headers := newSection("Security headers")
	findings := newSection("Findings")
	summary := newSection("Grade / risk / status")
	urls := map[string]struct{}{}
	for u := range older {
		urls[u] = struct{}{}
	}
	for u := range newer {
		urls[u] = struct{}{}
	}
	sortedURLs := make([]string, 0, len(urls))
	for u := range urls {
		sortedURLs = append(sortedURLs, u)
	}
	sort.Strings(sortedURLs)
	for _, u := range sortedURLs {
		old, hasOld := older[u]
		cur, hasNew := newer[u]
		prefix := ""
		if len(sortedURLs) > 1 && u != "" {
			prefix = u + " — "
		}
		if !hasOld {
			summary.Added = append(summary.Added, prefix+"URL added to audit")
			continue
		}
		if !hasNew {
			summary.Removed = append(summary.Removed, prefix+"URL removed from audit")
			continue
		}
		// "missing" lists absent headers: leaving the list means the header
		// was added; joining it means the header was removed.
		stillMissing, newlyMissing := setDiff(toStringSet(cur["missing"]), toStringSet(old["missing"]))
		for _, h := range stillMissing {
			headers.Added = append(headers.Added, prefix+"Header added: "+h)
		}
		for _, h := range newlyMissing {
			headers.Removed = append(headers.Removed, prefix+"Header removed: "+h)
		}
		newFindings, resolvedFindings := setDiff(toStringSetFromFindings(old["findings"]), toStringSetFromFindings(cur["findings"]))
		for _, id := range newFindings {
			findings.Added = append(findings.Added, prefix+"New finding: "+id)
		}
		for _, id := range resolvedFindings {
			findings.Removed = append(findings.Removed, prefix+"Resolved finding: "+id)
		}
		change := func(label, from, to string) {
			if from != to {
				summary.Changed = append(summary.Changed, DiffChange{Label: prefix + label, From: from, To: to})
			}
		}
		change("Grade", toStringValue(old["grade"]), toStringValue(cur["grade"]))
		change("Risk score", strconv.Itoa(toIntValue(old["riskScore"])), strconv.Itoa(toIntValue(cur["riskScore"])))
		change("Status code", strconv.Itoa(toIntValue(old["statusCode"])), strconv.Itoa(toIntValue(cur["statusCode"])))
		change("Server", toStringValue(old["server"]), toStringValue(cur["server"]))
		if oldDays, ok := tlsDaysRemaining(old["tls"]); ok {
			if newDays, ok := tlsDaysRemaining(cur["tls"]); ok {
				change("TLS cert days remaining", strconv.Itoa(oldDays), strconv.Itoa(newDays))
			}
		}
	}
	sort.Strings(headers.Added)
	sort.Strings(headers.Removed)
	sort.Strings(findings.Added)
	sort.Strings(findings.Removed)
	return []DiffSection{headers, findings, summary}, nil
}

func diffDNSSnapshots(olderRaw, newerRaw string) ([]DiffSection, error) {
	older, err := decodeObject(olderRaw)
	if err != nil {
		return nil, err
	}
	newer, err := decodeObject(newerRaw)
	if err != nil {
		return nil, err
	}
	sections := []DiffSection{}
	for _, rt := range []string{"a", "aaaa", "mx", "ns", "txt", "spf", "dmarc"} {
		added, removed := setDiff(toStringSet(older[rt]), toStringSet(newer[rt]))
		section := newSection("DNS " + strings.ToUpper(rt) + " records")
		for _, v := range added {
			section.Added = append(section.Added, "Record added: "+v)
		}
		for _, v := range removed {
			section.Removed = append(section.Removed, "Record removed: "+v)
		}
		sections = append(sections, section)
	}
	// PTR is a map of ip -> names; flatten to "ip -> name" strings.
	flattenPTR := func(obj map[string]any) map[string]struct{} {
		out := map[string]struct{}{}
		ptr, _ := obj["ptr"].(map[string]any)
		for ip, names := range ptr {
			for name := range toStringSet(names) {
				out[ip+" -> "+name] = struct{}{}
			}
		}
		return out
	}
	added, removed := setDiff(flattenPTR(older), flattenPTR(newer))
	ptrSection := newSection("DNS PTR records")
	for _, v := range added {
		ptrSection.Added = append(ptrSection.Added, "Record added: "+v)
	}
	for _, v := range removed {
		ptrSection.Removed = append(ptrSection.Removed, "Record removed: "+v)
	}
	sections = append(sections, ptrSection)
	policy := newSection("Email policy")
	rating := func(obj map[string]any) string {
		ep, _ := obj["emailPolicy"].(map[string]any)
		return toStringValue(ep["rating"])
	}
	if rating(older) != rating(newer) {
		policy.Changed = append(policy.Changed, DiffChange{Label: "Email policy rating", From: rating(older), To: rating(newer)})
	}
	return append(sections, policy), nil
}

func diffSubdomainSnapshots(olderRaw, newerRaw string) ([]DiffSection, error) {
	older, err := decodeObject(olderRaw)
	if err != nil {
		return nil, err
	}
	newer, err := decodeObject(newerRaw)
	if err != nil {
		return nil, err
	}
	added, removed := setDiff(toStringSet(older["names"]), toStringSet(newer["names"]))
	names := newSection("Subdomains")
	for _, v := range added {
		names.Added = append(names.Added, "New subdomain: "+v)
	}
	for _, v := range removed {
		names.Removed = append(names.Removed, "Subdomain gone: "+v)
	}
	clueSet := func(obj map[string]any) map[string]struct{} {
		out := map[string]struct{}{}
		clues, _ := obj["takeoverClues"].([]any)
		for _, item := range clues {
			m, _ := item.(map[string]any)
			if sub := toStringValue(m["subdomain"]); sub != "" {
				out[sub+" ("+toStringValue(m["provider"])+", "+toStringValue(m["status"])+")"] = struct{}{}
			}
		}
		return out
	}
	clueAdded, clueRemoved := setDiff(clueSet(older), clueSet(newer))
	clues := newSection("Takeover clues")
	for _, v := range clueAdded {
		clues.Added = append(clues.Added, "New takeover clue: "+v)
	}
	for _, v := range clueRemoved {
		clues.Removed = append(clues.Removed, "Takeover clue resolved: "+v)
	}
	return []DiffSection{names, clues}, nil
}

func diffTLSSnapshots(olderRaw, newerRaw string) ([]DiffSection, error) {
	older, err := decodeObject(olderRaw)
	if err != nil {
		return nil, err
	}
	newer, err := decodeObject(newerRaw)
	if err != nil {
		return nil, err
	}
	cert := newSection("TLS certificate")
	negotiation := newSection("TLS negotiation")
	change := func(section *DiffSection, label, from, to string) {
		if from != to {
			section.Changed = append(section.Changed, DiffChange{Label: label, From: from, To: to})
		}
	}
	replaced := toStringValue(older["subject"]) != toStringValue(newer["subject"]) ||
		toStringValue(older["issuer"]) != toStringValue(newer["issuer"]) ||
		toStringValue(older["notAfter"]) != toStringValue(newer["notAfter"])
	if replaced {
		cert.Changed = append(cert.Changed, DiffChange{
			Label: "Certificate replaced",
			From:  toStringValue(older["subject"]) + " (expires " + toStringValue(older["notAfter"]) + ")",
			To:    toStringValue(newer["subject"]) + " (expires " + toStringValue(newer["notAfter"]) + ")",
		})
	}
	change(&cert, "Issuer", toStringValue(older["issuer"]), toStringValue(newer["issuer"]))
	change(&cert, "Days remaining", strconv.Itoa(toIntValue(older["daysRemaining"])), strconv.Itoa(toIntValue(newer["daysRemaining"])))
	change(&cert, "Trusted", strconv.FormatBool(older["trusted"] == true), strconv.FormatBool(newer["trusted"] == true))
	change(&cert, "Self-signed", strconv.FormatBool(older["selfSigned"] == true), strconv.FormatBool(newer["selfSigned"] == true))
	if days := toIntValue(newer["daysRemaining"]); days <= 14 {
		cert.Changed = append(cert.Changed, DiffChange{
			Label: "Certificate expiring soon",
			From:  strconv.Itoa(toIntValue(older["daysRemaining"])) + " days remaining",
			To:    strconv.Itoa(days) + " days remaining",
		})
	}
	sanAdded, sanRemoved := setDiff(toStringSet(older["sans"]), toStringSet(newer["sans"]))
	for _, v := range sanAdded {
		cert.Added = append(cert.Added, "SAN added: "+v)
	}
	for _, v := range sanRemoved {
		cert.Removed = append(cert.Removed, "SAN removed: "+v)
	}
	change(&negotiation, "TLS version", toStringValue(older["tlsVersion"]), toStringValue(newer["tlsVersion"]))
	change(&negotiation, "Cipher suite", toStringValue(older["cipherSuite"]), toStringValue(newer["cipherSuite"]))
	change(&negotiation, "Negotiated protocol", toStringValue(older["negotiatedProtocol"]), toStringValue(newer["negotiatedProtocol"]))
	return []DiffSection{cert, negotiation}, nil
}

func diffFuzzerSnapshots(olderRaw, newerRaw string) ([]DiffSection, error) {
	older, err := decodeObject(olderRaw)
	if err != nil {
		return nil, err
	}
	newer, err := decodeObject(newerRaw)
	if err != nil {
		return nil, err
	}
	added, removed := setDiff(toStringSetFromPathFindings(older["paths"]), toStringSetFromPathFindings(newer["paths"]))
	paths := newSection("Discovered paths")
	for _, v := range added {
		paths.Added = append(paths.Added, "New path: "+v)
	}
	for _, v := range removed {
		paths.Removed = append(paths.Removed, "Path gone: "+v)
	}
	return []DiffSection{paths}, nil
}

func diffIPSnapshots(olderRaw, newerRaw string) ([]DiffSection, error) {
	older, err := decodeObject(olderRaw)
	if err != nil {
		return nil, err
	}
	newer, err := decodeObject(newerRaw)
	if err != nil {
		return nil, err
	}
	section := newSection("IP information")
	change := func(label, from, to string) {
		if from != to {
			section.Changed = append(section.Changed, DiffChange{Label: label, From: from, To: to})
		}
	}
	change("Address class", toStringValue(older["addressClass"]), toStringValue(newer["addressClass"]))
	rdapField := func(obj map[string]any, field string) string {
		rdap, _ := obj["rdap"].(map[string]any)
		return toStringValue(rdap[field])
	}
	change("RDAP network", rdapField(older, "name"), rdapField(newer, "name"))
	change("RDAP country", rdapField(older, "country"), rdapField(newer, "country"))
	added, removed := setDiff(toStringSet(older["reverseDns"]), toStringSet(newer["reverseDns"]))
	for _, v := range added {
		section.Added = append(section.Added, "Reverse DNS added: "+v)
	}
	for _, v := range removed {
		section.Removed = append(section.Removed, "Reverse DNS removed: "+v)
	}
	return []DiffSection{section}, nil
}

func diffCIDRSnapshots(olderRaw, newerRaw string) ([]DiffSection, error) {
	older, err := decodeObject(olderRaw)
	if err != nil {
		return nil, err
	}
	newer, err := decodeObject(newerRaw)
	if err != nil {
		return nil, err
	}
	hostSet := func(obj map[string]any) map[string]struct{} {
		out := map[string]struct{}{}
		hosts, _ := obj["hosts"].([]any)
		for _, item := range hosts {
			if s, ok := item.(string); ok && s != "" {
				out[s] = struct{}{}
				continue
			}
			if m, ok := item.(map[string]any); ok {
				if ip := toStringValue(m["ip"]); ip != "" {
					out[ip] = struct{}{}
				}
			}
		}
		return out
	}
	added, removed := setDiff(hostSet(older), hostSet(newer))
	hosts := newSection("Live hosts")
	// Per-host open ports, flattened as "ip:port".
	portSet := func(obj map[string]any) map[string]struct{} {
		out := map[string]struct{}{}
		hostList, _ := obj["hosts"].([]any)
		for _, item := range hostList {
			m, _ := item.(map[string]any)
			ip := toStringValue(m["ip"])
			ports, _ := m["ports"].([]any)
			for _, p := range ports {
				pm, _ := p.(map[string]any)
				if ip != "" {
					out[ip+":"+strconv.Itoa(toIntValue(pm["port"]))] = struct{}{}
				}
			}
		}
		return out
	}
	portsAdded, portsRemoved := setDiff(portSet(older), portSet(newer))
	ports := newSection("Host ports")
	for _, v := range portsAdded {
		ports.Added = append(ports.Added, "Port opened: "+v)
	}
	for _, v := range portsRemoved {
		ports.Removed = append(ports.Removed, "Port closed: "+v)
	}
	for _, v := range added {
		hosts.Added = append(hosts.Added, "New host: "+v)
	}
	for _, v := range removed {
		hosts.Removed = append(hosts.Removed, "Host gone: "+v)
	}
	return []DiffSection{hosts, ports}, nil
}
