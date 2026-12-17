package main

import (
	"encoding/xml"
	"fmt"
	"os"
	"strings"
)

// ==========================================
// 15. TOOL INTEROPERABILITY - NMAP XML & SUBDOMAIN IMPORT
// ==========================================

// NmapXML structures for parsing nmap -oX output
type nmapXML struct {
	Hosts []nmapHost `xml:"host"`
}

type nmapHost struct {
	Status    nmapStatus    `xml:"status"`
	Address   []nmapAddress `xml:"address"`
	Hostnames nmapHostnames `xml:"hostnames"`
	Ports     nmapPorts     `xml:"ports"`
}

type nmapStatus struct {
	State string `xml:"state,attr"`
}

type nmapAddress struct {
	Addr     string `xml:"addr,attr"`
	AddrType string `xml:"addrtype,attr"`
}

type nmapHostnames struct {
	Hostname []nmapHostname `xml:"hostname"`
}

type nmapHostname struct {
	Name string `xml:"name,attr"`
	Type string `xml:"type,attr"`
}

type nmapPorts struct {
	Port []nmapPort `xml:"port"`
}

type nmapPort struct {
	Protocol string      `xml:"protocol,attr"`
	PortID   int         `xml:"portid,attr"`
	State    nmapState   `xml:"state"`
	Service  nmapService `xml:"service"`
}

type nmapState struct {
	State string `xml:"state,attr"`
}

type nmapService struct {
	Name      string `xml:"name,attr"`
	Product   string `xml:"product,attr"`
	Version   string `xml:"version,attr"`
	Extrainfo string `xml:"extrainfo,attr"`
	Method    string `xml:"method,attr"`
	Conf      string `xml:"conf,attr"`
}

// NmapImportResult represents the result of importing Nmap XML
type NmapImportResult struct {
	HostsProcessed    int      `json:"hostsProcessed"`
	HostsUp           int      `json:"hostsUp"`
	PortsFound        int      `json:"portsFound"`
	WebEndpointsFound int      `json:"webEndpointsFound"`
	Errors            []string `json:"errors,omitempty"`
}

// SubdomainImportResult represents the result of importing subdomain list
type SubdomainImportResult struct {
	SubdomainsLoaded  int      `json:"subdomainsLoaded"`
	DuplicatesRemoved int      `json:"duplicatesRemoved"`
	InvalidEntries    int      `json:"invalidEntries"`
	Errors            []string `json:"errors,omitempty"`
}

// ImportNmapXML parses nmap -oX XML output and stores port scan results in history.
// It also returns discovered HTTP/HTTPS endpoints for optional Web Audit.
func (a *App) ImportNmapXML(xmlData string) NmapImportResult {
	result := NmapImportResult{}
	if strings.TrimSpace(xmlData) == "" {
		result.Errors = append(result.Errors, "empty XML input")
		return result
	}

	var nmap nmapXML
	if err := xml.Unmarshal([]byte(xmlData), &nmap); err != nil {
		result.Errors = append(result.Errors, fmt.Sprintf("failed to parse Nmap XML: %v", err))
		return result
	}

	webEndpoints := make(map[string]bool)
	seenTargets := make(map[string]bool)

	for _, host := range nmap.Hosts {
		if host.Status.State != "up" {
			continue
		}
		result.HostsProcessed++
		result.HostsUp++

		// Get the primary IP address
		var ip string
		for _, addr := range host.Address {
			if addr.AddrType == "ipv4" || addr.AddrType == "ipv6" {
				ip = addr.Addr
				break
			}
		}
		if ip == "" {
			continue
		}

		// Get hostname if available
		hostname := ip
		for _, hn := range host.Hostnames.Hostname {
			if hn.Type == "PTR" || hn.Type == "user" {
				hostname = hn.Name
				break
			}
		}

		// Skip if already processed this target
		targetKey := normalizeTargetKey(ip, hostname)
		if seenTargets[targetKey] {
			continue
		}
		seenTargets[targetKey] = true

		// Process open ports
		var findings []PortFinding
		for _, port := range host.Ports.Port {
			if port.State.State != "open" {
				continue
			}
			result.PortsFound++

			serviceName := port.Service.Name
			if serviceName == "" {
				serviceName = commonPorts[port.PortID]
				if serviceName == "" {
					serviceName = "unknown"
				}
			}

			// Build banner from service info
			bannerParts := []string{}
			if port.Service.Product != "" {
				bannerParts = append(bannerParts, port.Service.Product)
			}
			if port.Service.Version != "" {
				bannerParts = append(bannerParts, port.Service.Version)
			}
			if port.Service.Extrainfo != "" {
				bannerParts = append(bannerParts, port.Service.Extrainfo)
			}
			banner := strings.Join(bannerParts, " ")

			finding := PortFinding{Port: port.PortID, Service: serviceName, Banner: banner}
			findings = append(findings, finding)

			// Check for HTTP/HTTPS ports
			if port.PortID == 80 || port.PortID == 443 || port.PortID == 8080 || port.PortID == 8443 {
				scheme := "http"
				if port.PortID == 443 || port.PortID == 8443 {
					scheme = "https"
				}
				endpoint := fmt.Sprintf("%s://%s:%d", scheme, ip, port.PortID)
				webEndpoints[endpoint] = true
				result.WebEndpointsFound++
			}
		}

		// Save to history
		if len(findings) > 0 {
			if err := a.saveHistory("port", targetKey, findings, 0); err != nil {
				result.Errors = append(result.Errors, fmt.Sprintf("failed to save history for %s: %v", targetKey, err))
			}
		}
	}

	return result
}

// normalizeTargetKey creates a consistent key for a target
func normalizeTargetKey(ip, hostname string) string {
	if hostname != "" && hostname != ip {
		return hostname
	}
	return ip
}

// ImportSubdomains imports a newline-delimited subdomain list from external recon tools.
// Each line should contain a single subdomain (e.g., from subfinder, amass).
func (a *App) ImportSubdomains(subdomainData string) SubdomainImportResult {
	result := SubdomainImportResult{}
	if strings.TrimSpace(subdomainData) == "" {
		result.Errors = append(result.Errors, "empty subdomain input")
		return result
	}

	seen := make(map[string]bool)
	lines := strings.Split(subdomainData, "\n")

	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		// Basic validation - must be a valid hostname
		if !isValidHostname(line) {
			result.InvalidEntries++
			result.Errors = append(result.Errors, fmt.Sprintf("invalid hostname: %s", line))
			continue
		}

		// Normalize
		line = strings.ToLower(strings.TrimSuffix(line, "."))

		if seen[line] {
			result.DuplicatesRemoved++
			continue
		}
		seen[line] = true
		result.SubdomainsLoaded++
	}

	return result
}

// isValidHostname checks if a string is a valid hostname
func isValidHostname(host string) bool {
	if len(host) == 0 || len(host) > 253 {
		return false
	}
	if strings.ContainsAny(host, " \t\r\n:/\\[]@") {
		return false
	}
	labels := strings.Split(host, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		if strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false
		}
		for _, r := range label {
			if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-') {
				return false
			}
		}
	}
	return true
}

// ImportNmapXMLFile imports Nmap XML from a file
func (a *App) ImportNmapXMLFile(filePath string) (NmapImportResult, error) {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return NmapImportResult{}, fmt.Errorf("failed to read file: %w", err)
	}
	// Limit file size to 10MB
	if len(data) > 10*1024*1024 {
		return NmapImportResult{}, fmt.Errorf("file too large (max 10MB)")
	}
	return a.ImportNmapXML(string(data)), nil
}

// ImportSubdomainsFile imports subdomains from a file
func (a *App) ImportSubdomainsFile(filePath string) (SubdomainImportResult, error) {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return SubdomainImportResult{}, fmt.Errorf("failed to read file: %w", err)
	}
	// Limit file size to 1MB
	if len(data) > 1024*1024 {
		return SubdomainImportResult{}, fmt.Errorf("file too large (max 1MB)")
	}
	return a.ImportSubdomains(string(data)), nil
}
