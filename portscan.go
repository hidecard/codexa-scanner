package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"github.com/wailsapp/wails/v2/pkg/runtime"
	"log"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
)

// ==========================================
// 1. REAL-TIME PORT SCANNER + BANNER GRABBER
// ==========================================

type PortFinding struct {
	Port         int    `json:"port"`
	Service      string `json:"service"`
	Banner       string `json:"banner"`
	Protocol     string `json:"protocol,omitempty"`     // e.g., "TLS", "SSH", "SMTP", "HTTP", "Redis"
	Version      string `json:"version,omitempty"`      // Extracted version string
	Fingerprint  string `json:"fingerprint,omitempty"`  // Additional fingerprint details
	TLSSupported bool   `json:"tlsSupported,omitempty"` // Whether TLS is supported on this port
	TLSCipher    string `json:"tlsCipher,omitempty"`    // Negotiated TLS cipher
}

var commonPorts = map[int]string{
	21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
	80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS", 445: "SMB",
	3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 6379: "Redis",
	8080: "HTTP-Proxy", 8443: "HTTPS-Alt", 27017: "MongoDB",
}

func grabBanner(ctx context.Context, conn net.Conn, target string, port int) string {
	stopClose := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stopClose()
	defer conn.Close()
	conn.SetReadDeadline(time.Now().Add(1200 * time.Millisecond))

	// HTTP/HTTPS port - send HEAD request
	if port == 80 || port == 8080 || port == 8000 {
		fmt.Fprintf(conn, "HEAD / HTTP/1.0\r\nHost: %s\r\n\r\n", target)
	}

	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if err != nil || n == 0 {
		return ""
	}

	raw := string(buf[:n])
	// HTTP response - extract Server header
	if strings.HasPrefix(raw, "HTTP/") {
		for _, line := range strings.Split(raw, "\r\n") {
			if strings.HasPrefix(strings.ToLower(line), "server:") {
				return strings.TrimSpace(line)
			}
		}
		return strings.Split(raw, "\r\n")[0]
	}

	// Non-HTTP Banner (SSH, FTP, SMTP)
	clean := strings.TrimSpace(strings.Split(raw, "\n")[0])
	if len(clean) > 80 {
		clean = clean[:80] + "..."
	}
	return clean
}

func grabBannerWithProtocol(ctx context.Context, conn net.Conn, target string, port int) (string, string, string, bool, string) {
	// First get basic banner
	banner := grabBanner(ctx, conn, target, port)

	var protocol, version string
	var tlsSupported bool
	var tlsCipher string

	// Protocol-specific active probing
	switch port {
	case 22: // SSH
		protocol, version, _ = probeSSH(ctx, conn, target)
	case 25, 587, 465: // SMTP
		protocol, version, _ = probeSMTP(ctx, conn, target)
	case 443, 8443: // HTTPS
		protocol, version, _, tlsSupported, tlsCipher = probeTLS(ctx, conn, target)
	case 80, 8080, 8000: // HTTP
		protocol, version, _ = probeHTTP(ctx, conn, target)
	case 6379: // Redis
		protocol, version, _ = probeRedis(ctx, conn, target)
	}

	return banner, protocol, version, tlsSupported, tlsCipher
}

func probeSSH(ctx context.Context, conn net.Conn, target string) (string, string, string) {
	// SSH banner is typically sent immediately on connect
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if err != nil || n == 0 {
		return "", "", ""
	}
	raw := string(buf[:n])
	// SSH banner format: SSH-2.0-OpenSSH_8.9p1 Ubuntu-3
	if strings.HasPrefix(raw, "SSH-") {
		parts := strings.Split(raw, "-")
		if len(parts) >= 3 {
			version := strings.Join(parts[2:], "-")
			return "SSH", strings.TrimSpace(version), "SSH banner: " + strings.TrimSpace(raw)
		}
		return "SSH", "", "SSH banner: " + strings.TrimSpace(raw)
	}
	return "", "", ""
}

func probeSMTP(ctx context.Context, conn net.Conn, target string) (string, string, string) {
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	// Send EHLO
	_, err := fmt.Fprintf(conn, "EHLO %s\r\n", target)
	if err != nil {
		return "", "", ""
	}
	buf := make([]byte, 1024)
	n, err := conn.Read(buf)
	if err != nil || n == 0 {
		return "", "", ""
	}
	raw := string(buf[:n])
	// Parse EHLO response for version
	lines := strings.Split(raw, "\n")
	var version string
	for _, line := range lines {
		if strings.HasPrefix(line, "220 ") || strings.HasPrefix(line, "250 ") {
			if version == "" {
				version = strings.TrimSpace(line)
			}
		}
	}
	return "SMTP", version, "SMTP EHLO response: " + strings.TrimSpace(raw)
}

func probeTLS(ctx context.Context, conn net.Conn, target string) (string, string, string, bool, string) {
	// Perform TLS handshake to get version and cipher
	tlsConfig := &tls.Config{
		ServerName:         target,
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS10,
		MaxVersion:         tls.VersionTLS13,
	}
	tlsConn := tls.Client(conn, tlsConfig)
	err := tlsConn.HandshakeContext(ctx)
	if err != nil {
		return "", "", "", false, ""
	}
	defer tlsConn.Close()
	state := tlsConn.ConnectionState()
	version := tlsVersionName(state.Version)
	cipher := tls.CipherSuiteName(state.CipherSuite)
	return "TLS", version, "TLS " + version + " " + cipher, true, cipher
}

func probeHTTP(ctx context.Context, conn net.Conn, target string) (string, string, string) {
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	// Send OPTIONS request
	_, err := fmt.Fprintf(conn, "OPTIONS * HTTP/1.1\r\nHost: %s\r\n\r\n", target)
	if err != nil {
		return "", "", ""
	}
	buf := make([]byte, 1024)
	n, err := conn.Read(buf)
	if err != nil || n == 0 {
		return "", "", ""
	}
	raw := string(buf[:n])
	// Parse response for Server header and Allow header
	var server, allow string
	for _, line := range strings.Split(raw, "\r\n") {
		if strings.HasPrefix(strings.ToLower(line), "server:") {
			server = strings.TrimSpace(line)
		}
		if strings.HasPrefix(strings.ToLower(line), "allow:") {
			allow = strings.TrimSpace(line)
		}
	}
	details := "HTTP OPTIONS response"
	if server != "" {
		details += "; " + server
	}
	if allow != "" {
		details += "; " + allow
	}
	return "HTTP", server, details
}

func probeRedis(ctx context.Context, conn net.Conn, target string) (string, string, string) {
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	// Send PING command (Redis protocol: *1\r\n$4\r\nPING\r\n)
	_, err := fmt.Fprintf(conn, "*1\r\n$4\r\nPING\r\n")
	if err != nil {
		return "", "", ""
	}
	buf := make([]byte, 256)
	n, err := conn.Read(buf)
	if err != nil || n == 0 {
		return "", "", ""
	}
	raw := string(buf[:n])
	// Redis PONG response: +PONG\r\n
	if strings.Contains(raw, "PONG") {
		return "Redis", "PONG", "Redis PING: +PONG"
	}
	return "Redis", "", "Redis response: " + strings.TrimSpace(raw)
}

func normalizePortScanTarget(raw string) (string, error) {
	for _, char := range raw {
		if unicode.IsControl(char) {
			return "", fmt.Errorf("target must not contain control characters")
		}
	}
	target := strings.TrimSpace(raw)
	if target == "" {
		return "", fmt.Errorf("target is required")
	}
	for _, char := range target {
		if char > unicode.MaxASCII {
			return "", fmt.Errorf("use an ASCII hostname (IDN names must be written in punycode)")
		}
	}
	if address, err := netip.ParseAddr(target); err == nil {
		return address.String(), nil
	}
	if strings.ContainsAny(target, ":[]/?#@\\") || strings.ContainsAny(target, " \t") {
		return "", fmt.Errorf("enter a bare IP address or hostname without a URL, brackets, or port")
	}

	target = strings.ToLower(target)
	hostname := strings.TrimSuffix(target, ".")
	if hostname == "" || len(hostname) > 253 {
		return "", fmt.Errorf("hostname must contain between 1 and 253 characters")
	}
	labels := strings.Split(hostname, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return "", fmt.Errorf("hostname labels must contain between 1 and 63 characters")
		}
		for i, char := range label {
			valid := char >= 'a' && char <= 'z' || char >= '0' && char <= '9' || char == '-'
			if !valid || char == '-' && (i == 0 || i == len(label)-1) {
				return "", fmt.Errorf("hostname labels may use letters, digits, and internal hyphens only")
			}
		}
	}
	allNumeric := true
	for _, label := range labels {
		for _, char := range label {
			if char < '0' || char > '9' {
				allNumeric = false
				break
			}
		}
	}
	if allNumeric {
		return "", fmt.Errorf("numeric-only target is not a valid IPv4 address or hostname")
	}
	return target, nil
}

func (a *App) StartPortScan(target string, startPort, endPort, workers, timeoutMs int, scopeConfirmed bool) string {
	if a == nil {
		return "Scanner unavailable"
	}
	var err error
	target, err = normalizePortScanTarget(target)
	if err != nil {
		return err.Error()
	}
	if !scopeConfirmed {
		return "Confirm authorization for this target and port range before scanning"
	}
	if startPort < 1 || endPort > 65535 || startPort > endPort {
		return "Invalid port range (1-65535)"
	}
	workers, timeout := normalizePortScanLimits(endPort-startPort+1, workers, timeoutMs)

	parent := a.ctx
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithCancel(parent)
	a.scanMu.Lock()
	if a.activeScan != nil {
		a.scanMu.Unlock()
		cancel()
		return "A scan is already running or stopping"
	}
	a.nextScanID++
	scan := &portScan{id: a.nextScanID, ctx: ctx, cancel: cancel, done: make(chan struct{}), status: scanStatusRunning}
	a.activeScan = scan
	a.scanMu.Unlock()

	a.emitScanEvent("scan:status", string(scanStatusRunning))
	go a.runPortScan(scan, target, startPort, endPort, workers, timeout)
	return "STARTED"
}

func normalizePortScanLimits(totalPorts, workers, timeoutMs int) (int, time.Duration) {
	if workers <= 0 {
		workers = defaultScanWorkers
	}
	if workers > maxScanWorkers {
		workers = maxScanWorkers
	}
	if totalPorts > 0 && workers > totalPorts {
		workers = totalPorts
	}
	if timeoutMs <= 0 {
		timeoutMs = defaultScanTimeout
	}
	if timeoutMs > maxScanTimeout {
		timeoutMs = maxScanTimeout
	}
	return workers, time.Duration(timeoutMs) * time.Millisecond
}

func (a *App) emitScanEvent(event string, data any) {
	if a != nil && a.ctx != nil {
		runtime.EventsEmit(a.ctx, event, data)
	}
}

type scanTargetResolver interface {
	LookupIPAddr(context.Context, string) ([]net.IPAddr, error)
}

func resolveScanTarget(ctx context.Context, target string, resolver scanTargetResolver) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if ip, err := netip.ParseAddr(target); err == nil {
		return ip.String(), nil
	}
	addresses, err := resolver.LookupIPAddr(ctx, target)
	if err != nil {
		return "", fmt.Errorf("resolve target: %w", err)
	}
	return selectScanAddress(addresses)
}

func selectScanAddress(addresses []net.IPAddr) (string, error) {
	valid := make([]net.IPAddr, 0, len(addresses))
	for _, address := range addresses {
		if address.IP.To16() != nil {
			valid = append(valid, address)
		}
	}
	if len(valid) == 0 {
		return "", fmt.Errorf("hostname has no usable IP addresses")
	}
	sort.Slice(valid, func(i, j int) bool {
		left4, right4 := valid[i].IP.To4(), valid[j].IP.To4()
		if (left4 != nil) != (right4 != nil) {
			return left4 != nil
		}
		left, right := valid[i].IP.To16(), valid[j].IP.To16()
		if left4 != nil {
			left, right = left4, right4
		}
		if order := bytes.Compare(left, right); order != 0 {
			return order < 0
		}
		return valid[i].Zone < valid[j].Zone
	})
	return valid[0].String(), nil
}

func (a *App) runPortScan(scan *portScan, target string, startPort, endPort, workers int, timeout time.Duration) {
	totalPorts := endPort - startPort + 1
	var scannedCount int64
	var wg sync.WaitGroup
	var findingsMu sync.Mutex
	var scanFindings []PortFinding
	ports := make(chan int, workers)
	dialer := &net.Dialer{Timeout: timeout}

	status := scanStatusCompleted
	defer func() {
		if recovered := recover(); recovered != nil {
			status = scanStatusFailed
			log.Printf("Codexa Scanner: port scan %d failed: %v", scan.id, recovered)
		}
		if scan.ctx.Err() != nil && status != scanStatusFailed {
			status = scanStatusCancelled
		}
		if status == scanStatusCompleted {
			findingsMu.Lock()
			snapshot := append([]PortFinding(nil), scanFindings...)
			findingsMu.Unlock()
			if err := a.saveHistory("port", target, snapshot, 0); err != nil {
				log.Printf("Codexa Scanner: saving port scan history: %v", err)
			}
		}
		scan.status = status
		scan.cancel()
		a.emitScanEvent("scan:status", string(status))
		a.emitScanEvent("scan:done", string(status))
		a.scanMu.Lock()
		if a.activeScan == scan {
			a.activeScan = nil
		}
		a.scanMu.Unlock()
		close(scan.done)
	}()

	resolveCtx, cancelResolve := context.WithTimeout(scan.ctx, scanResolveTimeout)
	resolvedTarget, err := resolveScanTarget(resolveCtx, target, net.DefaultResolver)
	cancelResolve()
	if err != nil {
		if scan.ctx.Err() != nil {
			status = scanStatusCancelled
		} else {
			status = scanStatusFailed
			a.emitScanEvent("scan:error", fmt.Sprintf("Could not resolve %q: %v", target, err))
		}
		return
	}
	a.emitScanEvent("scan:target", resolvedTarget)

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for port := range ports {
				if scan.ctx.Err() != nil {
					return
				}
				address := net.JoinHostPort(resolvedTarget, strconv.Itoa(port))
				conn, err := dialer.DialContext(scan.ctx, "tcp", address)
				if err == nil {
					banner, protocol, version, tlsSupported, tlsCipher := grabBannerWithProtocol(scan.ctx, conn, target, port)
					svc := commonPorts[port]
					if svc == "" {
						svc = "unknown"
					}
					finding := PortFinding{
						Port:         port,
						Service:      svc,
						Banner:       banner,
						Protocol:     protocol,
						Version:      version,
						TLSSupported: tlsSupported,
						TLSCipher:    tlsCipher,
					}
					findingsMu.Lock()
					scanFindings = append(scanFindings, finding)
					findingsMu.Unlock()
					a.emitScanEvent("port:found", finding)
				}

				curr := atomic.AddInt64(&scannedCount, 1)
				if scan.ctx.Err() == nil && (curr%25 == 0 || int(curr) == totalPorts) {
					pct := int((float64(curr) / float64(totalPorts)) * 100)
					a.emitScanEvent("scan:progress", pct)
				}
			}
		}()
	}

Loop:
	for port := startPort; port <= endPort; port++ {
		select {
		case <-scan.ctx.Done():
			break Loop
		case ports <- port:
		}
	}
	close(ports)
	wg.Wait()
}

func (a *App) StopPortScan() {
	if a == nil {
		return
	}
	a.scanMu.Lock()
	scan := a.activeScan
	a.scanMu.Unlock()
	if scan != nil {
		scan.cancel()
	}
}

// CIDRSweepResult contains results for a /24 CIDR port sweep.
type CIDRSweepResult struct {
	CIDR      string           `json:"cidr"`
	Hosts     []CIDRHostResult `json:"hosts"`
	Error     string           `json:"error,omitempty"`
	Scanned   int              `json:"scanned"`
	LiveHosts int              `json:"liveHosts"`
}

// CIDRHostResult contains port scan results for a single host in a CIDR sweep.
type CIDRHostResult struct {
	IP              string          `json:"ip"`
	Hostname        string          `json:"hostname,omitempty"`
	Ports           []PortFinding   `json:"ports,omitempty"`
	Error           string          `json:"error,omitempty"`
	AdvisoryMatches []AdvisoryMatch `json:"advisoryMatches,omitempty"`
}

// internal type for collecting sweep results
type cidrHostResult struct {
	ip              string
	hostname        string
	ports           []PortFinding
	err             string
	advisoryMatches []AdvisoryMatch
}

// StartCIDRSweep starts a bounded /24 CIDR port sweep with explicit scope confirmation.
func (a *App) StartCIDRSweep(cidr string, startPort, endPort, workers, timeoutMs int, scopeConfirmed bool, rps, jitterMs int) string {
	if a == nil {
		return "Scanner unavailable"
	}
	// Validate CIDR is IPv4 /24
	_, ipNet, err := net.ParseCIDR(cidr)
	if err != nil {
		return "Invalid CIDR notation (e.g., 192.168.1.0/24)"
	}
	ones, bits := ipNet.Mask.Size()
	if bits != 32 || ones != 24 {
		return "Only IPv4 /24 CIDR ranges are supported for sweep"
	}
	// Ensure it's a network address (host bits zero)
	if !ipNet.IP.Equal(ipNet.IP.Mask(ipNet.Mask)) {
		return "CIDR must be a network address (host bits zero), e.g., 192.168.1.0/24"
	}
	// Validate ports
	if startPort < 1 || endPort > 65535 || startPort > endPort {
		return "Invalid port range (1-65535)"
	}
	if !scopeConfirmed {
		return "Confirm authorization for this CIDR range and port range before sweeping"
	}
	workers, timeout := normalizePortScanLimits(endPort-startPort+1, workers, timeoutMs)

	rate := ScanRateControl{RPS: rps, JitterMs: jitterMs}.normalized()

	parent := a.ctx
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithCancel(parent)
	a.scanMu.Lock()
	if a.activeScan != nil {
		a.scanMu.Unlock()
		cancel()
		return "A scan is already running or stopping"
	}
	a.nextScanID++
	scan := &portScan{id: a.nextScanID, ctx: ctx, cancel: cancel, done: make(chan struct{}), status: scanStatusRunning}
	a.activeScan = scan
	a.scanMu.Unlock()

	a.emitScanEvent("scan:status", string(scanStatusRunning))
	go a.runCIDRSweep(scan, cidr, startPort, endPort, workers, timeout, rate)
	return "STARTED"
}

func (a *App) runCIDRSweep(scan *portScan, cidr string, startPort, endPort, workers int, timeout time.Duration, rate ScanRateControl) {
	_, ipNet, _ := net.ParseCIDR(cidr)
	// Generate all IPs in the /24
	baseIP := ipNet.IP.To4()
	if baseIP == nil {
		a.emitScanEvent("scan:error", "Invalid IPv4 CIDR")
		a.finishCIDRSweep(scan, cidr, scanStatusFailed, nil)
		return
	}

	totalIPs := 256
	portsPerHost := endPort - startPort + 1
	totalPortChecks := int64(totalIPs * portsPerHost)
	var scannedCount int64
	var liveHosts int64

	// Result collection
	results := make([]cidrHostResult, 0, totalIPs)
	var resultsMu sync.Mutex

	dialer := &net.Dialer{Timeout: timeout}

	// Host-level worker pool
	hostChan := make(chan uint8, workers)
	var wg sync.WaitGroup

	status := scanStatusCompleted
	defer func() {
		if recovered := recover(); recovered != nil {
			status = scanStatusFailed
			log.Printf("Codexa Scanner: CIDR sweep %d failed: %v", scan.id, recovered)
		}
		if scan.ctx.Err() != nil && status != scanStatusFailed {
			status = scanStatusCancelled
		}
		a.finishCIDRSweep(scan, cidr, status, results)
	}()

	a.emitScanEvent("scan:target", cidr)

	// Start host workers
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for hostOffset := range hostChan {
				if scan.ctx.Err() != nil {
					return
				}
				// Check pause
				a.waitIfPaused(scan.ctx)

				ip := make(net.IP, 4)
				copy(ip, baseIP)
				ip[3] = hostOffset
				ipStr := ip.String()

				// Quick host alive check on first port
				firstPortAddr := net.JoinHostPort(ipStr, strconv.Itoa(startPort))
				conn, err := dialer.DialContext(scan.ctx, "tcp", firstPortAddr)
				hostAlive := err == nil
				if conn != nil {
					conn.Close()
				}

				if !hostAlive {
					// Still count as scanned for progress
					curr := atomic.AddInt64(&scannedCount, int64(portsPerHost))
					if scan.ctx.Err() == nil {
						pct := int((float64(curr) / float64(totalPortChecks)) * 100)
						a.emitScanEvent("scan:progress", pct)
					}
					continue
				}

				atomic.AddInt64(&liveHosts, 1)

				// Try reverse DNS lookup (best effort)
				hostname := ""
				ctxResolve, cancelResolve := context.WithTimeout(scan.ctx, 2*time.Second)
				if names, err := net.DefaultResolver.LookupAddr(ctxResolve, ipStr); err == nil && len(names) > 0 {
					hostname = strings.TrimSuffix(names[0], ".")
				}
				cancelResolve()

				// Scan ports on this live host
				var hostPorts []PortFinding
				var lastRate time.Time
				for port := startPort; port <= endPort; port++ {
					if scan.ctx.Err() != nil {
						break
					}
					var ok bool
					lastRate, ok = a.waitForRateSlot(scan.ctx, lastRate, rate)
					if !ok {
						break
					}

					address := net.JoinHostPort(ipStr, strconv.Itoa(port))
					conn, err := dialer.DialContext(scan.ctx, "tcp", address)
					if err == nil {
						banner, protocol, version, tlsSupported, tlsCipher := grabBannerWithProtocol(scan.ctx, conn, ipStr, port)
						svc := commonPorts[port]
						if svc == "" {
							svc = "unknown"
						}
						finding := PortFinding{
							Port:         port,
							Service:      svc,
							Banner:       banner,
							Protocol:     protocol,
							Version:      version,
							TLSSupported: tlsSupported,
							TLSCipher:    tlsCipher,
						}
						hostPorts = append(hostPorts, finding)
						a.emitScanEvent("port:found", finding)
						conn.Close()
					}

					curr := atomic.AddInt64(&scannedCount, 1)
					if scan.ctx.Err() == nil && (curr%25 == 0 || curr == totalPortChecks) {
						pct := int((float64(curr) / float64(totalPortChecks)) * 100)
						a.emitScanEvent("scan:progress", pct)
					}
				}

				resultsMu.Lock()
				// Collect advisory matches from banners
				var advisoryMatches []AdvisoryMatch
				for _, pf := range hostPorts {
					if pf.Banner != "" {
						matches := collectAdvisoryMatches(pf.Banner, "", "", nil, "", "")
						advisoryMatches = append(advisoryMatches, matches...)
					}
				}
				// Deduplicate advisory matches
				seenAdv := make(map[string]bool)
				var uniqueAdv []AdvisoryMatch
				for _, am := range advisoryMatches {
					key := am.Product + ":" + am.DetectedVersion + ":" + am.Source
					if !seenAdv[key] {
						seenAdv[key] = true
						uniqueAdv = append(uniqueAdv, am)
					}
				}
				results = append(results, cidrHostResult{ip: ipStr, hostname: hostname, ports: hostPorts, advisoryMatches: uniqueAdv})
				resultsMu.Unlock()
			}
		}()
	}

	// Feed host offsets to workers
	for offset := 0; offset < 256; offset++ {
		select {
		case <-scan.ctx.Done():
			break
		case hostChan <- uint8(offset):
		}
	}
	close(hostChan)
	wg.Wait()

	// Sort results by IP
	sort.Slice(results, func(i, j int) bool {
		ip1 := net.ParseIP(results[i].ip).To4()
		ip2 := net.ParseIP(results[j].ip).To4()
		return bytes.Compare(ip1, ip2) < 0
	})
}

func (a *App) finishCIDRSweep(scan *portScan, cidr string, status scanStatus, results []cidrHostResult) {
	var sweepResult CIDRSweepResult
	if results != nil {
		sweepResult = CIDRSweepResult{
			CIDR:  cidr,
			Hosts: make([]CIDRHostResult, 0, len(results)),
		}
		for _, r := range results {
			sweepResult.Hosts = append(sweepResult.Hosts, CIDRHostResult{
				IP:              r.ip,
				Hostname:        r.hostname,
				Ports:           r.ports,
				Error:           r.err,
				AdvisoryMatches: r.advisoryMatches,
			})
		}
		sweepResult.Scanned = len(results)
		for _, h := range sweepResult.Hosts {
			if len(h.Ports) > 0 {
				sweepResult.LiveHosts++
			}
		}
	}

	if status == scanStatusCompleted {
		if err := a.saveHistory("cidr-sweep", cidr, sweepResult, 0); err != nil {
			log.Printf("Codexa Scanner: saving CIDR sweep history: %v", err)
		}
	}

	scan.status = status
	scan.cancel()
	a.emitScanEvent("scan:status", string(status))
	a.emitScanEvent("scan:done", string(status))
	a.emitScanEvent("cidr:sweep-done", sweepResult)
	a.scanMu.Lock()
	if a.activeScan == scan {
		a.activeScan = nil
	}
	a.scanMu.Unlock()
	close(scan.done)
}
