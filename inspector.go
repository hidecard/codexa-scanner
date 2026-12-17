package main

import (
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// ==========================================
// 15.2 RAW HTTP REQUEST/RESPONSE INSPECTOR & BOUNDED REPLAY
// ==========================================

// HTTPInspectorRequest represents a request to inspect or replay
type HTTPInspectorRequest struct {
	URL            string            `json:"url"`
	Method         string            `json:"method,omitempty"`
	Headers        map[string]string `json:"headers,omitempty"`
	Body           string            `json:"body,omitempty"`
	AllowPrivate   bool              `json:"allowPrivate,omitempty"`
	TimeoutSeconds int               `json:"timeoutSeconds,omitempty"`
}

// HTTPInspectorResponse represents the response from inspection or replay
type HTTPInspectorResponse struct {
	Request  *HTTPInspectorRequestDebug  `json:"request,omitempty"`
	Response *HTTPInspectorResponseDebug `json:"response,omitempty"`
	Error    string                      `json:"error,omitempty"`
}

type HTTPInspectorRequestDebug struct {
	URL     string            `json:"url"`
	Method  string            `json:"method"`
	Headers map[string]string `json:"headers"`
	Body    string            `json:"body,omitempty"`
}

type HTTPInspectorResponseDebug struct {
	StatusCode    int               `json:"statusCode"`
	Headers       map[string]string `json:"headers"`
	Body          string            `json:"body,omitempty"`
	BodyTruncated bool              `json:"bodyTruncated,omitempty"`
	TLS           *TLSDetails       `json:"tls,omitempty"`
}

// InspectHTTP inspects a URL and returns raw request/response details without storing in history
func (a *App) InspectHTTP(req HTTPInspectorRequest) HTTPInspectorResponse {
	if strings.TrimSpace(req.URL) == "" {
		return HTTPInspectorResponse{Error: "URL is required"}
	}

	// Validate URL
	parsedURL, err := url.Parse(req.URL)
	if err != nil {
		return HTTPInspectorResponse{Error: fmt.Sprintf("invalid URL: %v", err)}
	}

	// Only allow HTTP/HTTPS
	if parsedURL.Scheme != "http" && parsedURL.Scheme != "https" {
		return HTTPInspectorResponse{Error: "only HTTP and HTTPS schemes are allowed"}
	}

	// Default method
	method := strings.ToUpper(strings.TrimSpace(req.Method))
	if method == "" {
		method = "GET"
	}

	// Validate method - only safe methods allowed
	allowedMethods := map[string]bool{"GET": true, "HEAD": true, "OPTIONS": true}
	if !allowedMethods[method] {
		return HTTPInspectorResponse{Error: fmt.Sprintf("method %s not allowed (only GET, HEAD, OPTIONS)", method)}
	}

	// Timeout
	timeout := req.TimeoutSeconds
	if timeout <= 0 {
		timeout = 10
	}
	if timeout > 60 {
		timeout = 60
	}

	// Build request
	httpReq, err := http.NewRequest(method, req.URL, nil)
	if err != nil {
		return HTTPInspectorResponse{Error: fmt.Sprintf("failed to create request: %v", err)}
	}

	// Add custom headers
	for k, v := range req.Headers {
		httpReq.Header.Set(k, v)
	}

	// Default user agent if not set
	if httpReq.Header.Get("User-Agent") == "" {
		httpReq.Header.Set("User-Agent", "Codexa Scanner HTTP Inspector")
	}

	// Create client with scoped transport
	profile := resolveHTTPRequestProfile(HTTPRequestProfile{
		TimeoutSeconds: timeout,
		CustomHeaders:  nil,
		ProxyURL:       "",
	})

	client, err := newScopedHTTPClientWithProfile(req.URL, req.AllowPrivate, net.DefaultResolver, profile)
	if err != nil {
		return HTTPInspectorResponse{Error: fmt.Sprintf("failed to create client: %v", err)}
	}

	// Capture request for debugging
	reqDebug := HTTPInspectorRequestDebug{
		URL:     req.URL,
		Method:  method,
		Headers: make(map[string]string),
	}
	for k, v := range httpReq.Header {
		reqDebug.Headers[k] = strings.Join(v, ", ")
	}
	if req.Body != "" && (method == "POST" || method == "PUT" || method == "PATCH") {
		reqDebug.Body = req.Body
	}

	// Send request
	resp, err := client.Do(httpReq)
	if err != nil {
		return HTTPInspectorResponse{
			Request: &reqDebug,
			Error:   fmt.Sprintf("request failed: %v", err),
		}
	}
	defer resp.Body.Close()

	// Read response body (bounded)
	bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	bodyTruncated := false
	if resp.ContentLength > 64*1024 || int64(len(bodyBytes)) >= 64*1024 {
		bodyTruncated = true
	}

	// Capture response headers
	respHeaders := make(map[string]string)
	for k, v := range resp.Header {
		respHeaders[k] = strings.Join(v, ", ")
	}

	// TLS details if HTTPS
	var tlsDetails *TLSDetails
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
		tlsDetails = &TLSDetails{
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
	}

	return HTTPInspectorResponse{
		Request: &reqDebug,
		Response: &HTTPInspectorResponseDebug{
			StatusCode:    resp.StatusCode,
			Headers:       respHeaders,
			Body:          string(bodyBytes),
			BodyTruncated: bodyTruncated,
			TLS:           tlsDetails,
		},
	}
}

// ReplayHTTPRequest replays a previously captured request with optional modifications
func (a *App) ReplayHTTPRequest(originalReq HTTPInspectorRequest, modifications HTTPInspectorRequest) HTTPInspectorResponse {
	// Merge modifications into original request
	mergedReq := originalReq
	if modifications.Method != "" {
		mergedReq.Method = modifications.Method
	}
	if modifications.URL != "" {
		mergedReq.URL = modifications.URL
	}
	if modifications.Headers != nil {
		if mergedReq.Headers == nil {
			mergedReq.Headers = make(map[string]string)
		}
		for k, v := range modifications.Headers {
			mergedReq.Headers[k] = v
		}
	}
	if modifications.Body != "" {
		mergedReq.Body = modifications.Body
	}
	if modifications.AllowPrivate {
		mergedReq.AllowPrivate = true
	}
	if modifications.TimeoutSeconds > 0 {
		mergedReq.TimeoutSeconds = modifications.TimeoutSeconds
	}

	// Validate that the modified URL is within the same host/port scope as original
	originalURL, err := url.Parse(originalReq.URL)
	if err != nil {
		return HTTPInspectorResponse{Error: "original URL invalid"}
	}
	modifiedURL, err := url.Parse(mergedReq.URL)
	if err != nil {
		return HTTPInspectorResponse{Error: "modified URL invalid"}
	}

	// Check host and port match (scope enforcement)
	if !strings.EqualFold(originalURL.Hostname(), modifiedURL.Hostname()) {
		return HTTPInspectorResponse{Error: "replay URL must be within the same host scope"}
	}
	originalPort := originalURL.Port()
	modifiedPort := modifiedURL.Port()
	if originalPort == "" {
		if originalURL.Scheme == "https" {
			originalPort = "443"
		} else {
			originalPort = "80"
		}
	}
	if modifiedPort == "" {
		if modifiedURL.Scheme == "https" {
			modifiedPort = "443"
		} else {
			modifiedPort = "80"
		}
	}
	if originalPort != modifiedPort {
		return HTTPInspectorResponse{Error: "replay URL must be within the same port scope"}
	}

	return a.InspectHTTP(mergedReq)
}
