// tlsaudit — TLS certificate and HTTP security header auditor
//
// Connects to one or more HTTPS hosts, inspects the TLS handshake and
// certificate, then makes an HTTP request and checks for security headers.
// Runs all audits concurrently using goroutines.
//
// Usage:
//   tlsaudit example.com
//   tlsaudit example.com github.com google.com
//   tlsaudit --file hosts.txt --json
//   tlsaudit --port 8443 internal.example.com
//   tlsaudit --file hosts.txt | grep CRITICAL

package main

import (
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"text/tabwriter"
	"time"
)

// ── Result types ──────────────────────────────────────────────────────────────

// CertInfo holds the fields we care about from the server's leaf certificate.
type CertInfo struct {
	Subject      string    `json:"subject"`
	Issuer       string    `json:"issuer"`
	SANs         []string  `json:"sans"`
	NotAfter     time.Time `json:"not_after"`
	DaysLeft     int       `json:"days_left"`
	Expired      bool      `json:"expired"`
	SoonExpiring bool      `json:"soon_expiring"` // < 30 days remaining
}

// TLSInfo summarises the negotiated TLS session.
type TLSInfo struct {
	Version     string `json:"version"`
	IsWeak      bool   `json:"is_weak"` // true if TLS 1.0 or TLS 1.1
	CipherSuite string `json:"cipher_suite"`
}

// HeaderCheck records whether a security header was present and its value.
type HeaderCheck struct {
	Present bool   `json:"present"`
	Value   string `json:"value,omitempty"`
	Note    string `json:"note,omitempty"` // misconfiguration hint
}

// AuditResult is the complete output for one host.
type AuditResult struct {
	Host    string                 `json:"host"`
	Port    string                 `json:"port"`
	Cert    *CertInfo              `json:"cert,omitempty"`
	TLS     *TLSInfo               `json:"tls,omitempty"`
	Headers map[string]HeaderCheck `json:"headers,omitempty"`
	Issues  []Issue                `json:"issues"`
	Error   string                 `json:"error,omitempty"`
}

// Issue represents a single security finding with a severity and description.
type Issue struct {
	Severity string `json:"severity"` // CRITICAL | HIGH | MEDIUM | INFO
	Detail   string `json:"detail"`
}

// ── Constants ─────────────────────────────────────────────────────────────────

var tlsVersionNames = map[uint16]string{
	tls.VersionTLS10: "TLS 1.0",
	tls.VersionTLS11: "TLS 1.1",
	tls.VersionTLS12: "TLS 1.2",
	tls.VersionTLS13: "TLS 1.3",
}

// securityHeaders is the ordered list of HTTP response headers we check.
// These are the headers recommended by OWASP and Mozilla Observatory.
var securityHeaders = []string{
	"Strict-Transport-Security",
	"Content-Security-Policy",
	"X-Content-Type-Options",
	"X-Frame-Options",
	"Referrer-Policy",
	"Permissions-Policy",
}

// ── Core audit logic ──────────────────────────────────────────────────────────

// audit dials host:port over TLS, inspects the certificate and TLS session,
// then makes an HTTPS GET and checks security response headers.
// All findings are returned as AuditResult — never panics, errors go in result.Error.
func audit(host, port string, timeout time.Duration) AuditResult {
	result := AuditResult{
		Host:    host,
		Port:    port,
		Issues:  []Issue{},
		Headers: make(map[string]HeaderCheck),
	}

	addr := net.JoinHostPort(host, port)

	// ── Step 1: TLS handshake ─────────────────────────────────────────────────
	//
	// We dial with the system's default TLS configuration so we negotiate
	// the best protocol the server supports, then inspect what was agreed.
	dialer := &net.Dialer{Timeout: timeout}
	conn, err := tls.DialWithDialer(dialer, "tcp", addr, &tls.Config{
		ServerName: host, // enables SNI — required for virtual-hosted HTTPS
	})
	if err != nil {
		result.Error = fmt.Sprintf("connection failed: %v", err)
		return result
	}
	defer conn.Close()

	state := conn.ConnectionState()

	// ── Step 2: Certificate inspection ───────────────────────────────────────
	//
	// PeerCertificates[0] is the leaf (server) certificate.
	// We check: expiry, issuer, and Subject Alternative Names.
	if len(state.PeerCertificates) > 0 {
		cert := state.PeerCertificates[0]
		daysLeft := int(time.Until(cert.NotAfter).Hours() / 24)

		ci := &CertInfo{
			Subject:      cert.Subject.CommonName,
			Issuer:       cert.Issuer.CommonName,
			SANs:         cert.DNSNames,
			NotAfter:     cert.NotAfter,
			DaysLeft:     daysLeft,
			Expired:      daysLeft < 0,
			SoonExpiring: daysLeft >= 0 && daysLeft < 30,
		}
		result.Cert = ci

		switch {
		case ci.Expired:
			result.Issues = append(result.Issues, Issue{
				Severity: "CRITICAL",
				Detail:   fmt.Sprintf("Certificate expired %d days ago (expired %s)", -daysLeft, cert.NotAfter.Format("2006-01-02")),
			})
		case ci.SoonExpiring:
			result.Issues = append(result.Issues, Issue{
				Severity: "HIGH",
				Detail:   fmt.Sprintf("Certificate expires in %d days (%s)", daysLeft, cert.NotAfter.Format("2006-01-02")),
			})
		}
	}

	// ── Step 3: TLS version check ─────────────────────────────────────────────
	//
	// TLS 1.0 and 1.1 are deprecated by RFC 8996 (March 2021).
	// Modern servers should negotiate TLS 1.2 minimum; TLS 1.3 preferred.
	versionName, known := tlsVersionNames[state.Version]
	if !known {
		versionName = fmt.Sprintf("Unknown (0x%04x)", state.Version)
	}
	isWeak := state.Version == tls.VersionTLS10 || state.Version == tls.VersionTLS11

	result.TLS = &TLSInfo{
		Version:     versionName,
		IsWeak:      isWeak,
		CipherSuite: tls.CipherSuiteName(state.CipherSuite),
	}

	if isWeak {
		result.Issues = append(result.Issues, Issue{
			Severity: "HIGH",
			Detail:   fmt.Sprintf("%s is deprecated per RFC 8996 — upgrade to TLS 1.2+", versionName),
		})
	}

	// ── Step 4: HTTP security headers ────────────────────────────────────────
	//
	// We make a fresh HTTPS GET without following redirects so we capture
	// the headers on the exact response (a redirect may strip security headers).
	url := fmt.Sprintf("https://%s", host)
	if port != "443" {
		url = fmt.Sprintf("https://%s:%s", host, port)
	}

	client := &http.Client{
		Timeout: timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse // don't follow redirects
		},
	}

	resp, httpErr := client.Get(url)
	if httpErr == nil {
		defer resp.Body.Close()

		for _, h := range securityHeaders {
			val := resp.Header.Get(h)
			check := HeaderCheck{Present: val != "", Value: val}

			// Validate specific headers beyond mere presence
			switch h {
			case "X-Content-Type-Options":
				if val != "" && !strings.EqualFold(val, "nosniff") {
					check.Note = fmt.Sprintf("should be 'nosniff', got '%s'", val)
				}
			case "Strict-Transport-Security":
				if val != "" && !strings.Contains(strings.ToLower(val), "max-age") {
					check.Note = "present but missing max-age directive"
				}
			case "X-Frame-Options":
				upper := strings.ToUpper(val)
				if val != "" && upper != "DENY" && upper != "SAMEORIGIN" {
					check.Note = fmt.Sprintf("unexpected value '%s'", val)
				}
			}

			result.Headers[h] = check

			if !check.Present {
				sev := "MEDIUM"
				// HSTS and CSP are more critical than the others
				if h == "Strict-Transport-Security" || h == "Content-Security-Policy" {
					sev = "HIGH"
				}
				result.Issues = append(result.Issues, Issue{
					Severity: sev,
					Detail:   fmt.Sprintf("Missing security header: %s", h),
				})
			} else if check.Note != "" {
				result.Issues = append(result.Issues, Issue{
					Severity: "MEDIUM",
					Detail:   fmt.Sprintf("Header misconfiguration — %s: %s", h, check.Note),
				})
			}
		}
	}

	return result
}

// ── Severity helpers ──────────────────────────────────────────────────────────

var severityOrder = map[string]int{
	"CRITICAL": 0,
	"HIGH":     1,
	"MEDIUM":   2,
	"INFO":     3,
}

func worstSeverity(issues []Issue) string {
	worst := "INFO"
	for _, iss := range issues {
		if severityOrder[iss.Severity] < severityOrder[worst] {
			worst = iss.Severity
		}
	}
	return worst
}

// ── Terminal output ───────────────────────────────────────────────────────────

const (
	colorRed    = "\033[31m"
	colorYellow = "\033[33m"
	colorGreen  = "\033[32m"
	colorCyan   = "\033[36m"
	colorBold   = "\033[1m"
	colorDim    = "\033[2m"
	colorReset  = "\033[0m"
)

func severityColor(sev string) string {
	switch sev {
	case "CRITICAL":
		return colorRed + colorBold
	case "HIGH":
		return colorRed
	case "MEDIUM":
		return colorYellow
	default:
		return colorCyan
	}
}

func printTable(results []AuditResult) {
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintf(w, "\n%sTLSAUDIT — TLS & Security Header Report%s\n", colorBold, colorReset)
	fmt.Fprintf(w, "%s%s%s\n\n", colorBold, strings.Repeat("─", 60), colorReset)

	for _, r := range results {
		fmt.Fprintf(w, "%s%s:%s%s\n", colorBold, r.Host, r.Port, colorReset)

		if r.Error != "" {
			fmt.Fprintf(w, "  %sError: %s%s\n\n", colorRed, r.Error, colorReset)
			continue
		}

		// TLS version
		if r.TLS != nil {
			c := colorGreen
			if r.TLS.IsWeak {
				c = colorRed
			}
			fmt.Fprintf(w, "  %sTLS%s\t%s%s%s\t%s%s%s\n",
				colorDim, colorReset,
				c, r.TLS.Version, colorReset,
				colorDim, r.TLS.CipherSuite, colorReset,
			)
		}

		// Certificate expiry
		if r.Cert != nil {
			c := colorGreen
			if r.Cert.Expired {
				c = colorRed
			} else if r.Cert.SoonExpiring {
				c = colorYellow
			}
			fmt.Fprintf(w, "  %sCertificate%s\t%s%d days%s\t%s(expires %s)%s\n",
				colorDim, colorReset,
				c, r.Cert.DaysLeft, colorReset,
				colorDim, r.Cert.NotAfter.Format("2006-01-02"), colorReset,
			)
			fmt.Fprintf(w, "  %sIssuer%s\t%s\n", colorDim, colorReset, r.Cert.Issuer)
		}

		// Headers summary
		present, total := 0, len(securityHeaders)
		for _, h := range securityHeaders {
			if check, ok := r.Headers[h]; ok && check.Present {
				present++
			}
		}
		hColor := colorGreen
		missing := total - present
		if missing > 2 {
			hColor = colorRed
		} else if missing > 0 {
			hColor = colorYellow
		}
		fmt.Fprintf(w, "  %sHeaders%s\t%s%d/%d present%s\n",
			colorDim, colorReset, hColor, present, total, colorReset,
		)

		// Issues list
		if len(r.Issues) == 0 {
			fmt.Fprintf(w, "  %s✓ No issues found%s\n", colorGreen, colorReset)
		} else {
			for _, iss := range r.Issues {
				fmt.Fprintf(w, "  %s• [%s] %s%s\n",
					severityColor(iss.Severity), iss.Severity, iss.Detail, colorReset,
				)
			}
		}
		fmt.Fprintln(w)
	}
	w.Flush()
}

// ── Main ──────────────────────────────────────────────────────────────────────

func main() {
	portFlag := flag.String("port", "443", "HTTPS port to audit")
	fileFlag := flag.String("file", "", "File with one hostname per line (# lines ignored)")
	jsonFlag := flag.Bool("json", false, "Output results as JSON")
	concFlag := flag.Int("concurrency", 10, "Max concurrent audits")
	timeoutFlag := flag.Int("timeout", 10, "Per-host timeout in seconds")

	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, `tlsaudit — TLS certificate and HTTP security header auditor

Usage:
  tlsaudit [flags] [host ...]

Examples:
  tlsaudit example.com
  tlsaudit example.com github.com google.com
  tlsaudit --file hosts.txt --json
  tlsaudit --port 8443 internal.example.com
  tlsaudit --file hosts.txt | grep -A5 CRITICAL

Flags:`)
		flag.PrintDefaults()
	}
	flag.Parse()

	hosts := flag.Args()

	// Load additional hosts from file
	if *fileFlag != "" {
		data, err := os.ReadFile(*fileFlag)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error reading %s: %v\n", *fileFlag, err)
			os.Exit(1)
		}
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if line != "" && !strings.HasPrefix(line, "#") {
				hosts = append(hosts, line)
			}
		}
	}

	if len(hosts) == 0 {
		flag.Usage()
		os.Exit(1)
	}

	timeout := time.Duration(*timeoutFlag) * time.Second

	// ── Concurrent audit with a semaphore ─────────────────────────────────────
	//
	// A buffered channel of size `concurrency` acts as a semaphore:
	// each goroutine sends to acquire a slot and receives to release it.
	// This prevents overwhelming DNS/network with hundreds of simultaneous dials.
	results := make([]AuditResult, len(hosts))
	sem := make(chan struct{}, *concFlag)
	var wg sync.WaitGroup

	for i, host := range hosts {
		wg.Add(1)
		go func(idx int, h string) {
			defer wg.Done()
			sem <- struct{}{}        // acquire
			defer func() { <-sem }() // release
			results[idx] = audit(h, *portFlag, timeout)
		}(i, host)
	}
	wg.Wait()

	// Sort: most issues first so the worst hosts appear at the top
	sort.Slice(results, func(i, j int) bool {
		oi := severityOrder[worstSeverity(results[i].Issues)]
		oj := severityOrder[worstSeverity(results[j].Issues)]
		if oi != oj {
			return oi < oj
		}
		return len(results[i].Issues) > len(results[j].Issues)
	})

	if *jsonFlag {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(results); err != nil {
			fmt.Fprintf(os.Stderr, "JSON encode error: %v\n", err)
			os.Exit(1)
		}
		return
	}

	printTable(results)

	// Non-zero exit if any CRITICAL or HIGH issues found — useful in CI
	for _, r := range results {
		for _, iss := range r.Issues {
			if iss.Severity == "CRITICAL" || iss.Severity == "HIGH" {
				os.Exit(1)
			}
		}
	}
}
