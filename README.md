# tlsaudit — TLS & Security Header Auditor

A concurrent command-line tool written in Go that audits HTTPS hosts for TLS misconfiguration, certificate issues, and missing HTTP security headers. Built for security assessments, pre-deployment checks, and CI/CD pipelines.

Zero external dependencies — Go standard library only.

---

## What It Checks

### TLS Configuration
| Check | Finding if... |
|-------|--------------|
| TLS version | Negotiated version is TLS 1.0 or 1.1 (deprecated per RFC 8996) |
| Certificate expiry | Cert is expired (CRITICAL) or expires within 30 days (HIGH) |
| Certificate issuer | Reported for review |
| Cipher suite | Reported — weak suites flagged for manual review |

### HTTP Security Headers
| Header | Severity if missing |
|--------|-------------------|
| `Strict-Transport-Security` | HIGH — without HSTS, browsers may accept HTTP connections |
| `Content-Security-Policy` | HIGH — without CSP, XSS attacks have no second line of defense |
| `X-Content-Type-Options` | MEDIUM — browsers may MIME-sniff and execute non-script content |
| `X-Frame-Options` | MEDIUM — clickjacking protection |
| `Referrer-Policy` | MEDIUM — controls how much URL info leaks to external sites |
| `Permissions-Policy` | MEDIUM — restricts access to browser APIs (camera, mic, geolocation) |

---

## Quick Start

### Prerequisites
Go 1.21+ — [download](https://go.dev/dl/)

```bash
git clone https://github.com/BrandoBank/tlsaudit.git
cd tlsaudit
go build -o tlsaudit .

# Audit a single host
./tlsaudit example.com

# Audit multiple hosts concurrently
./tlsaudit example.com github.com google.com

# Load from a hosts file
./tlsaudit --file hosts.txt

# JSON output (for scripting or SIEM integration)
./tlsaudit --file hosts.txt --json

# Non-standard port
./tlsaudit --port 8443 internal.company.com
```

---

## Sample Output

```
TLSAUDIT — TLS & Security Header Report
────────────────────────────────────────────────────────────

example.com:443
  TLS          TLS 1.2        TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
  Certificate  342 days       (expires 2026-03-27)
  Issuer       DigiCert TLS RSA SHA256 2020 CA1
  Headers      2/6 present
  • [HIGH] Missing security header: Strict-Transport-Security
  • [HIGH] Missing security header: Content-Security-Policy
  • [MEDIUM] Missing security header: X-Content-Type-Options
  • [MEDIUM] Missing security header: Referrer-Policy
  • [MEDIUM] Missing security header: Permissions-Policy

github.com:443
  TLS          TLS 1.3        TLS_AES_128_GCM_SHA256
  Certificate  185 days       (expires 2025-10-14)
  Issuer       DigiCert TLS Hybrid ECC SHA384 2020 CA1
  Headers      5/6 present
  • [MEDIUM] Missing security header: Permissions-Policy
```

---

## Flags

| Flag | Default | Description |
|------|---------|-------------|
| `--port` | `443` | HTTPS port to audit |
| `--file` | — | File with one hostname per line (`#` lines skipped) |
| `--json` | false | Output as JSON instead of table |
| `--concurrency` | `10` | Max simultaneous connections |
| `--timeout` | `10` | Per-host timeout in seconds |

---

## Hosts File Format

```
# Production
example.com
api.example.com

# Staging
staging.example.com

# Internal (non-standard port — use --port flag for all hosts)
# internal.example.com
```

---

## Exit Codes

| Code | Meaning |
|------|---------|
| `0` | All hosts passed — no CRITICAL or HIGH findings |
| `1` | One or more CRITICAL or HIGH findings |
| `1` | Connection error on at least one host |

This makes tlsaudit composable in CI:

```yaml
# GitHub Actions example
- name: Audit TLS config
  run: |
    go build -o tlsaudit .
    ./tlsaudit --file .github/tls-hosts.txt
```

---

## How Concurrency Works

tlsaudit uses Go goroutines with a semaphore pattern to audit multiple hosts simultaneously without overwhelming the network:

```go
sem := make(chan struct{}, concurrency)  // buffered channel = semaphore
var wg sync.WaitGroup

for _, host := range hosts {
    wg.Add(1)
    go func(h string) {
        defer wg.Done()
        sem <- struct{}{}         // acquire slot
        defer func() { <-sem }() // release slot
        results = append(results, audit(h, port, timeout))
    }(host)
}
wg.Wait()
```

10 hosts at `--concurrency 10` complete in roughly the same time as 1 host at `--concurrency 1`.

---

## JSON Output Schema

```json
[
  {
    "host": "example.com",
    "port": "443",
    "cert": {
      "subject": "www.example.com",
      "issuer": "DigiCert TLS RSA SHA256 2020 CA1",
      "sans": ["www.example.com", "example.com"],
      "not_after": "2026-03-27T12:00:00Z",
      "days_left": 342,
      "expired": false,
      "soon_expiring": false
    },
    "tls": {
      "version": "TLS 1.2",
      "is_weak": false,
      "cipher_suite": "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
    },
    "headers": {
      "Strict-Transport-Security": { "present": false },
      "X-Content-Type-Options": { "present": true, "value": "nosniff" }
    },
    "issues": [
      { "severity": "HIGH", "detail": "Missing security header: Strict-Transport-Security" }
    ]
  }
]
```

---

## Why Go for This Tool

Go's `crypto/tls` package exposes the raw TLS handshake state — negotiated version, cipher suite, and full certificate chain — without needing external libraries. Goroutines make concurrent network auditing natural and efficient. The resulting binary is a single statically-linked file that runs on any machine without a runtime.

---

## License

MIT
