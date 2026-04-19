# Security Policy

## Supported Versions

| Version | Status |
|---------|--------|
| `main` branch | ✅ Actively maintained |

## Scope

tlsaudit makes outbound TCP connections to the hosts you specify. It does not accept inbound connections, write to disk (except stdout/stderr), or execute external processes.

**In scope for vulnerability reports:**
- Behavior that causes tlsaudit to connect to unintended hosts based on a crafted hostname input
- Incorrect severity classifications that could cause a user to miss a real vulnerability
- Goroutine leaks or resource exhaustion from crafted TLS responses

**Out of scope:**
- Vulnerabilities in the servers being audited — tlsaudit reports them, not causes them
- Go standard library vulnerabilities — report those to the [Go security team](https://go.dev/security)

## Reporting a Vulnerability

Open a [GitHub Security Advisory](../../security/advisories/new) on this repository (private by default).

Include: description, reproduction steps, Go version, and OS. Expected response within 3 business days.
