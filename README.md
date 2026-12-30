# Stateside NetOps & Splunk Audit Console

Proactive Splunk L2-L7 log hunter, pre/post firewall configuration diff auditor, and PCI-DSS/SOC 2 compliance ticket queue built for Stateside Agency's enterprise network automation engagements (Palo Alto, Fortinet, Cisco, F5).

## Features
- **Splunk L2-L7 Log Hunter (`/api/events`):** Surfaces abnormal packet drops across PAN-OS, FortiGate, Catalyst, and BIG-IP LTM with SPL hunt queries, parsed syslog JSON, and remediation CLI commands.
- **Pre/Post Firewall Diff Auditor (`/api/diff`):** Server-side policy drift detector catching `from any / port any / allow` rules, removed Telnet deny rules, weak IPsec ciphers, and MTU/MSS regressions.
- **Compliance Audit Queue (`/api/tickets`):** Maps network drifts and drops to PCI-DSS / SOC 2 remediation tickets.
- **Security Controls:** Strict CSP, HSTS, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, payload size caps, rate limiting, and prototype-pollution rejection.

## Local Run & Tests
```bash
npm test
npm start
```
