# security-research

Personal security research notes, TTP analysis, and tooling across multiple domains.

## Research Areas

| Area | Topics |
|------|--------|
| [Web Security](./web/) | SSRF, SSTI, JWT attacks, deserialization, OAuth abuse |
| [APT / Threat Intelligence](./apt/) | APT29, APT41, Lazarus Group — TTP breakdowns |
| [Cloud Security](./cloud/) | AWS privilege escalation, container escape, IAM misconfigurations |
| [Binary / Exploit Dev](./binary/) | Heap exploitation, ROP chains, format string bugs |
| [Network Security](./network/) | Protocol-level attacks, HTTP/2, TLS pitfalls |
| [Methodology](./methodology/) | Personal pentest and research methodology |
| [Writeups](./writeups/) | CTF and research writeups |

## Related Repositories

- **[cve-research](https://github.com/888irdy/cve-research)** — CVE PoC lab environments (Log4Shell, Spring4Shell, Apache path traversal, PHP-FPM RCE)
- **[vuln-analysis](https://github.com/888irdy/vuln-analysis)** — Code-level root cause analysis with patch diffs (Log4Shell, Follina, HTTP/2 Rapid Reset)
- **[security-tools](https://github.com/888irdy/security-tools)** — Original tooling: HTTP fuzzer, SSRF probe, JWT analyzer, vulnerable lab app

## Philosophy

Notes are written to capture what I actually found interesting or non-obvious — not to re-summarize documentation. Dead ends and wrong assumptions are kept in because they're part of how real research works.

All reproduction work runs in local lab environments.
