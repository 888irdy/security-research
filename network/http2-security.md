# HTTP/2 Protocol Security Research

## Why Protocol-Level Research Matters

Most web security focuses on the application layer. Protocol-level bugs are rarer but tend to be:
- Universally exploitable (affects every compliant implementation)
- Hard to patch (requires coordinated disclosure across dozens of vendors)
- Invisible to application-layer WAFs and security tooling

HTTP/2 is a good case study because it introduced multiplexing as a performance feature, and that same feature created attack surfaces that didn't exist in HTTP/1.1.

---

## HTTP/2 Core Concepts Relevant to Security

### Stream Multiplexing

HTTP/2 sends multiple requests over a single TCP connection using streams. Each stream has:
- A unique integer ID (client-initiated: odd; server-initiated: even)
- A state machine (idle → open → half-closed → closed)
- Independent flow control windows

This is powerful for performance, but it means the server must manage many concurrent in-flight requests per connection — a fundamental change from HTTP/1.1's one-request-at-a-time model.

### HPACK Header Compression

HTTP/2 compresses headers using HPACK, which maintains a shared dynamic table per connection. Both client and server update the table as headers are sent.

Security implication: header values from previous requests influence the compression of future ones. This was the basis for the CRIME and BREACH attacks on TLS compression, and similar oracle attacks exist theoretically against HPACK if secrets appear in compressed headers alongside attacker-controlled data.

### Priority and Dependency Trees (HTTP/2) / Prioritization Schemes (HTTP/3)

HTTP/2 has a stream priority system where clients declare dependencies between streams. Rarely exploited directly, but:
- Malformed dependency trees can crash some HTTP/2 implementations
- Priority inversion attacks can cause the server to deprioritize legitimate requests

---

## CVE-2023-44487 — Rapid Reset (Extended Notes)

*(Full analysis in [vuln-analysis/CVE-2023-44487](https://github.com/888irdy/vuln-analysis/tree/main/CVE-2023-44487))*

### The Asymmetry

Normal HTTP/1.1 DoS requires the attacker to consume server resources proportional to their own. HTTP/2 Rapid Reset breaks this: a single TCP connection can generate hundreds of thousands of server-side work units per second by exploiting the RST_STREAM cancellation mechanic.

The key asymmetry:
- **Client cost**: send HEADERS frame + RST_STREAM frame (~50 bytes total)
- **Server cost**: parse headers, dispatch to worker thread, potentially execute app logic, then handle cancellation

For applications with expensive request handling (auth checks, DB queries, cache misses), the ratio can be 1000:1 or higher.

### Why Rate Limiting Fails

Standard rate limiting counts requests per IP per second. During Rapid Reset:
- The connection count stays at 1 (not suspicious)
- The HTTP response count stays near 0 (no completed responses to count)
- Standard metrics show "low traffic" while workers are fully saturated

Effective detection requires tracking per-connection RST_STREAM rates, which most WAFs and load balancers didn't implement before disclosure.

### HTTP/3 (QUIC) — Same Problem, Different Shape

HTTP/3 uses QUIC which has per-stream flow control. The `RESET_STREAM` frame is analogous to `RST_STREAM`. The attack is theoretically possible but harder to sustain because:
- QUIC congestion control operates at stream granularity
- The UDP-based transport limits amplification more than TCP does
- QUIC stream cancellation has higher implementation overhead than HTTP/2

As of mid-2024, no confirmed large-scale HTTP/3 Rapid Reset attacks have been documented, but the attack surface exists.

---

## HTTP/2 Request Smuggling

HTTP/2 itself doesn't have the Content-Length vs Transfer-Encoding ambiguity that drives HTTP/1.1 request smuggling. However, most HTTP/2 deployments involve a frontend proxy (nginx, HAProxy, AWS ALB) that downgrade HTTP/2 to HTTP/1.1 for backend communication.

### H2.CL Smuggling

The frontend accepts HTTP/2, forwards to backend as HTTP/1.1. If the frontend trusts the `Content-Length` header from the client without re-validating against the actual body length, a smuggled prefix can be injected into the backend connection.

```
:method POST
:path /endpoint
content-length: 0

GET /admin HTTP/1.1
Host: internal-host
X-Internal-Header: true
```

The `content-length: 0` tells the frontend the body is empty. The smuggled `GET /admin...` becomes the start of the next backend request.

### H2.TE Smuggling

HTTP/2 doesn't support `Transfer-Encoding: chunked` (it's explicitly prohibited by RFC 9113). However, some frontend implementations fail to strip it before forwarding to HTTP/1.1 backends. If the backend processes the `Transfer-Encoding` header, a smuggling condition arises.

James Kettle's PortSwigger research documented this extensively; the attack surface still exists in misconfigured deployments.

---

## TLS Security Notes

### Certificate Transparency

HTTP/2 is almost always run over TLS. Certificate Transparency logs are useful for reconnaissance:
- `crt.sh` exposes all certificates issued for a domain, including internal subdomains
- CT logs reveal when internal services get public certs (often misconfiguration)
- Wildcard certs show organizational scope

### ALPN Negotiation

HTTP/2 is negotiated via the TLS ALPN extension (protocol identifier: `h2`). Some implementations fall back to HTTP/1.1 if `h2` is not in the ClientHello. Testing with an HTTP/1.1 client against an HTTP/2 server can reveal behavior differences — occasionally a server exposes different functionality depending on which protocol version is used.

---

## Tools and References

- **h2csmuggler** — HTTP/2 cleartext (h2c) upgrade smuggling
- **HTTP/2 Rapid Reset PoC** — connection-level RST flood
- PortSwigger Web Security Academy: HTTP/2-specific request smuggling labs
- RFC 9113 (HTTP/2): https://www.rfc-editor.org/rfc/rfc9113
- CVE-2023-44487 full analysis: [vuln-analysis repo](https://github.com/888irdy/vuln-analysis/tree/main/CVE-2023-44487)
