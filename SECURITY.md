# Security

## Report a flaw

Report a flaw in Belvedere privately: on this repository's **Security** tab, choose **Report a vulnerability**. Please do not open a public issue for one. The report stays between you and the maintainer until a fix is released.

Only the newest release gets fixes. A kiosk with automatic updates installs it within a day.

A flaw in a component listed below is best reported to that component's own project.

## Known advisories

Every published advisory that names a version Belvedere is tested with is listed here, whether or not it matters to a kiosk. The list covers the service with its Go modules, Caddy with its modules, and the Alpine packages. An advisory never holds a release back: a kiosk installs the newest version of each component every night, so most fixes arrive without a release of ours. The kiosk's **Updates** page lists the versions it runs.

**How close** says what the scanner found. *Called*: the program can call the function with the flaw, though not necessarily as a kiosk is set up. *Present*: the function is in the program. *Imported* and *required*: only its package, or only its module, is used. *Installed*: the package has the affected version.

**Assessment** is the maintainer's judgment for a kiosk set up as this repository describes. It is made by reading the advisory and the code, not by trying an attack. *Under review* means nobody has judged it yet.

<!-- Written by scripts/lab/advisories, which keeps the last column. -->
Scanned on December 24, 2026:

- **The source:** govulncheck 1.11.0, Go 1.27.5, 19 modules, Go's advisory database of 2026-12-16. No advisories.
- **The build:** govulncheck 1.11.0, Go 1.27.5, 19 modules, Go's advisory database of 2026-12-16. No advisories.
- **Caddy:** govulncheck 1.11.0, Go 1.27.4, 162 modules, Go's advisory database of 2026-12-16. 17 advisories.
- **Alpine's packages:** OSV, Alpine 3.25.1, 108 packages from 67 sources. No advisories.

| Advisory | Where | How close | Assessment |
| --- | --- | --- | --- |
| [GO-2026-7051](https://pkg.go.dev/vuln/GO-2026-7051) CVE-2026-97044<br>Excessive CPU consumption in IDNA processing in net/http | Caddy: golang.org/x/net 0.60.0 (fixed in 0.64.0), Go's standard library 1.27.4 (fixed in 1.27.5) | called | Affected. Someone who can reach the kiosk's HTTPS port can keep its processor busy, which slows the kiosk down. No data is exposed. Let only the networks of the tablets and the staff reach the port. Caddy's source has the fix and its next release will bring it; a kiosk installs that release by itself once Alpine has it. |
| [GO-2026-5932](https://pkg.go.dev/vuln/GO-2026-5932)<br>The golang.org/x/crypto/openpgp package is unmaintained, unsafe by design, and has known security issues | Caddy: golang.org/x/crypto 0.57.0 (fixed in 0.58.1-0.20261009181718-2f1f834330b2) | required | Not affected. Caddy does not use the package. |
| [GO-2026-6810](https://pkg.go.dev/vuln/GO-2026-6810)<br>Denial of service when parsing JWKs with RSA keys in github.com/go-jose/go-jose | Caddy: github.com/go-jose/go-jose/v3 3.0.5 | called | Not affected. This is part of Caddy's own certificate authority, which a kiosk does not set up: its certificate comes from files. |
| [GO-2026-6811](https://pkg.go.dev/vuln/GO-2026-6811)<br>Panic during CBC-HMAC processing in github.com/go-jose/go-jose | Caddy: github.com/go-jose/go-jose/v3 3.0.5 | called | Not affected. This is part of Caddy's own certificate authority, which a kiosk does not set up: its certificate comes from files. |
| [GO-2026-6812](https://pkg.go.dev/vuln/GO-2026-6812)<br>Stack exhaustion when parsing deeply nested JSON in github.com/go-jose/go-jose | Caddy: github.com/go-jose/go-jose/v3 3.0.5 | called | Not affected. This is part of Caddy's own certificate authority, which a kiosk does not set up: its certificate comes from files. |
| [GO-2026-6813](https://pkg.go.dev/vuln/GO-2026-6813)<br>Panics in JSON parsing and CBC-HMAC processing in github.com/go-jose/go-jose | Caddy: github.com/go-jose/go-jose/v3 3.0.5 | called | Not affected. This is part of Caddy's own certificate authority, which a kiosk does not set up: its certificate comes from files. |
| [GO-2026-6824](https://pkg.go.dev/vuln/GO-2026-6824)<br>Route context mutation in SupressNotFound middleware in github.com/go-chi/chi | Caddy: github.com/go-chi/chi/v5 5.4.0 (fixed in 5.5.0) | required | Not affected. Caddy calls no function that has the flaw, and uses the module only in its own certificate authority, which a kiosk does not set up. |
| [GO-2026-6860](https://pkg.go.dev/vuln/GO-2026-6860) CVE-2026-78661<br>Avoid quadratic complexity when coalescing text nodes in html in golang.org/x/net | Caddy: golang.org/x/net 0.60.0 (fixed in 0.62.0) | imported | Not affected. Caddy calls no function that has the flaw. |
| [GO-2026-6865](https://pkg.go.dev/vuln/GO-2026-6865) CVE-2026-116591<br>Panic on two-block frames in github.com/klauspost/compress | Caddy: github.com/klauspost/compress 1.20.1 (fixed in 1.20.2) | called | Not affected. The flaw is in decompression. A kiosk's Caddy only compresses. |
| [GO-2026-6866](https://pkg.go.dev/vuln/GO-2026-6866) CVE-2026-97045<br>Check all ancestor namespace transitions when rendering raw text in html in golang.org/x/net | Caddy: golang.org/x/net 0.60.0 (fixed in 0.62.0) | imported | Not affected. Caddy calls no function that has the flaw. |
| [GO-2026-6974](https://pkg.go.dev/vuln/GO-2026-6974) CVE-2026-128085<br>AttributeValueLengthLimit bypass via U+FFFD runes in go.opentelemetry.io/otel/sdk | Caddy: go.opentelemetry.io/otel/sdk 1.46.0 (fixed in 1.47.0), go.opentelemetry.io/otel/sdk/log 0.22.0 (fixed in 1.47.0), go.opentelemetry.io/otel/trace 1.46.0 (fixed in 1.47.0) | called | Not affected. This is part of Caddy's tracing, which a kiosk does not turn on. |
| [GO-2026-6975](https://pkg.go.dev/vuln/GO-2026-6975) CVE-2026-128086<br>Memory allocation amplification in W3C baggage parsing in go.opentelemetry.io/otel | Caddy: go.opentelemetry.io/otel 1.46.0 (fixed in 1.47.0) | called | Not affected. This is part of Caddy's tracing, which a kiosk does not turn on. |
| [GO-2026-7037](https://pkg.go.dev/vuln/GO-2026-7037) CVE-2026-97048<br>Excessive allocations in media type parsing in net/http, net/http/httputil, and mime/multipart | Caddy: Go's standard library 1.27.4 (fixed in 1.27.5) | called | Not affected. Caddy reads no forms, and the only media type it parses is the service's own. |
| [GO-2026-7038](https://pkg.go.dev/vuln/GO-2026-7038) CVE-2026-97050<br>Excessive memory consumption from unused JSON errors in decoding in encoding/json | Caddy: Go's standard library 1.27.4 (fixed in 1.27.5) | called | Not affected. The only JSON that a kiosk's Caddy decodes is its own configuration. |
| [GO-2026-7039](https://pkg.go.dev/vuln/GO-2026-7039) CVE-2026-97049<br>Small field names can pin large Content-Disposition headers in memory in mime/multipart | Caddy: Go's standard library 1.27.4 (fixed in 1.27.5) | called | Not affected. A kiosk's Caddy reads no forms. |
| [GO-2026-7049](https://pkg.go.dev/vuln/GO-2026-7049) CVE-2026-97053<br>HTTPS proxy HTTP/2 connection pooled under target authority in net/http | Caddy: Go's standard library 1.27.4 (fixed in 1.27.5) | called | Not affected. A kiosk's Caddy uses no proxy for connections of its own. |
| [GO-2026-7052](https://pkg.go.dev/vuln/GO-2026-7052) CVE-2026-97047<br>Excessive CPU usage in ReverseProxy when forwarding many trailers in net/http/httputil | Caddy: golang.org/x/net 0.60.0 (fixed in 0.64.0), Go's standard library 1.27.4 (fixed in 1.27.5) | called | Not affected. The only server behind Caddy is the service, which sends no trailers. |
<!-- The end of what it writes. -->
