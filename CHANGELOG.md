# Changelog

## [1.0.0] - 2026-12-26
### Added
- CLI auditor: HTTPS, HTTP→HTTPS redirect, HSTS, CSP, X-Content-Type-Options,
  clickjacking protection, Referrer-Policy, Permissions-Policy, cookie flags
  (Secure/HttpOnly/SameSite), server disclosure, CORS, TLS certificate/protocol.
- Score 0–100 with letter grade; plain-English findings with nginx / Apache /
  Express fix snippets.
- Output formats: text, JSON, Markdown. `--min-score` CI exit code.
- SSRF protection: private/localhost targets and redirects blocked by default,
  `--allow-private` for local development.
- GitHub Action (`action.yml`) with `url` / `min-score` / `format` inputs and
  `score` / `grade` outputs; example workflow included.
- 63 unit tests, fully offline (mocked fetch).
