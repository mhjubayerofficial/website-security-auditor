# 🛡️ Website Security Auditor

[![CI](https://github.com/mhjubayerofficial/website-security-auditor/actions/workflows/ci.yml/badge.svg)](https://github.com/mhjubayerofficial/website-security-auditor/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Node](https://img.shields.io/badge/node-%3E%3D18-brightgreen.svg)](package.json)
[![Tests](https://img.shields.io/badge/tests-63%20passing-brightgreen.svg)](test/audit.test.js)

**Audit any website's security headers, cookie flags, TLS certificate and
redirects — get a 0–100 score, plain-English findings, and copy-paste fixes
for nginx, Apache and Express. Run it in CI so a bad deploy can't silently
drop your security.**

Zero dependencies. Node 18+. Works as a CLI, a library, and a GitHub Action.

## Who is this for?

- **Developers & freelancers** shipping client sites — prove the site is
  hardened, with a report you can hand to the client.
- **Small website owners** who don't speak "header" — every finding explains
  what is wrong, why it matters, and the exact line to add.
- **Students & SOC beginners** learning web security by seeing real checks
  against real sites.
- **Teams** who want a CI gate: fail the build if the production score drops.

## Quick start

```bash
# No install needed
npx website-security-auditor example.com

# Or clone and run
git clone https://github.com/mhjubayerofficial/website-security-auditor
cd website-security-auditor
node bin/website-security-auditor.js https://example.com
```

### Sample output

```text
Website Security Audit — https://example.com/
Score: 27/100  Grade: F  (HTTP 200)

✓ [HIGH] HTTPS
   The final URL uses HTTPS, so traffic is encrypted in transit.
✗ [HIGH] Strict-Transport-Security (HSTS)
   No HSTS header. A first visit over HTTP can be intercepted before redirecting to HTTPS.
   Fix (nginx):   add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
   Fix (apache):  Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains"
   Fix (express): app.use(helmet.hsts({ maxAge: 31536000, includeSubDomains: true }));
✗ [HIGH] Content-Security-Policy (CSP)
   No CSP header. If an attacker injects a script, the browser has no policy to block it.
   ...
Summary: 6 failing, 2 warning(s), 4 passing.
```

## What it checks

| Check | Why it matters |
|---|---|
| HTTPS + HTTP→HTTPS redirect | Unencrypted visits leak passwords and cookies |
| HSTS | Stops downgrade/interception on first visit |
| Content-Security-Policy | Limits XSS script injection |
| X-Content-Type-Options | Stops MIME-sniffing attacks |
| Clickjacking protection (XFO / frame-ancestors) | Stops fake-site click trickery |
| Referrer-Policy | Stops URL/token leakage to other sites |
| Permissions-Policy | Restricts camera/mic/location for embeds |
| Cookie flags (Secure/HttpOnly/SameSite) | Makes session cookies harder to steal/abuse |
| Server disclosure | Version numbers help attackers pick exploits |
| CORS wildcard | Any site reading your responses is risky for APIs |
| TLS certificate & protocol | Expired certs and old TLS break trust |

## CLI options

```text
website-security-auditor <url> [options]

  --format <text|json|markdown>  Output format (default: text)
  --min-score <0-100>            Exit 1 if score is below this (for CI)
  --timeout <ms>                 Request timeout (default: 10000)
  --allow-private                Allow localhost/private targets (local dev)
  --no-tls                       Skip TLS certificate check
  --output <file>                Also write the report to a file
```

Exit codes: `0` pass · `1` below `--min-score` · `2` error.

```bash
# CI gate + Markdown report for a PR comment / job summary
npx website-security-auditor https://your-site.com --min-score 80 --format markdown --output audit.md

# Audit your local dev server before deploying
npx website-security-auditor http://localhost:3000 --allow-private
```

## GitHub Action

Fail CI when your production score drops, and get a Markdown report in the
job summary:

```yaml
name: Website Security Audit
on:
  push:
    branches: [main]
  schedule:
    - cron: '0 6 * * 1'   # weekly — catches expired certs & config drift
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: mhjubayerofficial/website-security-auditor@v1
        id: audit
        with:
          url: https://example.com
          min-score: '80'
      - run: echo "Score ${{ steps.audit.outputs.score }} (${{ steps.audit.outputs.grade }})"
```

See [`examples/audit-workflow.yml`](examples/audit-workflow.yml).

## Use as a library

```js
const { auditUrl } = require('website-security-auditor');
const report = await auditUrl('https://example.com');
console.log(report.score, report.grade, report.findings);
```

## Safety

- **SSRF protection:** localhost/private-network targets — and redirects to
  them — are blocked by default. `--allow-private` exists only for auditing
  your own local dev server.
- Only audit websites you own or have permission to test.
- The auditor sends ordinary GET requests; it does not exploit anything.

## Roadmap

- [ ] `/.well-known/security.txt` presence check
- [ ] Mixed-content scan of the homepage HTML
- [ ] HTML report output + badge endpoint (`score: 92/100`)
- [ ] Config file (`.auditorrc.json`) for ignored checks per project
- [ ] npm publish + Marketplace listing for the Action

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Zero runtime dependencies, offline
tests, plain-English findings — those three rules keep this tool useful.

## License

[MIT](LICENSE) © MD Mahmudul Hasan Jubayer (MH Jubayer) —
cybersecurity student in Changzhou, China, building defensive tools in public.
More tools: [github.com/mhjubayerofficial](https://github.com/mhjubayerofficial)
