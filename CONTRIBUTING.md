# Contributing

Thanks for helping make websites safer by default.

## Setup
```bash
git clone https://github.com/mhjubayerofficial/website-security-auditor
cd website-security-auditor
npm test   # zero dependencies, Node 18+, tests run fully offline
```

## Guidelines
- **No runtime dependencies.** The auditor must stay installable anywhere with
  just Node. Dev-only tooling is fine if truly needed.
- **Every new check needs tests** with mocked responses — tests must never
  touch the network.
- Findings must be plain English: what is wrong, why it matters, and a fix
  snippet for nginx, Apache and Express where applicable.
- Keep SSRF protections intact: private/localhost targets stay blocked unless
  `--allow-private` is passed.
- Only audit sites you own or have permission to test.

## Pull requests
1. Fork, branch, make your change.
2. `npm test` — all tests green.
3. Describe the check/fix and link any reference (OWASP, MDN) in the PR.
