'use strict';
const fs = require('node:fs');
const { auditUrl } = require('./audit');
const { formatReport } = require('./format');

const HELP = `website-security-auditor — audit a website's security headers, cookies, TLS and redirects.

Usage:
  website-security-auditor <url> [options]
  npx website-security-auditor example.com --min-score 80

Options:
  --format <text|json|markdown>  Output format (default: text)
  --min-score <0-100>            Exit with code 1 if score is below this (for CI)
  --timeout <ms>                 Request timeout (default: 10000)
  --allow-private                Allow localhost/private targets (local dev only)
  --no-tls                       Skip TLS certificate check
  --output <file>                Also write the report to a file
  --help                         Show this help
  --version                      Show version

Exit codes: 0 = pass, 1 = score below --min-score, 2 = error.
Only audit websites you own or have permission to test.`;

function parseArgs(argv) {
  const opts = { format: 'text', minScore: null, timeoutMs: 10000, allowPrivate: false, tls: true, output: null, url: null };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--help' || a === '-h') opts.help = true;
    else if (a === '--version' || a === '-v') opts.version = true;
    else if (a === '--allow-private') opts.allowPrivate = true;
    else if (a === '--no-tls') opts.tls = false;
    else if (a === '--format') opts.format = argv[++i];
    else if (a === '--min-score') opts.minScore = Number(argv[++i]);
    else if (a === '--timeout') opts.timeoutMs = Number(argv[++i]);
    else if (a === '--output') opts.output = argv[++i];
    else if (a.startsWith('--format=')) opts.format = a.slice(9);
    else if (a.startsWith('--min-score=')) opts.minScore = Number(a.slice(12));
    else if (a.startsWith('--')) throw new Error(`Unknown option: ${a}\n\n${HELP}`);
    else if (!opts.url) opts.url = a;
    else throw new Error(`Unexpected argument: ${a}`);
  }
  if (!['text', 'json', 'markdown', 'md'].includes(opts.format)) throw new Error(`Invalid --format "${opts.format}" (use text, json or markdown)`);
  if (opts.minScore !== null && (Number.isNaN(opts.minScore) || opts.minScore < 0 || opts.minScore > 100)) throw new Error('--min-score must be a number between 0 and 100');
  return opts;
}

async function main(argv, deps = {}) {
  const out = deps.stdout || process.stdout;
  const err = deps.stderr || process.stderr;
  let opts;
  try { opts = parseArgs(argv); } catch (e) { err.write(e.message + '\n'); return 2; }
  if (opts.help) { out.write(HELP + '\n'); return 0; }
  if (opts.version) { out.write(require('../package.json').version + '\n'); return 0; }
  if (!opts.url) { err.write('Error: a URL is required.\n\n' + HELP + '\n'); return 2; }
  try {
    const report = await auditUrl(opts.url, { allowPrivate: opts.allowPrivate, timeoutMs: opts.timeoutMs, tls: opts.tls, fetchImpl: deps.fetchImpl, tlsImpl: deps.tlsImpl });
    const text = formatReport(report, opts.format);
    out.write(text + '\n');
    if (opts.output) fs.writeFileSync(opts.output, text + '\n');
    // GitHub Actions outputs
    if (process.env.GITHUB_OUTPUT) {
      fs.appendFileSync(process.env.GITHUB_OUTPUT, `score=${report.score}\ngrade=${report.grade}\n`);
    }
    if (opts.minScore !== null && report.score < opts.minScore) {
      err.write(`Score ${report.score} is below --min-score ${opts.minScore}\n`);
      return 1;
    }
    return 0;
  } catch (e) {
    err.write(`Error: ${e.message}\n`);
    return 2;
  }
}
module.exports = { main, parseArgs, HELP };
