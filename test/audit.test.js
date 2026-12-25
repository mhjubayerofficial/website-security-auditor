'use strict';
const test = require('node:test');
const assert = require('node:assert');
const { auditUrl, analyzeHeaders, analyzeCookies, scoreFindings, isPrivateHost, parseTarget, tlsFinding } = require('../src/audit');
const { formatText, formatMarkdown, formatReport } = require('../src/format');
const { parseArgs, main } = require('../src/cli');

const GOOD = {
  'strict-transport-security': 'max-age=31536000; includeSubDomains',
  'content-security-policy': "default-src 'self'; frame-ancestors 'self'",
  'x-content-type-options': 'nosniff',
  'x-frame-options': 'SAMEORIGIN',
  'referrer-policy': 'strict-origin-when-cross-origin',
  'permissions-policy': 'camera=(), microphone=(), geolocation=()',
  'server': 'nginx',
};
const https = new URL('https://example.com/');
const byId = (fs, id) => fs.find(f => f.id === id);

test('parseTarget adds https://', () => assert.equal(parseTarget('example.com').toString(), 'https://example.com/'));
test('parseTarget keeps http', () => assert.equal(parseTarget('http://example.com').protocol, 'http:'));
test('parseTarget rejects empty', () => assert.throws(() => parseTarget(''), /required/));
test('parseTarget rejects ftp', () => assert.throws(() => parseTarget('ftp://example.com'), /Unsupported/));

for (const h of ['localhost', '127.0.0.1', '10.0.0.5', '172.16.1.1', '172.31.255.1', '192.168.1.1', '169.254.1.1', '::1', 'foo.local', 'db.internal', '100.64.0.1']) {
  test(`isPrivateHost blocks ${h}`, () => assert.equal(isPrivateHost(h), true));
}
for (const h of ['example.com', '8.8.8.8', '172.32.0.1', '192.169.1.1', 'github.io']) {
  test(`isPrivateHost allows ${h}`, () => assert.equal(isPrivateHost(h), false));
}

test('good headers all pass, score 100 A', () => {
  const fs = analyzeHeaders(GOOD, https, []);
  assert.ok(fs.every(f => f.status === 'pass'));
  assert.deepEqual(scoreFindings(fs), { score: 100, grade: 'A' });
});
test('empty headers fail major checks', () => {
  const fs = analyzeHeaders({}, https, []);
  for (const id of ['hsts', 'csp', 'xcto', 'frame', 'referrer', 'permissions']) assert.equal(byId(fs, id).status, 'fail', id);
  assert.ok(scoreFindings(fs).score < 60);
});
test('http fails https + hsts', () => {
  const fs = analyzeHeaders(GOOD, new URL('http://example.com/'), []);
  assert.equal(byId(fs, 'https').status, 'fail');
  assert.equal(byId(fs, 'hsts').status, 'fail');
});
test('short HSTS warns', () => {
  const fs = analyzeHeaders({ ...GOOD, 'strict-transport-security': 'max-age=300' }, https, []);
  assert.equal(byId(fs, 'hsts').status, 'warn');
});
test('CSP unsafe-inline warns', () => {
  const fs = analyzeHeaders({ ...GOOD, 'content-security-policy': "default-src 'self' 'unsafe-inline'" }, https, []);
  assert.equal(byId(fs, 'csp').status, 'warn');
});
test('CSP frame-ancestors satisfies clickjacking without XFO', () => {
  const h = { ...GOOD }; delete h['x-frame-options'];
  assert.equal(byId(analyzeHeaders(h, https, []), 'frame').status, 'pass');
});
test('referrer unsafe-url warns', () => {
  assert.equal(byId(analyzeHeaders({ ...GOOD, 'referrer-policy': 'unsafe-url' }, https, []), 'referrer').status, 'warn');
});
test('server version disclosure warns', () => {
  assert.equal(byId(analyzeHeaders({ ...GOOD, server: 'Apache/2.4.58' }, https, []), 'disclosure').status, 'warn');
});
test('x-powered-by warns', () => {
  assert.equal(byId(analyzeHeaders({ ...GOOD, 'x-powered-by': 'Express' }, https, []), 'disclosure').status, 'warn');
});
test('wildcard CORS warns', () => {
  assert.equal(byId(analyzeHeaders({ ...GOOD, 'access-control-allow-origin': '*' }, https, []), 'cors').status, 'warn');
});
test('restricted CORS passes', () => {
  assert.equal(byId(analyzeHeaders({ ...GOOD, 'access-control-allow-origin': 'https://app.example.com' }, https, []), 'cors').status, 'pass');
});
test('findings include fix snippets for failures', () => {
  const f = byId(analyzeHeaders({}, https, []), 'csp');
  assert.match(f.fix.nginx, /Content-Security-Policy/);
  assert.match(f.fix.apache, /Header/);
  assert.match(f.fix.express, /helmet/);
});

test('no cookies passes', () => assert.equal(analyzeCookies([], true).status, 'pass'));
test('good cookie passes', () => assert.equal(analyzeCookies(['session=abc; Secure; HttpOnly; SameSite=Lax'], true).status, 'pass'));
test('cookie missing flags fails and names them', () => {
  const f = analyzeCookies(['session=abc; Path=/'], true);
  assert.equal(f.status, 'fail');
  assert.match(f.detail, /missing Secure/);
  assert.match(f.detail, /missing HttpOnly/);
  assert.match(f.detail, /missing SameSite/);
});
test('SameSite=None without Secure flagged', () => {
  assert.match(analyzeCookies(['a=b; HttpOnly; SameSite=None'], true).detail, /SameSite=None without Secure/);
});

test('score grades boundaries', () => {
  const mk = (sev, status) => [{ severity: sev, status }];
  assert.equal(scoreFindings(mk('info', 'pass')).grade, 'A');
  assert.equal(scoreFindings([...mk('high', 'fail'), ...mk('medium', 'fail')]).score, 75);
  assert.equal(scoreFindings(Array(10).fill({ severity: 'high', status: 'fail' })).score, 0);
});

test('tlsFinding expired fails', () => assert.equal(tlsFinding({ validTo: 'Jan 1 2020', daysRemaining: -5 }).status, 'fail'));
test('tlsFinding expiring soon warns', () => assert.equal(tlsFinding({ validTo: 'soon', daysRemaining: 3, protocol: 'TLSv1.3' }).status, 'warn'));
test('tlsFinding old protocol warns', () => assert.equal(tlsFinding({ validTo: 'later', daysRemaining: 90, protocol: 'TLSv1.1' }).status, 'warn'));
test('tlsFinding good passes', () => assert.equal(tlsFinding({ validTo: 'later', daysRemaining: 90, protocol: 'TLSv1.3', issuer: 'Test CA' }).status, 'pass'));
test('tlsFinding error warns', () => assert.equal(tlsFinding({ error: 'boom' }).status, 'warn'));

// Mock fetch helpers
function mockResponse({ status = 200, headers = {}, cookies = [] } = {}) {
  const map = new Map(Object.entries(headers).map(([k, v]) => [k.toLowerCase(), v]));
  return { status, headers: { get: k => map.get(k.toLowerCase()) ?? null, forEach: cb => map.forEach((v, k) => cb(v, k)), getSetCookie: () => cookies } };
}

test('auditUrl happy path with mocked fetch', async () => {
  const fetchImpl = async (url) => url.startsWith('http://')
    ? mockResponse({ status: 301, headers: { location: 'https://example.com/' } })
    : mockResponse({ headers: GOOD });
  const r = await auditUrl('example.com', { fetchImpl });
  assert.equal(r.score, 100);
  assert.equal(r.grade, 'A');
  assert.equal(byId(r.findings, 'https-redirect').status, 'pass');
});
test('auditUrl follows redirects and records chain', async () => {
  const fetchImpl = async (url) => {
    if (url === 'https://example.com/') return mockResponse({ status: 302, headers: { location: 'https://www.example.com/' } });
    if (url.startsWith('http://')) return mockResponse({ status: 301, headers: { location: 'https://www.example.com/' } });
    return mockResponse({ headers: GOOD });
  };
  const r = await auditUrl('https://example.com', { fetchImpl });
  assert.equal(r.finalUrl, 'https://www.example.com/');
  assert.equal(r.redirects.length, 1);
});
test('auditUrl blocks private target by default', async () => {
  await assert.rejects(() => auditUrl('http://127.0.0.1:8080', { fetchImpl: async () => mockResponse() }), /SSRF/);
});
test('auditUrl allows private with flag', async () => {
  const r = await auditUrl('http://127.0.0.1:8080', { allowPrivate: true, checkHttpRedirect: false, fetchImpl: async () => mockResponse({ headers: {} }) });
  assert.equal(r.status, 200);
});
test('auditUrl blocks redirect to private', async () => {
  const fetchImpl = async () => mockResponse({ status: 302, headers: { location: 'http://169.254.169.254/latest/meta-data/' } });
  await assert.rejects(() => auditUrl('https://example.com', { fetchImpl }), /SSRF/);
});
test('auditUrl too many redirects errors', async () => {
  const fetchImpl = async () => mockResponse({ status: 302, headers: { location: 'https://example.com/loop' } });
  await assert.rejects(() => auditUrl('https://example.com', { fetchImpl, maxRedirects: 2 }), /Too many redirects/);
});
test('auditUrl http serving content fails redirect check', async () => {
  const fetchImpl = async (url) => mockResponse({ headers: GOOD });
  const r = await auditUrl('https://example.com', { fetchImpl });
  assert.equal(byId(r.findings, 'https-redirect').status, 'fail');
});
test('auditUrl timeout errors clearly', async () => {
  const fetchImpl = (url, opts) => new Promise((_, reject) => opts.signal.addEventListener('abort', () => { const e = new Error('aborted'); e.name = 'AbortError'; reject(e); }));
  await assert.rejects(() => auditUrl('https://example.com', { fetchImpl, timeoutMs: 20 }), /timed out/);
});
test('auditUrl uses injected TLS info', async () => {
  const fetchImpl = async (url) => url.startsWith('http://') ? mockResponse({ status: 301, headers: { location: 'https://example.com/' } }) : mockResponse({ headers: GOOD });
  const r = await auditUrl('https://example.com', { fetchImpl, tlsImpl: async () => ({ protocol: 'TLSv1.3', issuer: 'Test CA', validTo: 'Jan 1 2027', daysRemaining: 200 }) });
  assert.equal(byId(r.findings, 'tls').status, 'pass');
});

const sampleReport = { url: 'https://example.com/', finalUrl: 'https://example.com/', status: 200, redirects: [], tls: null, score: 55, grade: 'F', auditedAt: '2026-12-26T00:00:00Z', findings: analyzeHeaders({}, https, []) };
test('formatText shows score and fixes', () => {
  const t = formatText(sampleReport);
  assert.match(t, /Score: 55\/100/);
  assert.match(t, /Fix \(nginx\)/);
});
test('formatMarkdown has table and fixes', () => {
  const t = formatMarkdown(sampleReport);
  assert.match(t, /\| Result \|/);
  assert.match(t, /### Fixes/);
});
test('formatReport json parses', () => assert.equal(JSON.parse(formatReport(sampleReport, 'json')).score, 55));

test('parseArgs defaults', () => { const o = parseArgs(['example.com']); assert.equal(o.format, 'text'); assert.equal(o.url, 'example.com'); });
test('parseArgs flags', () => { const o = parseArgs(['example.com', '--format', 'json', '--min-score', '80', '--allow-private']); assert.equal(o.format, 'json'); assert.equal(o.minScore, 80); assert.equal(o.allowPrivate, true); });
test('parseArgs rejects bad format', () => assert.throws(() => parseArgs(['x.com', '--format', 'xml']), /Invalid --format/));
test('parseArgs rejects bad min-score', () => assert.throws(() => parseArgs(['x.com', '--min-score', '101']), /between 0 and 100/));
test('parseArgs rejects unknown flag', () => assert.throws(() => parseArgs(['x.com', '--wat']), /Unknown option/));

function capture() { let s = ''; return { stream: { write: t => { s += t; } }, get: () => s }; }
test('CLI --help exits 0', async () => { const o = capture(); assert.equal(await main(['--help'], { stdout: o.stream, stderr: o.stream }), 0); assert.match(o.get(), /Usage/); });
test('CLI no URL exits 2', async () => { const o = capture(); assert.equal(await main([], { stdout: o.stream, stderr: o.stream }), 2); });
test('CLI min-score failure exits 1', async () => {
  const o = capture(), e = capture();
  const fetchImpl = async () => mockResponse({ headers: {} });
  assert.equal(await main(['https://example.com', '--min-score', '80'], { stdout: o.stream, stderr: e.stream, fetchImpl }), 1);
});
test('CLI min-score pass exits 0', async () => {
  const o = capture(), e = capture();
  const fetchImpl = async (url) => url.startsWith('http://') ? mockResponse({ status: 301, headers: { location: 'https://example.com/' } }) : mockResponse({ headers: GOOD });
  assert.equal(await main(['https://example.com', '--min-score', '80'], { stdout: o.stream, stderr: e.stream, fetchImpl }), 0);
});
