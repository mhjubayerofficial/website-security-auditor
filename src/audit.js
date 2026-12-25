'use strict';
const tls = require('node:tls');

const FIXES = {
  hsts: { nginx: 'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;', apache: 'Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains"', express: "app.use(helmet.hsts({ maxAge: 31536000, includeSubDomains: true }));" },
  csp: { nginx: 'add_header Content-Security-Policy "default-src \'self\'; frame-ancestors \'self\'" always;', apache: 'Header always set Content-Security-Policy "default-src \'self\'; frame-ancestors \'self\'"', express: "app.use(helmet.contentSecurityPolicy({ directives: { defaultSrc: [\"'self'\"] } }));" },
  xcto: { nginx: 'add_header X-Content-Type-Options "nosniff" always;', apache: 'Header always set X-Content-Type-Options "nosniff"', express: 'app.use(helmet.noSniff());' },
  frame: { nginx: 'add_header X-Frame-Options "SAMEORIGIN" always;', apache: 'Header always set X-Frame-Options "SAMEORIGIN"', express: "app.use(helmet.frameguard({ action: 'sameorigin' }));" },
  referrer: { nginx: 'add_header Referrer-Policy "strict-origin-when-cross-origin" always;', apache: 'Header always set Referrer-Policy "strict-origin-when-cross-origin"', express: "app.use(helmet.referrerPolicy({ policy: 'strict-origin-when-cross-origin' }));" },
  permissions: { nginx: 'add_header Permissions-Policy "camera=(), microphone=(), geolocation=()" always;', apache: 'Header always set Permissions-Policy "camera=(), microphone=(), geolocation=()"', express: "app.use((req,res,next)=>{res.setHeader('Permissions-Policy','camera=(), microphone=(), geolocation=()');next();});" },
  cookies: { nginx: '# set in your app: Secure; HttpOnly; SameSite=Lax', apache: '# set in your app: Secure; HttpOnly; SameSite=Lax', express: "res.cookie('session', value, { secure: true, httpOnly: true, sameSite: 'lax' });" },
  https: { nginx: 'return 301 https://$host$request_uri; # in the port-80 server block', apache: 'Redirect permanent / https://example.com/', express: '// terminate TLS at your proxy/load balancer and redirect HTTP to HTTPS' },
  disclosure: { nginx: 'server_tokens off;', apache: 'ServerTokens Prod\nServerSignature Off', express: "app.disable('x-powered-by');" },
};

function finding(id, title, severity, status, detail, fixKey) {
  return { id, title, severity, status, detail, fix: fixKey ? FIXES[fixKey] : undefined };
}

function isPrivateHost(hostname) {
  const h = String(hostname || '').toLowerCase().replace(/^\[|\]$/g, '');
  if (!h) return true;
  if (h === 'localhost' || h.endsWith('.localhost') || h.endsWith('.local') || h.endsWith('.internal')) return true;
  if (h === '::1' || h.startsWith('fe80:') || h.startsWith('fc') && h.includes(':') || h.startsWith('fd') && h.includes(':')) return true;
  const m = h.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (m) {
    const [a, b] = [Number(m[1]), Number(m[2])];
    if (a === 10 || a === 127 || a === 0) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 169 && b === 254) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
  }
  return false;
}

function parseTarget(input) {
  let raw = String(input || '').trim();
  if (!raw) throw new Error('URL is required');
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(raw) && !/^https?:\/\//i.test(raw)) throw new Error(`Unsupported protocol: ${raw.split(':')[0]}:`);
  if (!/^https?:\/\//i.test(raw)) raw = 'https://' + raw;
  const url = new URL(raw);
  if (!['http:', 'https:'].includes(url.protocol)) throw new Error(`Unsupported protocol: ${url.protocol}`);
  return url;
}

function headerMap(headers) {
  const map = new Map();
  if (!headers) return map;
  if (typeof headers.forEach === 'function') { headers.forEach((v, k) => map.set(String(k).toLowerCase(), String(v))); return map; }
  for (const [k, v] of Object.entries(headers)) map.set(k.toLowerCase(), Array.isArray(v) ? v.join(', ') : String(v));
  return map;
}

function getSetCookies(headers) {
  if (!headers) return [];
  if (typeof headers.getSetCookie === 'function') return headers.getSetCookie();
  const raw = typeof headers.get === 'function' ? headers.get('set-cookie') : headers['set-cookie'] || headers['Set-Cookie'];
  if (!raw) return [];
  return Array.isArray(raw) ? raw : [raw];
}

function analyzeCookies(cookies, isHttps) {
  if (!cookies || cookies.length === 0) {
    return finding('cookies', 'Cookie flags', 'info', 'pass', 'No cookies were set on this response, so there are no cookie flags to check.', 'cookies');
  }
  const problems = [];
  for (const cookie of cookies) {
    const name = cookie.split('=')[0].trim();
    const lower = cookie.toLowerCase();
    if (isHttps && !/;\s*secure\b/.test(lower)) problems.push(`${name}: missing Secure`);
    if (!/;\s*httponly\b/.test(lower)) problems.push(`${name}: missing HttpOnly`);
    if (!/;\s*samesite=/.test(lower)) problems.push(`${name}: missing SameSite`);
    if (/;\s*samesite=none\b/.test(lower) && !/;\s*secure\b/.test(lower)) problems.push(`${name}: SameSite=None without Secure (browsers reject this)`);
  }
  if (problems.length === 0) return finding('cookies', 'Cookie flags', 'medium', 'pass', `${cookies.length} cookie(s) checked — all use Secure, HttpOnly and SameSite.`, 'cookies');
  return finding('cookies', 'Cookie flags', 'medium', 'fail', problems.join('; ') + '. Cookies without these flags are easier to steal or abuse in cross-site attacks.', 'cookies');
}

function analyzeHeaders(headersInput, url, cookiesInput) {
  const headers = headerMap(headersInput);
  const cookies = cookiesInput !== undefined ? cookiesInput : getSetCookies(headersInput);
  const isHttps = url.protocol === 'https:';
  const findings = [];

  findings.push(isHttps
    ? finding('https', 'HTTPS', 'high', 'pass', 'The final URL uses HTTPS, so traffic is encrypted in transit.', 'https')
    : finding('https', 'HTTPS', 'high', 'fail', 'The final URL is plain HTTP. Passwords, cookies and content can be read or changed on the network.', 'https'));

  const hsts = headers.get('strict-transport-security');
  if (!isHttps) findings.push(finding('hsts', 'Strict-Transport-Security (HSTS)', 'high', 'fail', 'HSTS only works over HTTPS, and this site is not using HTTPS.', 'hsts'));
  else if (!hsts) findings.push(finding('hsts', 'Strict-Transport-Security (HSTS)', 'high', 'fail', 'No HSTS header. A first visit over HTTP can be intercepted before redirecting to HTTPS.', 'hsts'));
  else {
    const maxAge = Number((hsts.match(/max-age=(\d+)/i) || [])[1] || 0);
    if (maxAge < 15552000) findings.push(finding('hsts', 'Strict-Transport-Security (HSTS)', 'medium', 'warn', `HSTS is present but max-age=${maxAge} is under 180 days. Use at least 31536000 (1 year).`, 'hsts'));
    else findings.push(finding('hsts', 'Strict-Transport-Security (HSTS)', 'high', 'pass', `HSTS present with max-age=${maxAge}.`, 'hsts'));
  }

  const csp = headers.get('content-security-policy');
  if (!csp) findings.push(finding('csp', 'Content-Security-Policy (CSP)', 'high', 'fail', 'No CSP header. If an attacker injects a script, the browser has no policy to block it.', 'csp'));
  else if (/unsafe-inline|unsafe-eval|\*\s*(;|$)/.test(csp) && !/nonce-|sha256-/.test(csp)) findings.push(finding('csp', 'Content-Security-Policy (CSP)', 'medium', 'warn', 'CSP is present but allows unsafe-inline/unsafe-eval or a wildcard, which weakens XSS protection.', 'csp'));
  else findings.push(finding('csp', 'Content-Security-Policy (CSP)', 'high', 'pass', 'CSP present without obvious unsafe allowances.', 'csp'));

  const xcto = (headers.get('x-content-type-options') || '').toLowerCase();
  findings.push(xcto.includes('nosniff')
    ? finding('xcto', 'X-Content-Type-Options', 'medium', 'pass', 'nosniff is set; browsers will not guess content types.', 'xcto')
    : finding('xcto', 'X-Content-Type-Options', 'medium', 'fail', 'Missing "nosniff". Browsers may sniff a file into a different, dangerous type.', 'xcto'));

  const xfo = (headers.get('x-frame-options') || '').toLowerCase();
  const frameAncestors = csp && /frame-ancestors/i.test(csp);
  findings.push((xfo.includes('deny') || xfo.includes('sameorigin') || frameAncestors)
    ? finding('frame', 'Clickjacking protection', 'medium', 'pass', frameAncestors ? 'CSP frame-ancestors restricts who can embed this page.' : `X-Frame-Options: ${xfo.toUpperCase()} restricts embedding.`, 'frame')
    : finding('frame', 'Clickjacking protection', 'medium', 'fail', 'No X-Frame-Options or CSP frame-ancestors. Attackers can embed this page in a fake site to trick clicks.', 'frame'));

  const referrer = (headers.get('referrer-policy') || '').toLowerCase();
  if (!referrer) findings.push(finding('referrer', 'Referrer-Policy', 'low', 'fail', 'No Referrer-Policy. Full URLs (which may contain tokens) can leak to other sites.', 'referrer'));
  else if (referrer.includes('unsafe-url')) findings.push(finding('referrer', 'Referrer-Policy', 'low', 'warn', 'Referrer-Policy is unsafe-url, which leaks full URLs cross-origin.', 'referrer'));
  else findings.push(finding('referrer', 'Referrer-Policy', 'low', 'pass', `Referrer-Policy: ${referrer}.`, 'referrer'));

  const permissions = headers.get('permissions-policy') || headers.get('feature-policy');
  findings.push(permissions
    ? finding('permissions', 'Permissions-Policy', 'low', 'pass', 'Permissions-Policy restricts powerful browser features.', 'permissions')
    : finding('permissions', 'Permissions-Policy', 'low', 'fail', 'No Permissions-Policy. Embedded content may request camera, microphone or location.', 'permissions'));

  findings.push(analyzeCookies(cookies, isHttps));

  const server = headers.get('server') || '';
  const powered = headers.get('x-powered-by') || '';
  const versiony = /\d+\.\d+/.test(server) || powered;
  if (versiony) findings.push(finding('disclosure', 'Server information disclosure', 'low', 'warn', `Response reveals software details (${[server && 'Server: ' + server, powered && 'X-Powered-By: ' + powered].filter(Boolean).join(', ')}). Version numbers help attackers pick known exploits.`, 'disclosure'));
  else findings.push(finding('disclosure', 'Server information disclosure', 'low', 'pass', 'No detailed server version or X-Powered-By header disclosed.', 'disclosure'));

  const cors = headers.get('access-control-allow-origin') || '';
  if (cors.trim() === '*') findings.push(finding('cors', 'CORS policy', 'medium', 'warn', 'Access-Control-Allow-Origin: * lets any website read this response. Fine for public data, dangerous for authenticated APIs.', null));
  else findings.push(finding('cors', 'CORS policy', 'medium', 'pass', cors ? `CORS is restricted to: ${cors}.` : 'No wildcard CORS header present.', null));

  return findings;
}

const DEDUCT = { high: 15, medium: 10, low: 5, info: 0 };
function scoreFindings(findings) {
  let score = 100;
  for (const f of findings) {
    if (f.status === 'fail') score -= DEDUCT[f.severity] || 0;
    else if (f.status === 'warn') score -= Math.ceil((DEDUCT[f.severity] || 0) / 2);
  }
  score = Math.max(0, Math.min(100, score));
  const grade = score >= 90 ? 'A' : score >= 80 ? 'B' : score >= 70 ? 'C' : score >= 60 ? 'D' : 'F';
  return { score, grade };
}

function checkTls(hostname, port, timeoutMs) {
  return new Promise((resolve) => {
    const socket = tls.connect({ host: hostname, port: port || 443, servername: hostname, timeout: timeoutMs || 8000 }, () => {
      const cert = socket.getPeerCertificate();
      const info = {
        protocol: socket.getProtocol(),
        cipher: socket.getCipher() && socket.getCipher().name,
        authorized: socket.authorized,
        issuer: cert && cert.issuer && (cert.issuer.O || cert.issuer.CN),
        validTo: cert && cert.valid_to,
        daysRemaining: cert && cert.valid_to ? Math.floor((new Date(cert.valid_to) - Date.now()) / 86400000) : null,
      };
      socket.end();
      resolve(info);
    });
    socket.on('error', (err) => resolve({ error: err.message }));
    socket.on('timeout', () => { socket.destroy(); resolve({ error: 'TLS connection timed out' }); });
  });
}

function tlsFinding(info) {
  if (!info) return null;
  if (info.error) return finding('tls', 'TLS certificate', 'high', 'warn', `Could not verify TLS: ${info.error}`, null);
  if (info.daysRemaining !== null && info.daysRemaining < 0) return finding('tls', 'TLS certificate', 'high', 'fail', `Certificate expired on ${info.validTo}. Browsers will block visitors.`, null);
  if (info.daysRemaining !== null && info.daysRemaining < 14) return finding('tls', 'TLS certificate', 'medium', 'warn', `Certificate expires in ${info.daysRemaining} day(s) (${info.validTo}). Renew now.`, null);
  if (info.protocol && /TLSv1(\.0|\.1)?$/.test(info.protocol)) return finding('tls', 'TLS certificate', 'medium', 'warn', `Old TLS protocol negotiated: ${info.protocol}. Require TLS 1.2+.`, null);
  return finding('tls', 'TLS certificate', 'high', 'pass', `${info.protocol || 'TLS'} via ${info.issuer || 'unknown issuer'}, valid until ${info.validTo} (${info.daysRemaining} days left).`, null);
}

async function auditUrl(input, options = {}) {
  const url = parseTarget(input);
  const allowPrivate = !!options.allowPrivate;
  if (!allowPrivate && isPrivateHost(url.hostname)) {
    throw new Error(`Refusing to audit private/local target "${url.hostname}" (SSRF protection). Pass --allow-private for local development targets you own.`);
  }
  const fetchImpl = options.fetchImpl || globalThis.fetch;
  if (typeof fetchImpl !== 'function') throw new Error('No fetch implementation available (Node 18+ required)');
  const timeoutMs = options.timeoutMs || 10000;
  const maxRedirects = options.maxRedirects ?? 5;

  let current = url;
  const redirects = [];
  let response;
  for (let hop = 0; hop <= maxRedirects; hop++) {
    if (!allowPrivate && isPrivateHost(current.hostname)) throw new Error(`Redirect to private/local target "${current.hostname}" blocked (SSRF protection).`);
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      response = await fetchImpl(current.toString(), { method: 'GET', redirect: 'manual', signal: controller.signal, headers: { 'user-agent': 'website-security-auditor/1.0 (+https://github.com/mhjubayerofficial/website-security-auditor)' } });
    } catch (err) {
      clearTimeout(timer);
      if (err.name === 'AbortError') throw new Error(`Request to ${current} timed out after ${timeoutMs}ms`);
      throw new Error(`Request to ${current} failed: ${err.message}`);
    }
    clearTimeout(timer);
    const location = response.headers && (typeof response.headers.get === 'function' ? response.headers.get('location') : response.headers.location);
    if ([301, 302, 303, 307, 308].includes(response.status) && location) {
      const next = new URL(location, current);
      redirects.push({ from: current.toString(), to: next.toString(), status: response.status });
      if (hop === maxRedirects) throw new Error(`Too many redirects (>${maxRedirects})`);
      current = next;
      continue;
    }
    break;
  }

  const findings = analyzeHeaders(response.headers, current);

  // HTTPS redirect check: if final is https, does http:// upgrade?
  if (current.protocol === 'https:' && options.checkHttpRedirect !== false) {
    try {
      const httpUrl = new URL(current.toString()); httpUrl.protocol = 'http:'; httpUrl.port = '';
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), Math.min(timeoutMs, 5000));
      const r = await fetchImpl(httpUrl.toString(), { method: 'GET', redirect: 'manual', signal: controller.signal });
      clearTimeout(timer);
      const loc = r.headers && (typeof r.headers.get === 'function' ? r.headers.get('location') : r.headers.location);
      if ([301, 302, 307, 308].includes(r.status) && loc && loc.startsWith('https://')) {
        findings.splice(1, 0, finding('https-redirect', 'HTTP → HTTPS redirect', 'medium', 'pass', 'Plain HTTP requests are redirected to HTTPS.', 'https'));
      } else if (r.status >= 200 && r.status < 300) {
        findings.splice(1, 0, finding('https-redirect', 'HTTP → HTTPS redirect', 'medium', 'fail', 'The site also answers over plain HTTP without redirecting. Visitors on HTTP stay unencrypted.', 'https'));
      } else {
        findings.splice(1, 0, finding('https-redirect', 'HTTP → HTTPS redirect', 'medium', 'warn', `HTTP check returned status ${r.status}; could not confirm an HTTPS redirect.`, 'https'));
      }
    } catch (err) {
      findings.splice(1, 0, finding('https-redirect', 'HTTP → HTTPS redirect', 'medium', 'warn', `Could not check HTTP redirect: ${err.message}`, 'https'));
    }
  }

  let tlsInfo = null;
  if (current.protocol === 'https:' && options.tls !== false) {
    tlsInfo = options.tlsImpl ? await options.tlsImpl(current.hostname, current.port) : (options.fetchImpl ? null : await checkTls(current.hostname, current.port ? Number(current.port) : 443, timeoutMs));
    const tf = tlsFinding(tlsInfo);
    if (tf) findings.push(tf);
  }

  const { score, grade } = scoreFindings(findings);
  return {
    url: url.toString(), finalUrl: current.toString(), status: response.status,
    redirects, tls: tlsInfo, score, grade, findings,
    auditedAt: new Date().toISOString(),
  };
}

module.exports = { auditUrl, analyzeHeaders, analyzeCookies, scoreFindings, isPrivateHost, parseTarget, tlsFinding, FIXES };
