const fs = require('fs');
const path = require('path');

// Sirf ye safe/authorized domains scan ho sakte hain
const ALLOWED_DOMAINS = [
  'badssl.com',
  'zerythron.in',
  'example.com',
  'owasp.org',
  'localhost'
];

// Sirf valid hostname allow karo (?, #, \, @ wale bypass rokne ke liye)
const HOSTNAME_REGEX = /^(localhost|([a-z0-9-]+\.)+[a-z]{2,})$/;

const AUDIT_FILE = path.join(__dirname, '../data/audit.json');

function logAudit(domain, status, reason) {
  let logs = [];
  if (fs.existsSync(AUDIT_FILE)) {
    try {
      logs = JSON.parse(fs.readFileSync(AUDIT_FILE, 'utf-8'));
    } catch {
      logs = [];
    }
  }

  logs.unshift({
    timestamp: new Date().toISOString(),
    domain,
    status,
    reason
  });

  fs.writeFileSync(AUDIT_FILE, JSON.stringify(logs.slice(0, 100), null, 2));
}

function cleanDomain(input) {
  return input
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, '')
    .split('/')[0]
    .split(':')[0];
}

function scopeGate(req, res, next) {
  const rawDomain = (req.body && req.body.domain) || req.query.domain;

  if (!rawDomain || typeof rawDomain !== 'string') {
    return res.status(400).json({ error: 'Domain is required', message: 'Domain is required' });
  }

  const domain = cleanDomain(rawDomain);

  // Check karo ki hostname valid hai aur domain ya uska subdomain allowlist mein hai
  const isAllowed =
    HOSTNAME_REGEX.test(domain) &&
    ALLOWED_DOMAINS.some((allowed) => domain === allowed || domain.endsWith(`.${allowed}`));

  if (!isAllowed) {
    logAudit(domain, 'BLOCKED', 'Unauthorized target - Not in banking allowlist');
    return res.status(403).json({
      status: 'BLOCKED',
      code: 403,
      domain,
      message: 'HTTP 403 Forbidden: Domain not in Authorized Banking Allowlist.'
    });
  }

  logAudit(domain, 'ALLOWED', 'Authorized scope verified');
  req.cleanDomain = domain;
  next();
}

module.exports = { scopeGate, ALLOWED_DOMAINS };