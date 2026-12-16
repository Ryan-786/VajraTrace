/**
 * "Fix This First": per-finding, explainable risk ranking.
 *
 * Each finding gets five factors (0-10): severity, exploitability, exposure,
 * asset criticality and business importance. Priority (0-100) is their weighted
 * average, scaled down for low-confidence evidence. No AI is used here on purpose:
 * a ranking must be reproducible and explainable.
 */
const WEIGHTS = { severity: 0.25, exploitability: 0.25, exposure: 0.2, criticality: 0.15, business: 0.15 };
const BUSINESS_HOST = /(pay|upi|netbank|loan|auth|login|sso|portal|api|card|account)/i;
const SENSITIVE_VENDOR = ['Payment', 'Authentication / Identity', 'CRM / Customer Support', 'HR / Recruitment'];

const clamp = (n) => Math.max(0, Math.min(10, n));
const criticalityScore = (c) => (c === 'HIGH' ? 8 : c === 'MEDIUM' ? 5 : 3);
const businessScore = (host, root) => (host === root ? 9 : BUSINESS_HOST.test(host) ? 8 : 5);

function priorityOf(factors, confidence) {
  const raw = Object.entries(WEIGHTS).reduce((sum, [k, w]) => sum + w * clamp(factors[k]), 0) * 10;
  return Math.round(raw * (0.6 + 0.4 * (confidence / 100)));
}

function buildPriorities(scan) {
  const root = scan.domain;
  const drift = scan.drift || {};
  const newHosts = new Set(drift.newSubdomains || []);
  const addedScriptHosts = new Set(
    (drift.addedScripts || []).map((s) => {
      try {
        return new URL(s.url, `https://${root}`).hostname;
      } catch {
        return '';
      }
    })
  );
  const findings = [];

  const add = ({ title, asset, category, factors, confidence = 90, why, fix, evidence = '', changed = false }) => {
    findings.push({
      title,
      asset,
      category,
      factors: Object.fromEntries(Object.entries(factors).map(([k, v]) => [k, Math.round(clamp(v))])),
      confidence,
      priority: priorityOf(factors, confidence),
      why,
      fix,
      evidence,
      changedSinceLastScan: changed
    });
  };

  // 1. Vulnerable dependencies
  (scan.enrichedCves || []).forEach((cve) => {
    if (cve.applicability === 'POTENTIAL_FALSE_POSITIVE' && !cve.cisaKev) return;

    let exploitability = cve.cisaKev ? 10 : cve.epss >= 20 ? 9 : cve.epss >= 5 ? 6 : 3;
    if (cve.codeUsage === 'FOUND') exploitability += 1;
    if (cve.codeUsage === 'NOT_OBSERVED') exploitability -= 2;

    const signals = [
      cve.cisaKev ? 'listed in CISA KEV (actively exploited)' : null,
      cve.epss != null ? `EPSS ${cve.epss}%` : null,
      cve.codeUsage === 'FOUND' ? 'vulnerable function used in site code' : null,
      cve.codeUsage === 'NOT_OBSERVED' ? 'vulnerable function not observed in site code' : null
    ].filter(Boolean);

    add({
      title: `${cve.id} in ${cve.library} v${cve.version}`,
      asset: root,
      category: 'Vulnerable dependency',
      factors: { severity: cve.cvss ?? 5, exploitability: Math.max(1, exploitability), exposure: 8, criticality: 8, business: 9 },
      confidence: cve.confidence || 88,
      why: `CVSS ${cve.cvss ?? 'N/A'}; ${signals.join('; ') || 'no exploitation signal'}.`,
      fix: `Upgrade ${cve.library} to a patched release and pin it with Subresource Integrity.`,
      evidence: cve.evidence
    });
  });

  // 2. Exposed non-production environments and shadow assets
  (scan.attributedAssets || []).forEach((a) => {
    if (a.attributionStatus === 'KNOWN_INVENTORY' && !a.isNonProdExposed) return;
    const changed = newHosts.has(a.hostname);

    if (a.isNonProdExposed) {
      add({
        title: `Exposed ${a.environment} environment: ${a.hostname}`,
        asset: a.hostname,
        category: 'Non-production exposure',
        factors: { severity: 7, exploitability: 5, exposure: 9, criticality: criticalityScore(a.criticality), business: 6 },
        confidence: a.confidence,
        why: `${a.environment} systems resolve publicly and usually run weaker controls and test data.`,
        fix: 'Restrict to VPN / IP allowlist, or take the host offline if unused.',
        evidence: a.evidence,
        changed
      });
    } else if (a.attributionStatus === 'SHADOW_ASSET') {
      add({
        title: `Shadow asset not in inventory: ${a.hostname}`,
        asset: a.hostname,
        category: 'Shadow asset',
        factors: { severity: 5, exploitability: 4, exposure: 8, criticality: criticalityScore(a.criticality), business: businessScore(a.hostname, root) },
        confidence: a.confidence,
        why: 'An internet-facing host nobody has registered cannot be patched or monitored.',
        fix: 'Confirm the owner, then approve it into the CMDB or decommission it.',
        evidence: a.evidence,
        changed
      });
    }
  });

  // 3. Shadow / undocumented APIs
  (scan.apiInventory || []).filter((a) => a.isShadowApi).forEach((api) => {
    const weakAuth = /none|unknown|verify|inferred/i.test(api.authMechanism || '');
    add({
      title: `Undocumented ${api.protocol} API: ${api.endpoint}`,
      asset: root,
      category: 'Shadow API',
      factors: { severity: weakAuth ? 7 : 5, exploitability: weakAuth ? 6 : 4, exposure: 8, criticality: 7, business: 8 },
      confidence: api.confidence,
      why: `Not in any API catalogue; authentication is "${api.authMechanism}".`,
      fix: 'Onboard to the API gateway with enforced OAuth2/JWT, or remove the endpoint.',
      evidence: api.evidence
    });
  });

  // 4. Third-party scripts without Subresource Integrity
  const noSri = scan.scriptsWithoutSri || [];
  Array.from(new Set(noSri.map((s) => s.host))).forEach((host) => {
    const vendor = (scan.thirdParties || []).find((v) => v.host === host);
    const sensitive = vendor && SENSITIVE_VENDOR.includes(vendor.category);
    add({
      title: `Third-party script without integrity check: ${vendor?.name || host}`,
      asset: root,
      category: 'Third-party risk',
      factors: { severity: sensitive ? 7 : 4, exploitability: 4, exposure: 9, criticality: 8, business: sensitive ? 9 : 7 },
      confidence: vendor?.confidence || 90,
      why: `If ${host} is compromised its script runs inside ${root} and can read sessions and form data.`,
      fix: 'Add an integrity="sha384-..." attribute, self-host the file, or remove the dependency.',
      evidence: `<script src> from ${host} has no integrity attribute`,
      changed: addedScriptHosts.has(host)
    });
  });

  // 5. Browser security headers
  const missing = Object.entries(scan.securityHeaders || {}).filter(([, v]) => v === 'MISSING').map(([k]) => k);
  if (missing.length > 0) {
    add({
      title: `Missing security headers (${missing.length}) on ${root}`,
      asset: root,
      category: 'Hardening',
      factors: { severity: 4, exploitability: 3, exposure: 9, criticality: 8, business: 8 },
      confidence: 98,
      why: `${missing.join(', ')} not sent; this widens XSS, clickjacking and downgrade risk.`,
      fix: 'Add HSTS, CSP, X-Frame-Options and X-Content-Type-Options at the web server or CDN.',
      evidence: 'HTTP response headers inspected',
      changed: (drift.headerDegradations || []).length > 0
    });
  }

  // 6. Email spoofing posture
  const mail = scan.infrastructure?.emailSecurity;
  if (mail && (!mail.spf || !mail.dmarc)) {
    add({
      title: `Weak email authentication (${[!mail.spf && 'SPF', !mail.dmarc && 'DMARC'].filter(Boolean).join(' & ')} missing)`,
      asset: root,
      category: 'Brand spoofing',
      factors: { severity: 5, exploitability: 6, exposure: 10, criticality: 7, business: 8 },
      confidence: 95,
      why: `Attackers can send mail that appears to come from @${root} to customers.`,
      fix: 'Publish SPF and a DMARC policy (start with p=quarantine, move to p=reject).',
      evidence: 'DNS TXT lookup'
    });
  }

  // 7. TLS
  if (scan.tls && !scan.tls.valid && !['Unreachable', 'Timeout'].includes(scan.tls.protocol)) {
    add({
      title: `Invalid or expired TLS certificate on ${root}`,
      asset: root,
      category: 'Transport security',
      factors: { severity: 8, exploitability: 5, exposure: 10, criticality: 9, business: 9 },
      confidence: 95,
      why: 'Browsers will warn customers and traffic may be interceptable.',
      fix: 'Renew the certificate and enable automated renewal.',
      evidence: `TLS status: ${scan.tls.protocol}`
    });
  }

  findings.sort((a, b) => b.priority - a.priority);
  return findings.map((f, i) => ({ rank: i + 1, ...f }));
}

module.exports = { buildPriorities, priorityOf };