const { getCvss } = require('./cvss');

// In-memory cache for CISA KEV (Known Exploited Vulnerabilities) catalog
let cachedKevSet = null;
let kevFetchedAt = 0;

const FALLBACK_KEVS = new Set([
  'CVE-2021-44228',
  'CVE-2023-44487',
  'CVE-2024-3094',
  'CVE-2021-26855',
  'CVE-2023-23397',
  'CVE-2022-22965'
]);

async function getCisaKevSet() {
  const sixHours = 6 * 60 * 60 * 1000;
  if (cachedKevSet && Date.now() - kevFetchedAt < sixHours) {
    return cachedKevSet;
  }
  try {
    const res = await fetch(
      'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
      { signal: AbortSignal.timeout(6000) }
    );
    if (res.ok) {
      const data = await res.json();
      const set = new Set((data.vulnerabilities || []).map((v) => v.cveID));
      if (set.size > 0) {
        cachedKevSet = set;
        kevFetchedAt = Date.now();
        return cachedKevSet;
      }
    }
  } catch {
    // Fallback to baseline KEV set
  }
  return cachedKevSet || FALLBACK_KEVS;
}

// 1. TECHNOLOGY & VERSION DETECTION (Evidence + Confidence Score)
function detectTechnologies({ headers = {}, html = '', infrastructure = {}, thirdPartyScripts = [] }) {
  const techs = [];
  const seen = new Set();

  const addTech = (entry) => {
    const key = `${entry.product.toLowerCase()}:${entry.version}`;
    if (!seen.has(key)) {
      seen.add(key);
      techs.push(entry);
    }
  };

  const lowerHeaders = Object.fromEntries(
    Object.entries(headers).map(([k, v]) => [k.toLowerCase(), String(v)])
  );

  if (lowerHeaders['server']) {
    const srv = lowerHeaders['server'];
    const match = srv.match(/^([a-zA-Z0-9._-]+)(?:\/([0-9.]+))?/);
    addTech({
      product: match ? match[1] : srv,
      category: 'Web Server / Edge',
      version: match?.[2] || 'Unversioned',
      confidence: match?.[2] ? 96 : 88,
      evidence: `HTTP Response Header: server: ${srv}`
    });
  }

  if (lowerHeaders['x-powered-by']) {
    const xpb = lowerHeaders['x-powered-by'];
    const match = xpb.match(/^([a-zA-Z0-9._ -]+?)(?:\/([0-9.]+))?$/);
    addTech({
      product: match ? match[1].trim() : xpb,
      category: 'Backend Framework / Runtime',
      version: match?.[2] || 'Unversioned',
      confidence: 95,
      evidence: `HTTP Response Header: x-powered-by: ${xpb}`
    });
  }

  const cookieHeader = lowerHeaders['set-cookie'] || '';
  if (/PHPSESSID/i.test(cookieHeader)) {
    addTech({ product: 'PHP', category: 'Programming Language', version: 'Unversioned', confidence: 92, evidence: 'Set-Cookie contains PHPSESSID' });
  }
  if (/JSESSIONID/i.test(cookieHeader)) {
    addTech({ product: 'Java / Servlet Container', category: 'Programming Language', version: 'Unversioned', confidence: 92, evidence: 'Set-Cookie contains JSESSIONID' });
  }
  if (/connect\.sid/i.test(cookieHeader)) {
    addTech({ product: 'Node.js / Express', category: 'Backend Framework', version: 'Unversioned', confidence: 90, evidence: 'Set-Cookie contains connect.sid' });
  }
  if (/ASP\.NET_SessionId/i.test(cookieHeader)) {
    addTech({ product: 'ASP.NET', category: 'Backend Framework', version: 'Unversioned', confidence: 93, evidence: 'Set-Cookie contains ASP.NET_SessionId' });
  }

  const htmlChecks = [
    { product: 'Next.js', category: 'Frontend Framework', regex: /__NEXT_DATA__|\/_next\/static/i, evidence: 'HTML contains Next.js runtime markers' },
    { product: 'React', category: 'Frontend Framework', regex: /react(?:-dom)?(?:\.production|\.min)?\.js|data-reactroot/i, evidence: 'HTML/JS contains React signatures' },
    { product: 'Vue.js', category: 'Frontend Framework', regex: /vue(?:\.runtime)?(?:\.min)?\.js|data-v-[a-f0-9]/i, evidence: 'HTML contains Vue.js signatures' },
    { product: 'Angular', category: 'Frontend Framework', regex: /ng-version="([0-9.]+)"/i, evidence: 'HTML contains Angular ng-version attribute' },
    { product: 'WordPress', category: 'CMS', regex: /wp-content|wp-includes|content="WordPress\s*([0-9.]*)"/i, evidence: 'HTML references WordPress' },
    { product: 'Bootstrap', category: 'UI Framework', regex: /bootstrap(?:[@/-]([0-9.]+))?.*\.css/i, evidence: 'HTML loads Bootstrap stylesheet' },
    { product: 'Tailwind CSS', category: 'UI Framework', regex: /tailwindcss|cdn\.tailwindcss\.com/i, evidence: 'HTML references Tailwind CSS' }
  ];

  for (const check of htmlChecks) {
    const m = html.match(check.regex);
    if (m) {
      addTech({
        product: check.product,
        category: check.category,
        version: m[1] || 'Unversioned',
        confidence: m[1] ? 94 : 85,
        evidence: check.evidence
      });
    }
  }

  (thirdPartyScripts || []).forEach((s) => {
    if (s.library && s.library !== 'External Script') {
      addTech({
        product: s.library,
        category: 'Open-Source JS Library',
        version: s.version || 'Unversioned',
        confidence: s.version && s.version !== 'Unknown' ? 95 : 80,
        evidence: `External script loaded from ${s.url || 'page HTML'}`
      });
    }
  });

  if (infrastructure?.cloudProvider && infrastructure.cloudProvider !== 'Unknown') {
    addTech({
      product: infrastructure.cloudProvider,
      category: 'Cloud Infrastructure',
      version: infrastructure.asn || 'Cloud',
      confidence: infrastructure.confidence || 90,
      evidence: `Mapped via IP/ASN (${infrastructure.asn} - ${infrastructure.org})`
    });
  }

  return techs;
}

// 2. CVE ENRICHMENT (CVSS + Live EPSS + Live CISA KEV)
async function enrichCves(thirdPartyScripts = []) {
  const flatCves = [];

  (thirdPartyScripts || []).forEach((script) => {
    (script.cves || []).forEach((cve) => {
      const cveId =
        (cve.id && cve.id.startsWith('CVE-') ? cve.id : null) ||
        (cve.aliases || []).find((a) => a.startsWith('CVE-')) ||
        cve.id;

      flatCves.push({
        id: cveId,
        osvId: cve.id,
        library: script.library,
        version: script.version,
        summary: cve.summary || 'Known vulnerability in detected third-party dependency',
        cvss: null,
        epss: null,
        epssPercentile: null,
        cisaKev: false,
        applicability: 'Pending AI Verification',
        falsePositiveRisk: 'Low',
        confidence: 88,
        evidence: `Matched ${script.library} v${script.version} against OSV.dev advisory ${cve.id}`
      });
    });
  });

  if (flatCves.length === 0) return [];

  const kevSet = await getCisaKevSet();
  const cveIdsToQuery = Array.from(new Set(flatCves.map((c) => c.id).filter((id) => id.startsWith('CVE-'))));

  const epssMap = {};
  if (cveIdsToQuery.length > 0) {
    try {
      const epssRes = await fetch(
        `https://api.first.org/data/v1/epss?cve=${encodeURIComponent(cveIdsToQuery.join(','))}`,
        { signal: AbortSignal.timeout(5000) }
      );
      if (epssRes.ok) {
        const epssJson = await epssRes.json();
        (epssJson.data || []).forEach((row) => {
          epssMap[row.cve] = {
            epss: Number((parseFloat(row.epss) * 100).toFixed(2)),
            percentile: Number((parseFloat(row.percentile) * 100).toFixed(1))
          };
        });
      }
    } catch {
      // Proceed gracefully if FIRST.org times out
    }
  }

  // Real CVSS base score from NVD (null if unavailable)
  for (const c of flatCves) c.cvss = await getCvss(c.id);

  return flatCves.map((item) => {
    const epssInfo = epssMap[item.id];
    const isKev = kevSet.has(item.id);

    let exploitability = 'MEDIUM';
    if (isKev || (epssInfo && epssInfo.epss >= 20)) exploitability = 'CRITICAL';
    else if (item.cvss >= 7.5 || (epssInfo && epssInfo.epss >= 5)) exploitability = 'HIGH';

    return {
      ...item,
      epss: epssInfo ? epssInfo.epss : null,
      epssPercentile: epssInfo ? epssInfo.percentile : null,
      cisaKev: isKev,
      exploitability,
      confidence: epssInfo || isKev ? 95 : 88,
      evidence: `${item.evidence}${epssInfo ? ` | Live EPSS: ${epssInfo.epss}% (Top ${(100 - epssInfo.percentile).toFixed(1)}%)` : ''}${isKev ? ' | LISTED IN CISA KEV (Actively Exploited)' : ''}`
    };
  });
}

// 3. ACCURATE THIRD-PARTY DISCOVERY & SUPPLY-CHAIN ATTACK PATHS (Zero False Attribution)
function discoverThirdPartiesAndPaths({ domain, infrastructure = {}, html = '', thirdPartyScripts = [], enrichedCves = [] }) {
  const vendors = [];
  const seen = new Set();

  const addVendor = (v) => {
    const key = `${v.name.toLowerCase()}:${v.category.toLowerCase()}`;
    if (!seen.has(key)) {
      seen.add(key);
      vendors.push(v);
    }
  };

  // A) Cloud, DNS & CDN Infrastructure (Normal vendors = LOW risk, not falsely marked HIGH/Vulnerable)
  if (infrastructure.cloudProvider && infrastructure.cloudProvider !== 'Unknown') {
    addVendor({
      name: infrastructure.cloudProvider,
      category: 'Cloud Hosting',
      riskLevel: 'LOW',
      hasVulnerability: false,
      assetLink: domain,
      confidence: infrastructure.confidence || 90,
      evidence: `ASN ${infrastructure.asn} (${infrastructure.org})`
    });
  }

  if (infrastructure.dnsProvider && infrastructure.dnsProvider !== 'Unknown') {
    addVendor({
      name: infrastructure.dnsProvider,
      category: 'DNS Infrastructure',
      riskLevel: 'LOW',
      hasVulnerability: false,
      assetLink: domain,
      confidence: 96,
      evidence: `Authoritative NS: ${(infrastructure.records?.NS || []).join(', ')}`
    });
  }

  (infrastructure.cdnWaf || []).forEach((c) => {
    if (!c.name.startsWith('None')) {
      addVendor({
        name: c.name,
        category: 'CDN / WAF',
        riskLevel: 'LOW',
        hasVulnerability: false,
        assetLink: domain,
        confidence: c.confidence,
        evidence: c.evidence
      });
    }
  });

  // B) Accurate DNS Vendor Detection (Separate MX/Mail vs TXT Verification)
  const mxBlob = (infrastructure.records?.MX || []).join(' | ');
  const txtBlob = (infrastructure.records?.TXT || []).join(' | ');
  const allDnsBlob = [mxBlob, txtBlob, ...(infrastructure.records?.CNAME || [])].join(' | ');

  if (/amazonaws\.com|amazonses/i.test(mxBlob)) {
    addVendor({
      name: 'Amazon SES (Inbound Mail)',
      category: 'Email Infrastructure',
      riskLevel: infrastructure.emailSecurity?.spf ? 'LOW' : 'MEDIUM',
      hasVulnerability: false,
      assetLink: domain,
      confidence: 96,
      evidence: `Verified in DNS MX record: ${mxBlob}`
    });
  }

  if (/aspmx\.l\.google|_spf\.google/i.test(allDnsBlob)) {
    addVendor({
      name: 'Google Workspace (Mail)',
      category: 'Email / Identity',
      riskLevel: 'LOW',
      hasVulnerability: false,
      assetLink: domain,
      confidence: 95,
      evidence: 'Verified in DNS MX / SPF records'
    });
  } else if (/google-site-verification=/i.test(txtBlob)) {
    addVendor({
      name: 'Google Search Console',
      category: 'DNS Verification / SEO',
      riskLevel: 'LOW',
      hasVulnerability: false,
      assetLink: domain,
      confidence: 94,
      evidence: 'Verified via DNS TXT google-site-verification token'
    });
  }

  if (/mx\.zoho|zoho\.(in|com)/i.test(mxBlob)) {
    addVendor({
      name: 'Zoho Mail',
      category: 'Email SaaS',
      riskLevel: 'LOW',
      hasVulnerability: false,
      assetLink: domain,
      confidence: 95,
      evidence: `Verified in DNS MX record: ${mxBlob}`
    });
  } else if (/zoho-verification=/i.test(txtBlob)) {
    addVendor({
      name: 'Zoho (Domain Verified)',
      category: 'SaaS Verification',
      riskLevel: 'LOW',
      hasVulnerability: false,
      assetLink: domain,
      confidence: 92,
      evidence: 'Verified via DNS TXT zoho-verification token'
    });
  }

  if (/sendgrid\.net/i.test(allDnsBlob)) {
    addVendor({
      name: 'SendGrid',
      category: 'Transactional Email',
      riskLevel: 'LOW',
      hasVulnerability: false,
      assetLink: domain,
      confidence: 94,
      evidence: 'Verified in DNS SPF/CNAME record'
    });
  }

  if (/outlook\.com|spf\.protection\.outlook/i.test(allDnsBlob)) {
    addVendor({
      name: 'Microsoft 365',
      category: 'Email / Productivity',
      riskLevel: 'LOW',
      hasVulnerability: false,
      assetLink: domain,
      confidence: 94,
      evidence: 'Verified in DNS MX/SPF record'
    });
  }

  // C) Payment, Analytics & External APIs from HTML
  const htmlVendorRules = [
    { name: 'Razorpay', category: 'Payment Gateway', regex: /checkout\.razorpay\.com|razorpay/i, riskLevel: 'MEDIUM' },
    { name: 'Stripe', category: 'Payment Gateway', regex: /js\.stripe\.com/i, riskLevel: 'MEDIUM' },
    { name: 'Google Analytics / GTM', category: 'Analytics / Tracking', regex: /googletagmanager\.com|google-analytics\.com/i, riskLevel: 'LOW' },
    { name: 'Cloudflare CDN (cdnjs)', category: 'External CDN / Scripts', regex: /cdnjs\.cloudflare\.com/i, riskLevel: 'LOW' },
    { name: 'jsDelivr / unpkg CDN', category: 'External CDN / Scripts', regex: /cdn\.jsdelivr\.net|unpkg\.com/i, riskLevel: 'LOW' },
    { name: 'Firebase / Google APIs', category: 'External API / BaaS', regex: /firebaseio\.com|googleapis\.com/i, riskLevel: 'LOW' }
  ];

  htmlVendorRules.forEach((rule) => {
    if (rule.regex.test(html)) {
      addVendor({
        name: rule.name,
        category: rule.category,
        riskLevel: rule.riskLevel,
        hasVulnerability: false,
        assetLink: domain,
        confidence: 92,
        evidence: 'Referenced passively in page HTML/script sources'
      });
    }
  });

  // D) Open-Source JS Components (ONLY mark CRITICAL/vulnerable if real CVEs exist)
  (thirdPartyScripts || []).forEach((s) => {
    const hasCve = (s.cves || []).length > 0;
    addVendor({
      name: `${s.library} v${s.version || '?'}`,
      category: 'Open-Source Component',
      riskLevel: hasCve ? 'CRITICAL' : 'LOW',
      hasVulnerability: hasCve,
      assetLink: domain,
      confidence: 95,
      evidence: `Client-side script dependency (${hasCve ? `${s.cves.length} verified CVE(s)` : 'No known CVEs'})`
    });
  });

  // E) SUPPLY-CHAIN ATTACK PATH TRACING
  const attackPaths = [];

  // Path 1: Vulnerable Open-Source JS -> Bank Portal -> Client-Side Hijack
  enrichedCves.forEach((cve, idx) => {
    attackPaths.push({
      id: `PATH-CVE-${idx + 1}`,
      sourceVendor: `${cve.library} v${cve.version}`,
      category: 'Open-Source Supply Chain',
      targetAsset: domain,
      chain: [`3rd-Party CDN / ${cve.library} v${cve.version}`, `${cve.id}${cve.cisaKev ? ' (CISA KEV)' : ''}`, `${domain} Browser Runtime`, 'Customer Session / Credential Theft (XSS)'],
      severity: cve.cisaKev || cve.cvss >= 7.5 || (cve.epss && cve.epss >= 20) ? 'CRITICAL' : 'HIGH',
      potentialImpact: `Exploitation of ${cve.library} (${cve.id}${cve.epss ? `, EPSS ${cve.epss}%` : ''}) executes untrusted JS inside ${domain}, risking customer session hijacking.`,
      confidence: cve.confidence,
      evidence: cve.evidence
    });
  });

  // Path 2: Missing SPF / DMARC Email Spoofing Path
  if (infrastructure.emailSecurity && (!infrastructure.emailSecurity.spf || !infrastructure.emailSecurity.dmarc)) {
    const missing = [
      !infrastructure.emailSecurity.spf ? 'SPF' : null,
      !infrastructure.emailSecurity.dmarc ? 'DMARC' : null
    ].filter(Boolean).join(' & ');

    attackPaths.push({
      id: 'PATH-EMAIL-1',
      sourceVendor: 'External Mail / DNS Policy',
      category: 'Email & Brand Spoofing',
      targetAsset: domain,
      chain: [`Missing ${missing} DNS Policy`, `Spoofed @${domain} Sender`, 'Customer Inbox', 'Credential Phishing / Fraudulent Payment Links'],
      severity: 'HIGH',
      potentialImpact: `Without enforced ${missing} records, attackers can send spoofed emails impersonating ${domain} to customers and employees.`,
      confidence: 95,
      evidence: `Passive DNS check confirmed SPF=${infrastructure.emailSecurity.spf}, DMARC=${infrastructure.emailSecurity.dmarc}`
    });
  }

  // Path 3: DNS Provider Control-Plane Dependency (Governance Risk = MEDIUM, not a CVE)
  if (infrastructure.dnsProvider && infrastructure.dnsProvider !== 'Unknown') {
    attackPaths.push({
      id: 'PATH-DNS-1',
      sourceVendor: infrastructure.dnsProvider,
      category: 'DNS Governance Dependency',
      targetAsset: domain,
      chain: [`${infrastructure.dnsProvider} Account`, `Authoritative NS Records`, `${domain} Traffic Routing`, 'Potential DNS Redirection if Account Compromised'],
      severity: 'MEDIUM',
      potentialImpact: `Authoritative DNS relies on ${infrastructure.dnsProvider}; enforce MFA and registrar lock to prevent unauthorized traffic redirection.`,
      confidence: 94,
      evidence: `Authoritative NS points to ${infrastructure.dnsProvider} (${(infrastructure.records?.NS || []).slice(0, 2).join(', ')})`
    });
  }

  return { thirdParties: vendors, attackPaths };
}

async function runSupplyChainIntel({ domain, headers, html, infrastructure, thirdPartyScripts }) {
  const technologies = detectTechnologies({ headers, html, infrastructure, thirdPartyScripts });
  const enrichedCves = await enrichCves(thirdPartyScripts);
  const { thirdParties, attackPaths } = discoverThirdPartiesAndPaths({
    domain,
    infrastructure,
    html,
    thirdPartyScripts,
    enrichedCves
  });

  return {
    technologies,
    enrichedCves,
    thirdParties,
    attackPaths
  };
}

module.exports = {
  runSupplyChainIntel,
  detectTechnologies,
  enrichCves,
  discoverThirdPartiesAndPaths
};