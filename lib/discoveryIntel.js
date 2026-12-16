const fs = require('fs');
const path = require('path');
const dns = require('dns').promises;
const cheerio = require('cheerio');

const DATA_DIR = path.join(__dirname, '..', 'data');
const CMDB_FILE = path.join(DATA_DIR, 'cmdb-baseline.json');

// Default pre-registered CMDB baselines (judge demo domains)
const DEFAULT_CMDB_BASELINES = {
  'zerythron.in': ['zerythron.in', 'www.zerythron.in'],
  'localhost': ['localhost', 'api.mockbank.local', 'netbanking.mockbank.local'],
  'badssl.com': ['badssl.com', 'www.badssl.com']
};

function loadCmdbStore() {
  try {
    if (fs.existsSync(CMDB_FILE)) {
      const parsed = JSON.parse(fs.readFileSync(CMDB_FILE, 'utf8'));
      return { ...DEFAULT_CMDB_BASELINES, ...parsed };
    }
  } catch (err) {
    console.warn('⚠️ CMDB file read warning, using defaults:', err.message);
  }
  return { ...DEFAULT_CMDB_BASELINES };
}

function persistCmdbStore(store) {
  try {
    if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
    fs.writeFileSync(CMDB_FILE, JSON.stringify(store, null, 2), 'utf8');
  } catch (err) {
    console.warn('⚠️ CMDB file write warning (in-memory active):', err.message);
  }
}

let cmdbStore = loadCmdbStore();

function getCmdbBaseline(domain) {
  const cleanRoot = domain.split(':')[0].toLowerCase().trim();
  const hasBaseline = Array.isArray(cmdbStore[cleanRoot]) && cmdbStore[cleanRoot].length > 0;
  const approvedHosts = hasBaseline
    ? Array.from(new Set([cleanRoot, ...cmdbStore[cleanRoot]]))
    : [cleanRoot, `www.${cleanRoot}`];

  return {
    domain: cleanRoot,
    hasBaseline,
    approvedHosts
  };
}

function setCmdbBaseline(domain, hosts = []) {
  const cleanRoot = domain.split(':')[0].toLowerCase().trim();
  const cleaned = Array.from(
    new Set(
      [cleanRoot, ...hosts]
        .map((h) => String(h).trim().toLowerCase().replace(/^https?:\/\//, '').split('/')[0])
        .filter(Boolean)
    )
  );
  cmdbStore[cleanRoot] = cleaned;
  persistCmdbStore(cmdbStore);
  return getCmdbBaseline(cleanRoot);
}

function approveAssetInCmdb(domain, hostname) {
  const cleanRoot = domain.split(':')[0].toLowerCase().trim();
  const cleanHost = String(hostname).trim().toLowerCase();
  const current = getCmdbBaseline(cleanRoot).approvedHosts;
  if (cleanHost && !current.includes(cleanHost)) {
    current.push(cleanHost);
  }
  cmdbStore[cleanRoot] = Array.from(new Set(current));
  persistCmdbStore(cmdbStore);
  return getCmdbBaseline(cleanRoot);
}

// 1. PASSIVE DNS & INFRASTRUCTURE MAPPING (IP, ASN, Cloud, CDN/WAF, DNS Provider)
async function mapInfrastructure(domain, headers = {}) {
  const cleanDomain = domain.split(':')[0].toLowerCase();
  const infra = {
    ips: [],
    asn: 'Unknown',
    org: 'Unknown',
    cloudProvider: 'Unknown',
    cdnWaf: [],
    dnsProvider: 'Unknown',
    records: { A: [], MX: [], NS: [], TXT: [], CNAME: [] },
    emailSecurity: { spf: false, dmarc: false },
    evidence: [],
    confidence: 70
  };

  if (cleanDomain === 'localhost' || cleanDomain === '127.0.0.1') {
    return {
      ips: ['127.0.0.1'],
      asn: 'AS16509 (Mock Bank AWS Mumbai Sandbox)',
      org: 'Amazon Data Services India (ap-south-1)',
      cloudProvider: 'AWS (Simulated)',
      cdnWaf: [{ name: 'AWS CloudFront', confidence: 90, evidence: 'Simulated sandbox header: x-amz-cf-id' }],
      dnsProvider: 'Amazon Route 53',
      records: {
        A: ['127.0.0.1'],
        MX: ['10 aspmx.l.google.com'],
        NS: ['ns-1024.awsdns-00.org'],
        TXT: ['v=spf1 include:_spf.google.com include:sendgrid.net ~all'],
        CNAME: ['pay.mockbank.local -> d111111abcdef8.cloudfront.net']
      },
      emailSecurity: { spf: true, dmarc: false },
      evidence: ['Local Mock Bank sandbox environment mapped with simulated cloud metadata'],
      confidence: 95
    };
  }

  const [aRes, mxRes, nsRes, txtRes, cnameRes, dmarcRes] = await Promise.allSettled([
    dns.resolve4(cleanDomain),
    dns.resolveMx(cleanDomain),
    dns.resolveNs(cleanDomain),
    dns.resolveTxt(cleanDomain),
    dns.resolveCname(cleanDomain),
    dns.resolveTxt(`_dmarc.${cleanDomain}`)
  ]);

  if (aRes.status === 'fulfilled') {
    infra.records.A = aRes.value;
    infra.ips = aRes.value;
    infra.evidence.push(`DNS A record resolved to ${aRes.value.join(', ')}`);
  }
  if (mxRes.status === 'fulfilled') {
    infra.records.MX = mxRes.value.map((m) => `${m.priority} ${m.exchange}`);
  }
  if (nsRes.status === 'fulfilled') {
    infra.records.NS = nsRes.value;
    const nsJoined = nsRes.value.join(' ').toLowerCase();
    if (nsJoined.includes('cloudflare')) infra.dnsProvider = 'Cloudflare DNS';
    else if (nsJoined.includes('awsdns')) infra.dnsProvider = 'Amazon Route 53';
    else if (nsJoined.includes('domaincontrol')) infra.dnsProvider = 'GoDaddy DNS';
    else if (nsJoined.includes('azure-dns')) infra.dnsProvider = 'Azure DNS';
    else if (nsJoined.includes('googledomains') || nsJoined.includes('google')) infra.dnsProvider = 'Google Cloud DNS';
    else if (nsJoined.includes('hostinger') || nsJoined.includes('dns-parking')) infra.dnsProvider = 'Hostinger DNS';
    else if (nsJoined.includes('vercel')) infra.dnsProvider = 'Vercel DNS';
    else infra.dnsProvider = nsRes.value[0] || 'Custom DNS';
    infra.evidence.push(`NS records point to ${infra.dnsProvider}`);
  }
  if (txtRes.status === 'fulfilled') {
    infra.records.TXT = txtRes.value.map((t) => t.join(''));
    infra.emailSecurity.spf = infra.records.TXT.some((t) => t.toLowerCase().startsWith('v=spf1'));
  }
  if (dmarcRes.status === 'fulfilled') {
    const dmarcTxt = dmarcRes.value.map((t) => t.join(''));
    infra.emailSecurity.dmarc = dmarcTxt.some((t) => t.toLowerCase().includes('v=dmarc1'));
  }
  if (cnameRes.status === 'fulfilled') {
    infra.records.CNAME = cnameRes.value;
  }

  if (infra.ips.length > 0) {
    try {
      const ipRes = await fetch(`https://ipwho.is/${infra.ips[0]}`, {
        signal: AbortSignal.timeout(5000)
      });
      if (ipRes.ok) {
        const ipData = await ipRes.json();
        if (ipData.success !== false && ipData.connection) {
          infra.asn = ipData.connection.asn ? `AS${ipData.connection.asn}` : 'Unknown';
          infra.org = ipData.connection.org || ipData.connection.isp || 'Unknown';
          const orgLower = infra.org.toLowerCase();
          if (orgLower.includes('amazon') || orgLower.includes('aws')) infra.cloudProvider = 'AWS';
          else if (orgLower.includes('google')) infra.cloudProvider = 'Google Cloud (GCP)';
          else if (orgLower.includes('microsoft') || orgLower.includes('azure')) infra.cloudProvider = 'Microsoft Azure';
          else if (orgLower.includes('cloudflare')) infra.cloudProvider = 'Cloudflare Edge';
          else if (orgLower.includes('digitalocean')) infra.cloudProvider = 'DigitalOcean';
          else if (orgLower.includes('vercel')) infra.cloudProvider = 'Vercel Cloud';
          else if (orgLower.includes('render')) infra.cloudProvider = 'Render Cloud';
          else if (orgLower.includes('hostinger')) infra.cloudProvider = 'Hostinger Cloud';
          else infra.cloudProvider = infra.org;

          infra.evidence.push(`IP ${infra.ips[0]} mapped to ${infra.asn} (${infra.org})`);
          infra.confidence = 92;
        }
      }
    } catch {
      infra.evidence.push('ASN lookup timed out; relying on DNS & HTTP headers');
    }
  }

  const lowerHeaders = Object.fromEntries(
    Object.entries(headers).map(([k, v]) => [k.toLowerCase(), String(v).toLowerCase()])
  );

  if (lowerHeaders['cf-ray'] || lowerHeaders['server']?.includes('cloudflare')) {
    infra.cdnWaf.push({ name: 'Cloudflare CDN/WAF', confidence: 98, evidence: 'Header: cf-ray / server=cloudflare' });
  }
  if (lowerHeaders['x-amz-cf-id'] || lowerHeaders['via']?.includes('cloudfront')) {
    infra.cdnWaf.push({ name: 'AWS CloudFront', confidence: 96, evidence: 'Header: x-amz-cf-id / via=CloudFront' });
  }
  if (lowerHeaders['x-vercel-id'] || lowerHeaders['server']?.includes('vercel')) {
    infra.cdnWaf.push({ name: 'Vercel Edge Network', confidence: 97, evidence: 'Header: x-vercel-id' });
  }
  if (lowerHeaders['x-akamai-transformed'] || lowerHeaders['server']?.includes('akamaighost')) {
    infra.cdnWaf.push({ name: 'Akamai Edge/WAF', confidence: 95, evidence: 'Header: Akamai signature' });
  }
  if (lowerHeaders['x-served-by']?.includes('cache-') || lowerHeaders['via']?.includes('varnish')) {
    infra.cdnWaf.push({ name: 'Fastly / Varnish CDN', confidence: 88, evidence: 'Header: x-served-by / varnish' });
  }
  if (infra.cdnWaf.length === 0) {
    infra.cdnWaf.push({ name: 'None / Direct Origin', confidence: 75, evidence: 'No standard CDN/WAF signature headers detected' });
  }

  return infra;
}

// 2. ENTERPRISE ENVIRONMENT CLASSIFICATION (Prod, UAT, QA, Dev, Testing, Sandbox)
function classifyEnvironment(hostname, rootDomain = '') {
  const h = hostname.toLowerCase().trim();
  const cleanRoot = rootDomain.split(':')[0].toLowerCase().trim();

  if (h === cleanRoot || h === 'localhost' || h === '127.0.0.1') {
    return {
      environment: 'Production',
      isNonProdExposed: false,
      confidence: 95,
      evidence: `Primary domain '${hostname}' attributed as customer-facing Production`
    };
  }

  let subPart = h;
  if (cleanRoot && h.endsWith(`.${cleanRoot}`)) {
    subPart = h.slice(0, -(cleanRoot.length + 1));
  } else {
    subPart = h.split('.')[0];
  }
  const labels = subPart.split('.').filter(Boolean);

  const uatFalsePositives = /(situat|evaluat|graduat|equat|actuat|fluctuat|perpetuat|attenuat|accentuat|insinuat|statu)/i;
  const testFalsePositives = /(contest|latest|attest|protest|detest|greatest|fastest|smartest|intest|testament|testimonial)/i;
  const qaFalsePositives = /(visit|deposit|transit|website|universit|posit)/i;
  const devFalsePositives = /(device|deviat|devot|devil)/i;

  for (const label of labels) {
    if (
      /(^|-)(uat|preprod|pre-prod|stage|staging)\d*(-|$)/.test(label) ||
      (!uatFalsePositives.test(label) && /(uat\d*$|^uat|uat[a-z0-9]+)/.test(label))
    ) {
      return {
        environment: 'UAT',
        isNonProdExposed: true,
        confidence: 94,
        evidence: `Subdomain label '${label}' matches UAT/Staging non-production naming pattern`
      };
    }

    if (
      !qaFalsePositives.test(label) &&
      (/(^|-)(qa|quality|sit)\d*(-|$)/.test(label) || /(qa\d*$|sit\d*$)/.test(label))
    ) {
      return {
        environment: 'QA',
        isNonProdExposed: true,
        confidence: 92,
        evidence: `Subdomain label '${label}' matches QA/SIT non-production naming pattern`
      };
    }

    if (
      !devFalsePositives.test(label) &&
      (/(^|-)(dev|develop|devel|internal|intranet)\d*(-|$)/.test(label) || /(^dev[a-z0-9-]*|dev\d*$)/.test(label))
    ) {
      return {
        environment: 'Development',
        isNonProdExposed: true,
        confidence: 94,
        evidence: `Subdomain label '${label}' matches Development/Internal naming pattern`
      };
    }

    if (
      !testFalsePositives.test(label) &&
      (/(^|-)(test|testing|beta|demo)\d*(-|$)/.test(label) || /(^test[a-z0-9-]*|test\d*$)/.test(label))
    ) {
      return {
        environment: 'Testing',
        isNonProdExposed: true,
        confidence: 91,
        evidence: `Subdomain label '${label}' matches Testing/Beta/Demo naming pattern`
      };
    }

    if (/(sandbox|sbx|playground|(^|-)mock(-|$))/.test(label)) {
      return {
        environment: 'Sandbox',
        isNonProdExposed: true,
        confidence: 95,
        evidence: `Subdomain label '${label}' matches Sandbox/Playground environment pattern`
      };
    }
  }

  return {
    environment: 'Production',
    isNonProdExposed: false,
    confidence: 86,
    evidence: `Hostname '${hostname}' has no non-prod indicators; attributed as customer-facing Production`
  };
}

// 3. DYNAMIC ASSET ATTRIBUTION & SHADOW ASSET DETECTION
function attributeAssets(rootDomain, discoveredSubdomains = []) {
  const cleanRoot = rootDomain.split(':')[0].toLowerCase().trim();
  const cmdb = getCmdbBaseline(cleanRoot);
  const approved = new Set(cmdb.approvedHosts);

  const allHosts = Array.from(new Set([cleanRoot, ...discoveredSubdomains.map((s) => s.toLowerCase())]));

  if (cleanRoot === 'localhost') {
    ['api.mockbank.local', 'uat-loans.mockbank.local', 'legacy-dev.mockbank.local', 'sandbox-upi.mockbank.local'].forEach(
      (h) => {
        if (!allHosts.includes(h)) allHosts.push(h);
      }
    );
  }

  const assets = allHosts.map((host) => {
    const envInfo = classifyEnvironment(host, cleanRoot);
    const isKnown = approved.has(host) || host === cleanRoot || host === `www.${cleanRoot}`;

    let attributionStatus = 'KNOWN_INVENTORY';
    let evidenceText = `Verified against approved organisational CMDB baseline. ${envInfo.evidence}`;
    let confidence = 96;

    if (!isKnown) {
      if (envInfo.isNonProdExposed) {
        attributionStatus = 'SHADOW_ASSET';
        confidence = Math.min(envInfo.confidence, 93);
        evidenceText = `Exposed non-production asset (${envInfo.environment}) absent from approved CMDB baseline. ${envInfo.evidence}`;
      } else if (cmdb.hasBaseline) {
        attributionStatus = 'SHADOW_ASSET';
        confidence = 89;
        evidenceText = `Discovered passively on external surface, but absent from registered CMDB baseline (${cmdb.approvedHosts.length} approved assets). ${envInfo.evidence}`;
      } else {
        attributionStatus = 'UNATTRIBUTED';
        confidence = 82;
        evidenceText = `Discovered passively (no CMDB baseline uploaded for ${cleanRoot} yet — review & approve to baseline). ${envInfo.evidence}`;
      }
    }

    let criticality = 'MEDIUM';
    if (host === cleanRoot || /(api|pay|upi|netbanking|auth|adfs|sso|login|portal)/i.test(host)) {
      criticality = 'HIGH';
    } else if (envInfo.isNonProdExposed) {
      criticality = 'HIGH';
    }

    return {
      hostname: host,
      type: host === cleanRoot ? 'Root Domain' : /(api|graphql|soap)/i.test(host) ? 'API Endpoint Host' : 'Subdomain',
      environment: envInfo.environment,
      isNonProdExposed: envInfo.isNonProdExposed,
      attributionStatus,
      criticality,
      confidence,
      evidence: evidenceText
    };
  });

  const rank = (a) => {
    if (a.isNonProdExposed) return 0;
    if (a.attributionStatus === 'SHADOW_ASSET') return 1;
    if (a.hostname === cleanRoot) return 2;
    if (a.attributionStatus === 'KNOWN_INVENTORY') return 3;
    return 4;
  };
  assets.sort((a, b) => rank(a) - rank(b));

  return { assets, cmdb };
}

// Helper: Passively fetch top 5 first-party JS bundles referenced in HTML (for SPA API discovery)
const SKIP_VENDOR_SCRIPTS = /(jquery|bootstrap|gtag|googletagmanager|google-analytics|fbevents|hotjar|clarity|cloudflare|tailwind|vis-network|polyfill|recaptcha|cdn\.jsdelivr|unpkg\.com|cdnjs\.cloudflare)/i;
const STATIC_ASSET_EXT = /\.(js|mjs|css|map|png|jpe?g|gif|svg|ico|webp|woff2?|ttf|eot|pdf|mp4|mp3|json\.map)(\?.*)?$/i;
const NOISE_URL_HOSTS = /(w3\.org|schema\.org|googleapis\.com|gstatic\.com|googletagmanager\.com|google-analytics\.com|cdn\.jsdelivr\.net|unpkg\.com|cdnjs\.cloudflare\.com|facebook\.net|doubleclick\.net|apple\.com\/dtds|purl\.org|ogp\.me|reactjs\.org|github\.com|npmjs\.org)/i;

async function fetchFirstPartyJsBundles(targetUrl, html = '') {
  if (!targetUrl || !html) return [];
  let baseUrl;
  try {
    baseUrl = new URL(targetUrl);
  } catch {
    return [];
  }

  const rootParts = baseUrl.hostname.split('.');
  const rootSuffix = rootParts.length >= 2 ? rootParts.slice(-2).join('.') : baseUrl.hostname;

  const $ = cheerio.load(html);
  const candidates = [];
  const seenUrls = new Set();

  $('script[src]').each((_, el) => {
    const rawSrc = $(el).attr('src');
    if (!rawSrc || SKIP_VENDOR_SCRIPTS.test(rawSrc)) return;
    try {
      const resolved = new URL(rawSrc, baseUrl.href);
      const isSameSite =
        resolved.hostname === baseUrl.hostname ||
        resolved.hostname.endsWith(`.${rootSuffix}`) ||
        rawSrc.startsWith('/');
      if (!isSameSite) return;
      if (!seenUrls.has(resolved.href)) {
        seenUrls.add(resolved.href);
        candidates.push(resolved.href);
      }
    } catch {
      // Ignore malformed script src
    }
  });

  // Prioritize app/main/index/chunk bundles first, max 5 files
  candidates.sort((a, b) => {
    const aApp = /(main|app|index|bundle|chunk|runtime|api|config)/i.test(a) ? 0 : 1;
    const bApp = /(main|app|index|bundle|chunk|runtime|api|config)/i.test(b) ? 0 : 1;
    return aApp - bApp;
  });

  const selected = candidates.slice(0, 5);
  const fetched = await Promise.allSettled(
    selected.map(async (url) => {
      const res = await fetch(url, {
        headers: { 'User-Agent': 'Mozilla/5.0 (compatible; VajraTrace-Passive-Audit/1.0)' },
        signal: AbortSignal.timeout(4000)
      });
      if (!res.ok) return null;
      const text = await res.text();
      const shortName = new URL(url).pathname.split('/').pop() || 'bundle.js';
      return {
        url,
        name: shortName,
        content: text.slice(0, 400000) // Cap at 400KB per bundle for low RAM footprint
      };
    })
  );

  return fetched
    .filter((r) => r.status === 'fulfilled' && r.value && r.value.content)
    .map((r) => r.value);
}

function extractEndpointsFromSource(sourceText, sourceLabel, addApi) {
  if (!sourceText) return;

  // 1) Relative REST API paths (e.g., /api/v1/users, /v2/payments, /oauth/token, /rest/rates)
  const relRegex = /["'`]((?:\/[a-zA-Z0-9_-]{2,24})?\/(?:api|rest|v[1-9]\d*|oauth2?|services|gateway)\/[a-zA-Z0-9_./:-]{2,75})["'`]/g;
  let match;
  let count = 0;
  while ((match = relRegex.exec(sourceText)) !== null && count < 12) {
    const ep = match[1].trim();
    if (STATIC_ASSET_EXT.test(ep) || ep.includes('//') || ep.includes(' ') || ep.length < 6) continue;
    const versionMatch = ep.match(/\/(v\d+)\b/i);
    addApi({
      endpoint: ep,
      protocol: 'REST',
      version: versionMatch ? versionMatch[1].toUpperCase() : 'Unversioned',
      documentation: 'Undocumented',
      authMechanism: /(auth|login|token|oauth|user|account|pay|order|profile|admin)/i.test(ep)
        ? 'Bearer / Session (Inferred)'
        : 'Unknown / Publicly Callable',
      exposure: 'Client-Side Exposed',
      isShadowApi: true,
      confidence: sourceLabel.endsWith('.js') ? 88 : 84,
      evidence: `Extracted passively from ${sourceLabel}: ${ep}`
    });
    count++;
  }

  // 2) Full external/subdomain API URLs embedded in JS bundles (e.g., https://api.site.com/v1/...)
  const fullUrlRegex = /["'`](https?:\/\/[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}(?:\/[a-zA-Z0-9_./:-]{0,80}))["'`]/g;
  let urlCount = 0;
  while ((match = fullUrlRegex.exec(sourceText)) !== null && urlCount < 10) {
    const rawUrl = match[1].trim();
    if (STATIC_ASSET_EXT.test(rawUrl) || NOISE_URL_HOSTS.test(rawUrl)) continue;
    try {
      const parsed = new URL(rawUrl);
      const isApiHost = /(^|[.-])(api|apigw|gateway|graphql|backend|services)([.-]|$)/i.test(parsed.hostname);
      const isApiPath = /\/(api|v\d+|graphql|rest|oauth|rpc|webhook)\b/i.test(parsed.pathname);
      if (!isApiHost && !isApiPath) continue;

      const isGql = /graphql/i.test(parsed.pathname + parsed.hostname);
      const versionMatch = parsed.pathname.match(/\/(v\d+)\b/i);
      addApi({
        endpoint: `${parsed.origin}${parsed.pathname === '/' ? '' : parsed.pathname}`,
        protocol: isGql ? 'GraphQL' : 'REST',
        version: versionMatch ? versionMatch[1].toUpperCase() : isGql ? 'Schema-based' : 'Unversioned',
        documentation: 'Undocumented',
        authMechanism: /(auth|token|oauth|pay|account|user|admin)/i.test(rawUrl)
          ? 'Bearer / API Key (Inferred)'
          : 'Unknown / Verify Auth',
        exposure: 'Embedded in JS Bundle',
        isShadowApi: true,
        confidence: 90,
        evidence: `Live backend API URL discovered passively inside ${sourceLabel}`
      });
      urlCount++;
    } catch {
      // Ignore malformed URLs
    }
  }

  // 3) GraphQL endpoints
  const gqlRegex = /["'`]((?:https?:\/\/[a-zA-Z0-9.-]+)?\/[a-zA-Z0-9_/-]*graphql[a-zA-Z0-9_/-]*)["'`]/gi;
  while ((match = gqlRegex.exec(sourceText)) !== null) {
    const ep = match[1].trim();
    if (STATIC_ASSET_EXT.test(ep)) continue;
    addApi({
      endpoint: ep,
      protocol: 'GraphQL',
      version: 'Schema-based',
      documentation: 'Introspection Check Needed',
      authMechanism: 'Bearer Token (Inferred)',
      exposure: 'Publicly Referenced',
      isShadowApi: true,
      confidence: 86,
      evidence: `GraphQL endpoint reference detected inside ${sourceLabel}`
    });
    break;
  }

  // 4) SOAP / WSDL endpoints
  const soapRegex = /["'`]((?:https?:\/\/[a-zA-Z0-9.-]+)?\/[a-zA-Z0-9_/-]+\.(?:wsdl|asmx)(?:\?wsdl)?)["'`]/gi;
  while ((match = soapRegex.exec(sourceText)) !== null) {
    const ep = match[1].trim();
    addApi({
      endpoint: ep,
      protocol: 'SOAP',
      version: 'SOAP 1.1/1.2',
      documentation: 'WSDL Reference',
      authMechanism: 'WS-Security / Legacy',
      exposure: 'Legacy Exposure',
      isShadowApi: true,
      confidence: 84,
      evidence: `SOAP/WSDL endpoint pattern detected inside ${sourceLabel}`
    });
    break;
  }
}

// 4. PASSIVE API INVENTORY (HTML + JS Bundles + Passive API Subdomains + OpenAPI Docs)
async function discoverApiInventory(targetUrl, html = '', discoveredSubdomains = []) {
  const apis = [];
  const seen = new Set();
  const isLocalMock = targetUrl.includes('localhost') || targetUrl.includes('127.0.0.1');

  const addApi = (entry) => {
    const key = `${entry.protocol}:${entry.endpoint.toLowerCase()}`;
    if (!seen.has(key) && apis.length < 20) {
      seen.add(key);
      apis.push(entry);
    }
  };

  // A) Extract from homepage HTML
  extractEndpointsFromSource(html, 'HTML page source', addApi);

  // B) Deep Passive JS Bundle Extraction (for modern React / Angular / Vue / Next.js apps)
  if (html) {
    const bundles = await fetchFirstPartyJsBundles(targetUrl, html);
    bundles.forEach((b) => {
      extractEndpointsFromSource(b.content, `JS bundle '${b.name}'`, addApi);
    });
    console.log(`🧩 JS Bundle Analyzer [${targetUrl}]: scanned ${bundles.length} bundle(s) -> ${apis.length} API endpoint(s)`);
  }

  // C) Correlate API-Dedicated Subdomains discovered passively via CT/DNS
  if (!isLocalMock && Array.isArray(discoveredSubdomains)) {
    discoveredSubdomains.forEach((sub) => {
      const h = sub.toLowerCase();
      if (/(^|[.-])(api|apigw|gateway|graphql|soap|rest|ws)\d*([.-]|$)/i.test(h)) {
        const isGql = /graphql/i.test(h);
        const isSoap = /soap/i.test(h);
        addApi({
          endpoint: `https://${h}`,
          protocol: isGql ? 'GraphQL' : isSoap ? 'SOAP' : 'REST / API Gateway',
          version: 'Host-Level Discovery',
          documentation: 'Undocumented (Passive Host)',
          authMechanism: 'Verify Gateway Auth Policy',
          exposure: 'External API Host',
          isShadowApi: /(uat|dev|test|qa|stage|sandbox|legacy)/i.test(h),
          confidence: 86,
          evidence: `Passively discovered API-dedicated hostname '${h}' via multi-source CT/DNS intelligence`
        });
      }
    });
  }

  // D) Gentle passive check for standard public OpenAPI / Swagger docs
  const docPaths = ['/openapi.json', '/swagger.json', '/api-docs'];
  let baseOrigin = '';
  try {
    baseOrigin = new URL(targetUrl).origin;
  } catch {
    baseOrigin = '';
  }

  if (baseOrigin) {
    for (const docPath of docPaths) {
      try {
        const res = await fetch(`${baseOrigin}${docPath}`, {
          method: 'GET',
          signal: AbortSignal.timeout(2500)
        });
        const ctype = res.headers.get('content-type') || '';
        if (res.ok && ctype.includes('json')) {
          const spec = await res.json();
          if (spec.openapi || spec.swagger || spec.paths) {
            const pathCount = Object.keys(spec.paths || {}).length;
            // Spec mein likhe endpoints shadow nahi hain
            apis.forEach((a) => {
              if (spec.paths && spec.paths[a.endpoint]) {
                a.isShadowApi = false;
                a.documentation = 'Listed in OpenAPI spec';
                a.exposure = 'Documented API';
              }
            });
            addApi({
              endpoint: docPath,
              protocol: 'REST (OpenAPI Spec)',
              version: spec.info?.version || spec.openapi || 'v3',
              documentation: `Exposed (${pathCount} paths)`,
              authMechanism: spec.components?.securitySchemes ? 'Defined in Spec' : 'None Declared',
              exposure: 'Public Spec Exposed',
              isShadowApi: false,
              confidence: 98,
              evidence: `Live HTTP 200 JSON OpenAPI/Swagger document served at ${docPath}`
            });
          }
        }
      } catch {
        // Ignore timeout/non-existent doc endpoints
      }
    }
  }

  return apis;
}

// Master helper for Sprint 1
async function runDiscoveryIntel({ domain, targetUrl, headers, html, discoveredSubdomains }) {
  const [infrastructure, apiInventory] = await Promise.all([
    mapInfrastructure(domain, headers),
    discoverApiInventory(targetUrl, html, discoveredSubdomains)
  ]);

  const { assets: attributedAssets, cmdb } = attributeAssets(domain, discoveredSubdomains);
  const shadowAssets = attributedAssets.filter((a) => a.attributionStatus === 'SHADOW_ASSET');
  const exposedNonProd = attributedAssets.filter((a) => a.isNonProdExposed);

  return {
    infrastructure,
    attributedAssets,
    shadowAssets,
    exposedNonProd,
    cmdbBaseline: cmdb,
    apiInventory
  };
}

module.exports = {
  runDiscoveryIntel,
  mapInfrastructure,
  classifyEnvironment,
  attributeAssets,
  discoverApiInventory,
  getCmdbBaseline,
  setCmdbBaseline,
  approveAssetInCmdb
};