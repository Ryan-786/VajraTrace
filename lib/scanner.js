const tls = require('tls');
const cheerio = require('cheerio');
const dns = require('dns').promises;
const { runDiscoveryIntel } = require('./discoveryIntel');
const { runSupplyChainIntel } = require('./supplyChainIntel');
const { aiClassifyAssets } = require('./aiClassifier');
const { addCodeEvidence } = require('./cveEvidence');
const { addVendorIntel } = require('./vendorIntel');

// Subdomain cache: agar public APIs kabhi rate-limit hon toh purane verified results safe rahein
const subdomainCache = new Map();

const VALID_HOST_REGEX = /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/;
const PRIORITY_KEYWORDS = /(uat|dev|test|qa|stag|sandbox|beta|demo|internal|admin|api|graphql|auth|sso|vpn|portal|pay|bank|loan|legacy|old)/i;

// Jo hostname DNS mein exist hi nahi karta, wo historical hai
async function splitLiveHosts(hosts) {
  const live = [];
  const historical = [];
  await Promise.all(
    hosts.map(async (host) => {
      try {
        await dns.lookup(host);
        live.push(host);
      } catch (err) {
        (err.code === 'ENOTFOUND' ? historical : live).push(host);
      }
    })
  );
  return { live: live.sort(), historical: historical.sort() };
}

function isValidSubdomain(host, domain) {
  if (!host) return false;
  const clean = host.trim().toLowerCase().replace(/^\*\./, '').replace(/\.$/, '');
  return (
    clean !== domain &&
    clean.endsWith(`.${domain}`) &&
    clean.length <= 253 &&
    VALID_HOST_REGEX.test(clean)
  );
}

// Source 1: Certificate Transparency Logs (crt.sh)
async function queryCrtSh(domain) {
  const res = await fetch(`https://crt.sh/?q=%25.${encodeURIComponent(domain)}&output=json`, {
    signal: AbortSignal.timeout(7000)
  });
  if (!res.ok) return [];
  const data = await res.json();
  const subs = new Set();
  (data || []).forEach((entry) => {
    if (entry.name_value) {
      entry.name_value.split('\n').forEach((name) => {
        if (isValidSubdomain(name, domain)) {
          subs.add(name.trim().toLowerCase().replace(/^\*\./, ''));
        }
      });
    }
  });
  return Array.from(subs);
}

// Source 2: HackerTarget Passive HostSearch
async function queryHackerTarget(domain) {
  const res = await fetch(`https://api.hackertarget.com/hostsearch/?q=${encodeURIComponent(domain)}`, {
    signal: AbortSignal.timeout(5500)
  });
  if (!res.ok) return [];
  const text = await res.text();
  if (/error|api count exceeded/i.test(text)) return [];
  const subs = new Set();
  text.split('\n').forEach((line) => {
    const host = line.split(',')[0]?.trim().toLowerCase();
    if (isValidSubdomain(host, domain)) subs.add(host);
  });
  return Array.from(subs);
}

// Source 3: Wayback Machine CDX (Catches historical & forgotten shadow subdomains)
async function queryWaybackCdx(domain) {
  const url = `https://web.archive.org/cdx/search/cdx?url=*.${encodeURIComponent(domain)}/*&output=json&fl=original&collapse=urlkey&limit=150`;
  const res = await fetch(url, { signal: AbortSignal.timeout(6500) });
  if (!res.ok) return [];
  const rows = await res.json();
  const subs = new Set();
  (rows || []).slice(1).forEach((row) => {
    const rawUrl = row?.[0];
    if (!rawUrl) return;
    try {
      const parsed = new URL(rawUrl.startsWith('http') ? rawUrl : `http://${rawUrl}`);
      const host = parsed.hostname.toLowerCase();
      if (isValidSubdomain(host, domain)) subs.add(host);
    } catch {}
  });
  return Array.from(subs);
}

// Source 4: AlienVault OTX Passive DNS
async function queryAlienVaultOtx(domain) {
  const res = await fetch(
    `https://otx.alienvault.com/api/v1/indicators/domain/${encodeURIComponent(domain)}/passive_dns`,
    {
      headers: { 'User-Agent': 'VajraTrace-Passive-EASM/1.0' },
      signal: AbortSignal.timeout(5500)
    }
  );
  if (!res.ok) return [];
  const data = await res.json();
  const subs = new Set();
  (data.passive_dns || []).forEach((rec) => {
    const host = rec.hostname?.toLowerCase();
    if (isValidSubdomain(host, domain)) subs.add(host);
  });
  return Array.from(subs);
}

// 1. Multi-Source Passive Subdomain Aggregator + Smart Prioritisation + Cache
async function fetchSubdomains(domain) {
  if (domain === 'localhost') {
    return {
      subdomains: ['netbanking.mockbank.local', 'api.mockbank.local', 'uat-loans.mockbank.local'],
      sources: { sandboxBaseline: 3 }
    };
  }

  const results = await Promise.allSettled([
    queryCrtSh(domain),
    queryHackerTarget(domain),
    queryWaybackCdx(domain),
    queryAlienVaultOtx(domain)
  ]);

  const sourceNames = ['crt.sh', 'HackerTarget', 'WaybackCDX', 'AlienVaultOTX'];
  const sourceCounts = {};
  const merged = new Set();

  results.forEach((res, idx) => {
    const name = sourceNames[idx];
    if (res.status === 'fulfilled' && Array.isArray(res.value)) {
      sourceCounts[name] = res.value.length;
      res.value.forEach((sub) => merged.add(sub));
    } else {
      sourceCounts[name] = 'timeout/unavailable';
    }
  });

  // Prioritize shadow/non-prod/high-value subdomains before capping at 25
  const prioritized = Array.from(merged).sort((a, b) => {
    const aPrio = PRIORITY_KEYWORDS.test(a) ? 0 : 1;
    const bPrio = PRIORITY_KEYWORDS.test(b) ? 0 : 1;
    if (aPrio !== bPrio) return aPrio - bPrio;
    return a.localeCompare(b);
  });

  const finalList = prioritized.slice(0, 25);

  console.log(
    `🌐 Passive Discovery [${domain}]: crt.sh(${sourceCounts['crt.sh']}) | HackerTarget(${sourceCounts.HackerTarget}) | Wayback(${sourceCounts.WaybackCDX}) | OTX(${sourceCounts.AlienVaultOTX}) -> ${finalList.length} unique`
  );

  if (finalList.length > 0) {
    subdomainCache.set(domain, { subdomains: finalList, sources: sourceCounts });
    return { subdomains: finalList, sources: sourceCounts };
  }

  return subdomainCache.get(domain) || { subdomains: [], sources: sourceCounts };
}

// 2. Passive TLS Certificate Check
function checkTlsCert(domain) {
  if (domain === 'localhost') {
    return Promise.resolve({
      valid: true,
      protocol: 'TLSv1.3 (Sandbox)',
      issuer: 'VajraTrace Local CA',
      daysRemaining: 90
    });
  }
  return new Promise((resolve) => {
    const socket = tls.connect(
      { host: domain, port: 443, servername: domain, rejectUnauthorized: false, timeout: 4000 },
      () => {
        const cert = socket.getPeerCertificate();
        const protocol = socket.getProtocol();
        socket.end();
        if (!cert || !cert.valid_to) {
          return resolve({ valid: false, protocol: protocol || 'Unknown', daysRemaining: 0 });
        }
        const expiry = new Date(cert.valid_to);
        const daysRemaining = Math.floor((expiry - Date.now()) / (1000 * 60 * 60 * 24));
        resolve({
          valid: daysRemaining > 0,
          protocol,
          issuer: cert.issuer?.O || 'Unknown CA',
          validTo: cert.valid_to,
          daysRemaining
        });
      }
    );
    socket.on('error', () => resolve({ valid: false, protocol: 'Unreachable', daysRemaining: 0 }));
    socket.on('timeout', () => {
      socket.destroy();
      resolve({ valid: false, protocol: 'Timeout', daysRemaining: 0 });
    });
  });
}

// 3. Query OSV.dev Public API for Real CVEs in Detected 3rd-Party Libraries
async function checkLibraryCves(libName, version) {
  try {
    const res = await fetch('https://api.osv.dev/v1/query', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        version,
        package: { name: libName, ecosystem: 'npm' }
      }),
      signal: AbortSignal.timeout(4000)
    });
    if (!res.ok) return [];
    const data = await res.json();
    if (!data.vulns) return [];
    return data.vulns.slice(0, 3).map((v) => ({
      id: v.aliases?.find((a) => a.startsWith('CVE-')) || v.id,
      aliases: v.aliases || [],
      summary: v.summary || 'Known security vulnerability in library version'
    }));
  } catch {
    return [];
  }
}

// 4. Passive HTTP Headers, HTML & 3rd-Party Script/Iframe Supply Chain Extractor
async function inspectHttpAndSupplyChain(domain) {
  const port = process.env.PORT || 3000;
  const targetUrl = domain === 'localhost' ? `http://127.0.0.1:${port}/mock-bank` : `https://${domain}`;
  const securityHeaders = {
    'strict-transport-security': 'MISSING',
    'content-security-policy': 'MISSING',
    'x-frame-options': 'MISSING',
    'x-content-type-options': 'MISSING'
  };
  const rawHeaders = {};
  const thirdPartyScripts = [];
  const iframes = [];
  let html = '';

  try {
    const res = await fetch(targetUrl, {
      headers: { 'User-Agent': 'Mozilla/5.0 (compatible; VajraTrace-Passive-Audit/1.0)' },
      signal: AbortSignal.timeout(6000)
    });

    res.headers.forEach((value, key) => {
      rawHeaders[key.toLowerCase()] = value;
    });

    Object.keys(securityHeaders).forEach((h) => {
      if (rawHeaders[h]) securityHeaders[h] = 'PRESENT';
    });

    html = await res.text();
    const $ = cheerio.load(html);

    // Extract external <script src="...">
    const scriptPromises = [];
    $('script[src]').each((_, el) => {
      const src = $(el).attr('src');
      if (src && (src.startsWith('http') || src.startsWith('//'))) {
        const match = src.match(/([a-zA-Z0-9_-]+)[-.@](\d+\.\d+\.\d+)/);
        const libName = match ? match[1].toLowerCase() : null;
        const version = match ? match[2] : null;

        scriptPromises.push(
          (async () => {
            const cves = libName && version ? await checkLibraryCves(libName, version) : [];
            thirdPartyScripts.push({
              url: src,
              library: libName || 'External Script',
              version: version || 'Unknown',
              cves
            });
          })()
        );
      }
    });

    // Extract external <iframe src="...">
    $('iframe[src]').each((_, el) => {
      const src = $(el).attr('src');
      if (src) iframes.push(src);
    });

    await Promise.all(scriptPromises);
  } catch (err) {
    if (Object.keys(rawHeaders).length === 0) {
      Object.keys(securityHeaders).forEach((h) => (securityHeaders[h] = 'UNKNOWN'));
    }
    return { error: err.message, targetUrl, securityHeaders, rawHeaders, html, thirdPartyScripts, iframes };
  }

  return { targetUrl, securityHeaders, rawHeaders, html, thirdPartyScripts, iframes };
}

// 5. Upgraded Attack Surface & Supply-Chain Graph (Org -> Assets -> APIs -> Vendors -> CVEs)
function buildAttackSurfaceGraph(domain, discovery, supplyChain) {
  const nodes = [
    {
      id: 'root',
      label: domain,
      group: 'root',
      title: `Primary Domain | Cloud: ${discovery.infrastructure.cloudProvider} (${discovery.infrastructure.asn})`
    }
  ];
  const edges = [];

  // Assets (Known, Shadow, Unattributed, and Exposed Non-Prod)
  (discovery.attributedAssets || [])
    .filter((a) => a.hostname !== domain)
    .slice(0, 10)
    .forEach((asset, idx) => {
      const id = `asset_${idx}`;
      const tag = asset.attributionStatus === 'SHADOW_ASSET' ? ' [SHADOW]' : '';
      const group = asset.isNonProdExposed || asset.attributionStatus === 'SHADOW_ASSET'
        ? 'vulnerable_vendor'
        : 'subdomain';

      nodes.push({
        id,
        label: `${asset.hostname}${tag}`,
        group,
        title: `Env: ${asset.environment} | Status: ${asset.attributionStatus} | Confidence: ${asset.confidence}% | ${asset.evidence}`
      });
      edges.push({ from: 'root', to: id, label: asset.environment });
    });

  // API Endpoints
  (discovery.apiInventory || []).slice(0, 5).forEach((api, idx) => {
    const id = `api_${idx}`;
    nodes.push({
      id,
      label: `${api.protocol}: ${api.endpoint.slice(0, 22)}`,
      group: api.isShadowApi ? 'vulnerable_vendor' : 'subdomain',
      title: `Auth: ${api.authMechanism} | Docs: ${api.documentation} | Confidence: ${api.confidence}%`
    });
    edges.push({ from: 'root', to: id, label: api.isShadowApi ? 'Shadow API' : 'API' });
  });

  // Third-Party Ecosystem Vendors (Only truly vulnerable/critical ones turn orange)
  (supplyChain.thirdParties || []).slice(0, 8).forEach((vendor, idx) => {
    const id = `vendor_${idx}`;
    const isVulnerable = vendor.hasVulnerability === true || vendor.riskLevel === 'CRITICAL';
    nodes.push({
      id,
      label: vendor.name,
      group: isVulnerable ? 'vulnerable_vendor' : 'vendor',
      title: `${vendor.category} | Risk: ${vendor.riskLevel} | Confidence: ${vendor.confidence}% | ${vendor.evidence}`
    });
    edges.push({ from: 'root', to: id, label: vendor.category });
  });

  // Enriched CVEs linked to their vulnerable vendor/library
  (supplyChain.enrichedCves || []).slice(0, 8).forEach((cve, idx) => {
    const cveNodeId = `cve_${idx}`;
    const epssText = cve.epss !== null ? ` | EPSS: ${cve.epss}%` : '';
    const kevText = cve.cisaKev ? ' | CISA KEV!' : '';
    nodes.push({
      id: cveNodeId,
      label: cve.id,
      group: 'cve',
      title: `${cve.library} v${cve.version} | CVSS ${cve.cvss ?? 'N/A'}${epssText}${kevText} | ${cve.summary}`
    });

    const matchingVendorIdx = (supplyChain.thirdParties || []).findIndex((v) =>
      v.name.toLowerCase().includes((cve.library || '').toLowerCase())
    );
    const parentId = matchingVendorIdx >= 0 ? `vendor_${matchingVendorIdx}` : 'root';
    edges.push({ from: parentId, to: cveNodeId, label: cve.exploitability });
  });

  return { nodes, edges };
}

// Master Passive Scan Function (Multi-Source Sprint 1 + Sprint 2 Unified)
async function runPassiveScan(domain) {
  const [subDiscovery, tlsInfo, httpSupply] = await Promise.all([
    fetchSubdomains(domain),
    checkTlsCert(domain),
    inspectHttpAndSupplyChain(domain)
  ]);

  const found = subDiscovery.subdomains || [];
  const { live: subdomains, historical } =
    domain === 'localhost' ? { live: found, historical: [] } : await splitLiveHosts(found);
  if (historical.length) console.log(`🕰️ ${historical.length} historical (non-resolving) subdomain(s) skipped`);

  // Sprint 1: Infra, DNS, Shadow Assets, Environment Classification, API Inventory
  const discovery = await runDiscoveryIntel({
    domain,
    targetUrl: httpSupply.targetUrl,
    headers: httpSupply.rawHeaders,
    html: httpSupply.html,
    discoveredSubdomains: subdomains
  });

  // AI layer: signals ke basis par environment + ownership (updates discovery in place)
  await aiClassifyAssets(discovery);

  // Sprint 2: Tech Stack, CVSS/EPSS/KEV CVEs, Third-Party Ecosystem & Attack Paths
  const supplyChain = await runSupplyChainIntel({
    domain,
    headers: httpSupply.rawHeaders,
    html: httpSupply.html,
    infrastructure: discovery.infrastructure,
    thirdPartyScripts: httpSupply.thirdPartyScripts
  });

  // AI layer: kya vulnerable function site ke apne code mein use hota hai?
  await addCodeEvidence(supplyChain.enrichedCves, { targetUrl: httpSupply.targetUrl, html: httpSupply.html });

  // AI layer: unknown third-party vendors + Subresource Integrity check
  await addVendorIntel(supplyChain, {
    domain,
    targetUrl: httpSupply.targetUrl,
    html: httpSupply.html,
    thirdPartyScripts: httpSupply.thirdPartyScripts
  });

  const graph = buildAttackSurfaceGraph(domain, discovery, supplyChain);

  return {
    scannedAt: new Date().toISOString(),
    domain,
    discoverySources: subDiscovery.sources,
    historicalSubdomains: historical,
    subdomains: discovery.attributedAssets.filter((a) => a.hostname !== domain).map((a) => a.hostname),
    dns: discovery.infrastructure.records,
    tls: tlsInfo,
    securityHeaders: httpSupply.securityHeaders,
    thirdPartyScripts: httpSupply.thirdPartyScripts,
    iframes: httpSupply.iframes,
    graph,
    infrastructure: discovery.infrastructure,
    attributedAssets: discovery.attributedAssets,
    shadowAssets: discovery.shadowAssets,
    exposedNonProd: discovery.exposedNonProd,
    cmdbBaseline: discovery.cmdbBaseline,
    apiInventory: discovery.apiInventory,
    technologies: supplyChain.technologies,
    enrichedCves: supplyChain.enrichedCves,
    thirdParties: supplyChain.thirdParties,
    scriptsWithoutSri: supplyChain.scriptsWithoutSri || [],
    attackPaths: supplyChain.attackPaths
  };
}

module.exports = { runPassiveScan };