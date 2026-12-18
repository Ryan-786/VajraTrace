let currentScanData = null;
let networkInstance = null;
let currentAssetFilter = 'all';

function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function confidencePill(score) {
  const val = Number(score) || 85;
  const cls =
    val >= 90
      ? 'bg-emerald-50 text-emerald-800 border-emerald-200'
      : val >= 75
        ? 'bg-blue-50 text-blue-800 border-blue-200'
        : 'bg-amber-50 text-amber-800 border-amber-200';
  return `<span class="px-2 py-0.5 rounded border text-[11px] font-semibold ${cls}">${val}%</span>`;
}

function switchTab(tabId) {
  document.querySelectorAll('.tab-panel').forEach((panel) => panel.classList.add('hidden'));
  document.getElementById(tabId)?.classList.remove('hidden');

  document.querySelectorAll('.tab-btn').forEach((btn) => {
    btn.classList.toggle('active', btn.dataset.tab === tabId);
  });

  if (tabId === 'tab-overview' && networkInstance) {
    setTimeout(() => networkInstance.fit({ animation: false }), 60);
  }
}

function showBanner(type, message) {
  const banner = document.getElementById('alertBanner');
  banner.classList.remove(
    'hidden',
    'bg-red-50', 'text-red-800', 'border-red-300',
    'bg-emerald-50', 'text-emerald-800', 'border-emerald-300',
    'bg-amber-50', 'text-amber-800', 'border-amber-300'
  );
  banner.classList.add('border');

  if (type === 'error') banner.classList.add('bg-red-50', 'text-red-800', 'border-red-300');
  else if (type === 'warning') banner.classList.add('bg-amber-50', 'text-amber-800', 'border-amber-300');
  else banner.classList.add('bg-emerald-50', 'text-emerald-800', 'border-emerald-300');
  banner.textContent = message;
}

function quickScan(domain) {
  document.getElementById('domainInput').value = domain;
  runScan();
}

async function runScan() {
  const domain = document.getElementById('domainInput').value.trim();
  if (!domain) return;

  const scanBtn = document.getElementById('scanBtn');
  scanBtn.disabled = true;
  scanBtn.textContent = 'Scanning Passively...';

  try {
    const res = await fetch(`/api/scan?domain=${encodeURIComponent(domain)}`);
    const data = await res.json();

    await loadAuditLogs();

    if (res.status === 403 || data.status === 'BLOCKED') {
      showBanner('error', `🛡️ SAFE SCOPE GATE ENFORCED: ${data.message}`);
      return;
    }

    if (!res.ok) {
      showBanner('error', data.message || 'Scan failed');
      return;
    }

    currentScanData = data;
    showBanner(
      'success',
      `✓ Passive EASM scan completed for ${data.domain} at ${new Date(data.scannedAt).toLocaleTimeString()} (low-intrusion passive scan).`
    );
    renderDashboard(data);
  } catch (err) {
    showBanner('error', `Network Error: ${err.message}`);
  } finally {
    scanBtn.disabled = false;
    scanBtn.textContent = 'Run Passive Scan';
  }
}

function renderDashboard(data) {
  const assets = data.attributedAssets || [];
  const shadowAssets = data.shadowAssets || [];
  const exposedNonProd = data.exposedNonProd || [];
  const apis = data.apiInventory || [];
  const shadowApis = apis.filter((a) => a.isShadowApi);
  const techs = data.technologies || [];
  const cves = data.enrichedCves || [];
  const vendors = data.thirdParties || [];
  const paths = data.attackPaths || [];

  // 1. Executive KPI Cards
  const { score, severity, confidence } = data.risk.stage1;
  document.getElementById('metricScore').textContent = `${score}/100`;
  document.getElementById('metricConfidence').textContent = `Avg Evidence Confidence: ${confidence || 92}%`;

  const sevEl = document.getElementById('metricSeverity');
  sevEl.textContent = severity;
  sevEl.className = 'px-2.5 py-0.5 text-xs font-bold rounded-full ';
  if (severity === 'CRITICAL') sevEl.classList.add('bg-red-100', 'text-red-800');
  else if (severity === 'MEDIUM') sevEl.classList.add('bg-amber-100', 'text-amber-800');
  else sevEl.classList.add('bg-emerald-100', 'text-emerald-800');

  document.getElementById('metricAssets').textContent = assets.length;
  const shadowBadge = document.getElementById('metricShadowBadge');
  shadowBadge.textContent = `${shadowAssets.length} Shadow`;
  shadowBadge.className =
    shadowAssets.length > 0
      ? 'text-xs font-bold text-amber-800 bg-amber-100 px-2 py-0.5 rounded'
      : 'text-xs font-bold text-emerald-700 bg-emerald-50 px-2 py-0.5 rounded';
  document.getElementById('metricNonProdSub').textContent =
    exposedNonProd.length > 0
      ? `⚠ ${exposedNonProd.length} exposed non-prod (UAT/Dev)`
      : 'All discovered assets in Production';

  document.getElementById('metricApis').textContent = apis.length;
  document.getElementById('metricShadowApis').textContent = `${shadowApis.length} Shadow`;

  document.getElementById('metricVendors').textContent = `${vendors.length} Vendor(s)`;
  const cveBadge = document.getElementById('metricCves');
  cveBadge.textContent = `${cves.length} CVE(s)`;
  cveBadge.className =
    cves.length > 0
      ? 'text-xs font-bold text-red-700 bg-red-100 px-2 py-0.5 rounded'
      : 'text-xs font-bold text-emerald-700 bg-emerald-50 px-2 py-0.5 rounded';
  document.getElementById('metricPathsSub').textContent = `${paths.length} supply-chain path(s) traced`;

  // Tab Counter Badges
  document.getElementById('badge-assets').textContent = assets.length;
  document.getElementById('badge-apis').textContent = apis.length;
  document.getElementById('badge-tech').textContent = techs.length;
  document.getElementById('badge-cves').textContent = cves.length;
  document.getElementById('badge-vendors').textContent = vendors.length;

  // Drift KPI
  const drift = data.drift || {};
  const driftEl = document.getElementById('metricDrift');
  if (!drift.hasPreviousScan) {
    driftEl.textContent = 'BASELINE SET';
    driftEl.className = 'text-xl font-extrabold text-blue-700';
    document.getElementById('metricDriftSub').textContent = 'First snapshot stored for diffing';
  } else if (drift.driftDetected) {
    driftEl.textContent = 'DRIFT ALERT!';
    driftEl.className = 'text-xl font-extrabold text-red-600';
    document.getElementById('metricDriftSub').textContent = 'Changes detected since last scan';
  } else {
    driftEl.textContent = 'NO DRIFT';
    driftEl.className = 'text-xl font-extrabold text-emerald-700';
    document.getElementById('metricDriftSub').textContent = 'Matches previous approved baseline';
  }

  // 2. Render Overview Panels
  renderGraph(data.graph);
  renderDriftAndHeaders(data);
  renderRiskAndAi(data);
  renderPriorities(data.priorities || []);

  // 3. Render Sprint 1 + Sprint 2 Inventory Tabs + CMDB State
  syncCmdbPanel(data);
  renderAssetsTable(assets);
  renderApisTable(apis);
  renderInfraAndTech(data.infrastructure, techs);
  renderCvesTable(cves);
  renderVendorsAndPaths(vendors, paths);
}

function renderDriftAndHeaders(data) {
  const drift = data.drift || {};
  const driftPanel = document.getElementById('driftPanel');
  if (!drift.hasPreviousScan) {
    driftPanel.innerHTML = `<p class="text-slate-600">Baseline snapshot recorded. Modify sandbox or re-scan later to detect configuration &amp; supply chain drift.</p>`;
  } else if (!drift.driftDetected) {
    driftPanel.innerHTML = `<p class="text-emerald-700 font-semibold">✓ Zero unauthorized changes detected compared to snapshot at ${new Date(drift.previousScannedAt).toLocaleTimeString()}.</p>`;
  } else {
    let html = `<p class="text-red-700 font-bold">⚠ Active Drift Detected vs ${new Date(drift.previousScannedAt).toLocaleTimeString()}:</p><ul class="list-disc list-inside space-y-1 text-slate-800">`;
    (drift.addedScripts || []).forEach((s) => {
      html += `<li><span class="font-semibold text-orange-700">+ New 3rd-Party Script:</span> ${escapeHtml(s.library)} v${escapeHtml(s.version)} (${s.cves?.length || 0} CVEs)</li>`;
    });
    (drift.headerDegradations || []).forEach((h) => {
      html += `<li><span class="font-semibold text-red-700">Header Removed:</span> ${escapeHtml(h)}</li>`;
    });
    (drift.newSubdomains || []).forEach((sub) => {
      html += `<li><span class="font-semibold text-blue-700">+ New Subdomain:</span> ${escapeHtml(sub)}</li>`;
    });
    html += `</ul>`;
    driftPanel.innerHTML = html;
  }

  document.getElementById('tlsInfo').innerHTML = `<strong>TLS:</strong> ${data.tls?.valid ? 'Valid' : 'Invalid'} • ${escapeHtml(data.tls?.protocol)} (${data.tls?.daysRemaining ?? 0} days left)`;

  const emailSec = data.infrastructure?.emailSecurity;
  const rows = Object.entries(data.securityHeaders || {}).map(([key, val]) => {
    const badge =
      val === 'PRESENT'
        ? '<span class="px-2 py-0.5 rounded bg-emerald-50 text-emerald-700 font-semibold">PRESENT</span>'
        : '<span class="px-2 py-0.5 rounded bg-red-50 text-red-700 font-semibold">MISSING</span>';
    return `<div class="flex items-center justify-between py-1 border-b border-slate-100"><span class="font-mono text-[11px]">${escapeHtml(key)}</span>${val === 'UNKNOWN' ? '<span class="px-2 py-0.5 rounded bg-amber-50 text-amber-800 font-semibold">UNKNOWN</span>' : badge}</div>`;
  });

  if (emailSec) {
    rows.push(
      `<div class="flex items-center justify-between py-1 border-b border-slate-100"><span class="font-mono text-[11px]">dns-spf (anti-spoofing)</span>${emailSec.spf ? '<span class="px-2 py-0.5 rounded bg-emerald-50 text-emerald-700 font-semibold">ENFORCED</span>' : '<span class="px-2 py-0.5 rounded bg-red-50 text-red-700 font-semibold">MISSING</span>'}</div>`,
      `<div class="flex items-center justify-between py-1"><span class="font-mono text-[11px]">dns-dmarc (anti-phishing)</span>${emailSec.dmarc ? '<span class="px-2 py-0.5 rounded bg-emerald-50 text-emerald-700 font-semibold">ENFORCED</span>' : '<span class="px-2 py-0.5 rounded bg-red-50 text-red-700 font-semibold">MISSING</span>'}</div>`
    );
  }
  document.getElementById('headersList').innerHTML = rows.join('');
}

function renderRiskAndAi(data) {
  const { breakdown } = data.risk.stage1;
  const breakdownList = document.getElementById('riskBreakdownList');
  breakdownList.innerHTML =
    breakdown.length === 0
      ? '<li class="text-emerald-700">No risk deductions triggered (0/100).</li>'
      : breakdown
          .map(
            (b) => `
            <li class="flex items-start justify-between gap-2 bg-slate-50 px-3 py-2 rounded border border-slate-200">
              <div class="flex items-start gap-2">
                <span class="font-bold text-red-600 whitespace-nowrap">${escapeHtml(b.points)}</span>
                <div>
                  <span class="font-medium text-slate-800">${escapeHtml(b.reason)}</span>
                  ${b.evidence ? `<p class="text-[10px] text-slate-500 mt-0.5">${escapeHtml(b.evidence)}</p>` : ''}
                </div>
              </div>
              ${b.confidence ? confidencePill(b.confidence) : ''}
            </li>`
          )
          .join('');

  const stage2 = data.risk.stage2;
  document.getElementById('aiSourceBadge').textContent = stage2.source;
  document.getElementById('aiImpactText').textContent = stage2.bankingImpact;

  const attrEl = document.getElementById('aiAttributionText');
  if (stage2.aiAttributionNote) {
    attrEl.textContent = `AI Asset & Supply-Chain Correlation: ${stage2.aiAttributionNote}`;
    attrEl.classList.remove('hidden');
  } else {
    attrEl.classList.add('hidden');
  }

  document.getElementById('aiRemediationList').innerHTML = (stage2.remediationSteps || [])
    .map((step) => `<li>${escapeHtml(step)}</li>`)
    .join('');
}

function filterAssets(mode) {
  currentAssetFilter = mode;
  document.getElementById('filterAllAssets').className =
    mode === 'all'
      ? 'px-3 py-1.5 text-xs font-semibold rounded-md au-purple text-white'
      : 'px-3 py-1.5 text-xs font-semibold rounded-md bg-slate-100 text-slate-700 border border-slate-200';
  document.getElementById('filterShadowAssets').className =
    mode === 'shadow'
      ? 'px-3 py-1.5 text-xs font-semibold rounded-md au-orange text-white'
      : 'px-3 py-1.5 text-xs font-semibold rounded-md bg-amber-50 text-amber-800 border border-amber-300';

  if (currentScanData) renderAssetsTable(currentScanData.attributedAssets || []);
}

// Dynamic CMDB Baseline Controls
function syncCmdbPanel(data) {
  const cmdb = data.cmdbBaseline || { domain: data.domain, hasBaseline: false, approvedHosts: [data.domain] };
  const badge = document.getElementById('cmdbStatusBadge');
  if (badge) {
    if (cmdb.hasBaseline) {
      badge.textContent = `CMDB Active (${cmdb.approvedHosts.length} approved)`;
      badge.className = 'px-2 py-0.5 rounded text-[10px] font-bold bg-emerald-50 text-emerald-800 border border-emerald-200';
    } else {
      badge.textContent = 'No CMDB Uploaded (Discovery Mode)';
      badge.className = 'px-2 py-0.5 rounded text-[10px] font-bold bg-blue-50 text-blue-800 border border-blue-200';
    }
  }
  const label = document.getElementById('cmdbDomainLabel');
  if (label) label.textContent = cmdb.domain;
  const textarea = document.getElementById('cmdbHostsInput');
  if (textarea) textarea.value = (cmdb.approvedHosts || []).join('\n');
}

function toggleCmdbPanel() {
  document.getElementById('cmdbDrawer')?.classList.toggle('hidden');
}

async function saveCmdbBaseline() {
  if (!currentScanData) return;
  const hostsText = document.getElementById('cmdbHostsInput')?.value || '';
  const hosts = hostsText.split(/[\n,]+/).map((h) => h.trim()).filter(Boolean);

  const res = await fetch('/api/cmdb', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ domain: currentScanData.domain, hosts })
  });
  if (res.ok) {
    document.getElementById('cmdbDrawer')?.classList.add('hidden');
    showBanner('success', `✓ CMDB baseline updated for ${currentScanData.domain} (${hosts.length} approved assets). Re-scanning...`);
    await runScan();
  }
}

async function approveAssetToCmdb(hostname) {
  if (!currentScanData) return;
  const res = await fetch('/api/cmdb/approve', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ domain: currentScanData.domain, hostname })
  });
  if (res.ok) {
    showBanner('success', `✓ Approved '${hostname}' into ${currentScanData.domain} CMDB baseline. Recalculating posture...`);
    await runScan();
  }
}

function renderAssetsTable(assets) {
  const tbody = document.getElementById('assetsTableBody');
  const filtered =
    currentAssetFilter === 'shadow'
      ? assets.filter((a) => a.attributionStatus === 'SHADOW_ASSET' || a.isNonProdExposed)
      : assets;

  if (filtered.length === 0) {
    tbody.innerHTML = `<tr><td colspan="7" class="py-6 px-4 text-center text-slate-500">No matching assets in this view. All discovered assets are within the approved Production baseline.</td></tr>`;
    return;
  }

  tbody.innerHTML = filtered
    .map((a) => {
      const envBadge = a.isNonProdExposed
        ? `<span class="px-2 py-0.5 rounded bg-red-100 text-red-800 font-bold">${escapeHtml(a.environment)} (EXPOSED)</span>`
        : `<span class="px-2 py-0.5 rounded bg-emerald-50 text-emerald-700 font-semibold">${escapeHtml(a.environment)}</span>`;

      let attrBadge = `<span class="px-2 py-0.5 rounded bg-slate-100 text-slate-700 font-semibold">KNOWN CMDB</span>`;
      if (a.attributionStatus === 'SHADOW_ASSET') {
        attrBadge = `<span class="px-2 py-0.5 rounded bg-amber-100 text-amber-900 font-bold">SHADOW ASSET</span>`;
      } else if (a.attributionStatus === 'UNATTRIBUTED') {
        attrBadge = `<span class="px-2 py-0.5 rounded bg-blue-50 text-blue-800 font-semibold border border-blue-200">PENDING CMDB</span>`;
      }

      const critBadge =
        a.criticality === 'HIGH'
          ? `<span class="text-red-700 font-bold">HIGH</span>`
          : `<span class="text-slate-600 font-semibold">${escapeHtml(a.criticality)}</span>`;

      const actionCell =
        a.attributionStatus === 'KNOWN_INVENTORY'
          ? `<span class="text-[11px] text-emerald-700 font-semibold">✓ Verified</span>`
          : `<button onclick="approveAssetToCmdb('${escapeHtml(a.hostname)}')" class="px-2 py-1 rounded bg-purple-50 hover:bg-purple-100 text-purple-900 border border-purple-200 text-[11px] font-semibold whitespace-nowrap">+ Approve to CMDB</button>`;

      return `<tr class="${a.isNonProdExposed ? 'bg-red-50/30' : ''}">
        <td class="py-2.5 px-3 font-mono font-semibold text-slate-800">${escapeHtml(a.hostname)}<div class="text-[10px] font-sans font-normal text-slate-400">${escapeHtml(a.type)}</div></td>
        <td class="py-2.5 px-3">${envBadge}</td>
        <td class="py-2.5 px-3">${attrBadge}</td>
        <td class="py-2.5 px-3">${critBadge}</td>
        <td class="py-2.5 px-3">${confidencePill(a.confidence)}</td>
        <td class="py-2.5 px-3 text-slate-600">${escapeHtml(a.evidence)}</td>
        <td class="py-2.5 px-3 no-print">${actionCell}</td>
      </tr>`;
    })
    .join('');
}

function renderApisTable(apis) {
  const tbody = document.getElementById('apisTableBody');
  if (apis.length === 0) {
    tbody.innerHTML = `<tr><td colspan="6" class="py-6 px-4 text-center text-slate-500">No publicly exposed REST/GraphQL/SOAP endpoints or OpenAPI specs detected passively on this domain. Try <strong>Scan Mock Bank</strong> to demonstrate Shadow API discovery.</td></tr>`;
    return;
  }

  tbody.innerHTML = apis
    .map((api) => {
      const shadowTag = api.isShadowApi
        ? '<span class="ml-1.5 px-1.5 py-0.5 rounded bg-red-100 text-red-800 text-[10px] font-bold">SHADOW API</span>'
        : '<span class="ml-1.5 px-1.5 py-0.5 rounded bg-emerald-50 text-emerald-700 text-[10px] font-semibold">CATALOGED</span>';

      return `<tr>
        <td class="py-2.5 px-3 font-mono font-semibold text-slate-800">${escapeHtml(api.endpoint)}${shadowTag}</td>
        <td class="py-2.5 px-3"><span class="font-bold au-purple-text">${escapeHtml(api.protocol)}</span> <span class="text-slate-500">(${escapeHtml(api.version)})</span></td>
        <td class="py-2.5 px-3">${escapeHtml(api.authMechanism)}</td>
        <td class="py-2.5 px-3"><div>${escapeHtml(api.documentation)}</div><div class="text-[10px] text-slate-500">${escapeHtml(api.exposure)}</div></td>
        <td class="py-2.5 px-3">${confidencePill(api.confidence)}</td>
        <td class="py-2.5 px-3 text-slate-600">${escapeHtml(api.evidence)}</td>
      </tr>`;
    })
    .join('');
}

function renderInfraAndTech(infra = {}, techs = []) {
  const wafNames = (infra.cdnWaf || []).map((w) => w.name).join(', ') || 'None Detected';
  const cards = [
    { label: 'Public IP(s)', val: (infra.ips || []).join(', ') || 'N/A', sub: `ASN: ${infra.asn || 'Unknown'}` },
    { label: 'Cloud / Hosting', val: infra.cloudProvider || 'Unknown', sub: infra.org || '' },
    { label: 'Authoritative DNS', val: infra.dnsProvider || 'Unknown', sub: `${(infra.records?.NS || []).length} NS record(s)` },
    { label: 'CDN / WAF Perimeter', val: wafNames, sub: `Confidence: ${infra.confidence || 85}%` }
  ];

  document.getElementById('infraGrid').innerHTML = cards
    .map(
      (c) => `
      <div class="p-3.5 rounded-lg bg-slate-50 border border-slate-200">
        <p class="text-[10px] font-bold uppercase tracking-wider text-slate-400">${escapeHtml(c.label)}</p>
        <p class="text-sm font-bold text-slate-800 mt-1 break-words">${escapeHtml(c.val)}</p>
        <p class="text-[11px] text-slate-500 mt-0.5 truncate">${escapeHtml(c.sub)}</p>
      </div>`
    )
    .join('');

  const recs = infra.records || {};
  document.getElementById('dnsRecordsBox').innerHTML = `
    <div><span class="font-bold text-purple-900">A:</span> ${escapeHtml((recs.A || []).join(', ') || 'None')}</div>
    <div><span class="font-bold text-purple-900">NS:</span> ${escapeHtml((recs.NS || []).join(', ') || 'None')}</div>
    <div><span class="font-bold text-purple-900">MX:</span> ${escapeHtml((recs.MX || []).join(', ') || 'None')}</div>
    <div><span class="font-bold text-purple-900">TXT:</span> ${escapeHtml((recs.TXT || []).slice(0, 3).join(' | ') || 'None')}</div>
  `;

  const tbody = document.getElementById('techTableBody');
  if (techs.length === 0) {
    tbody.innerHTML = `<tr><td colspan="5" class="py-6 px-4 text-center text-slate-500">No distinct software fingerprints exposed passively.</td></tr>`;
    return;
  }

  tbody.innerHTML = techs
    .map(
      (t) => `
      <tr>
        <td class="py-2.5 px-3 font-bold text-slate-800">${escapeHtml(t.product)}</td>
        <td class="py-2.5 px-3"><span class="px-2 py-0.5 rounded bg-slate-100 text-slate-700">${escapeHtml(t.category)}</span></td>
        <td class="py-2.5 px-3 font-mono">${escapeHtml(t.version)}</td>
        <td class="py-2.5 px-3">${confidencePill(t.confidence)}</td>
        <td class="py-2.5 px-3 text-slate-600">${escapeHtml(t.evidence)}</td>
      </tr>`
    )
    .join('');
}

function renderCvesTable(cves) {
  const tbody = document.getElementById('cvesTableBody');
  if (cves.length === 0) {
    tbody.innerHTML = `<tr><td colspan="6" class="py-6 px-4 text-center text-emerald-700 font-medium">✓ Zero known CVEs matched against detected external libraries (OSV.dev + FIRST.org EPSS + CISA KEV verified).</td></tr>`;
    return;
  }

  tbody.innerHTML = cves
    .map((c) => {
      const kevBadge = c.cisaKev
        ? '<span class="px-1.5 py-0.5 rounded bg-red-600 text-white text-[10px] font-bold">CISA KEV</span>'
        : '<span class="px-1.5 py-0.5 rounded bg-slate-100 text-slate-600 text-[10px]">Non-KEV</span>';

      const epssText = c.epss !== null ? `EPSS ${c.epss}%` : 'EPSS N/A';

      let verdictCls = 'bg-amber-100 text-amber-900';
      if (c.applicability === 'APPLIES') verdictCls = 'bg-red-100 text-red-800';
      else if (c.applicability === 'POTENTIAL_FALSE_POSITIVE') verdictCls = 'bg-emerald-100 text-emerald-800';

      return `<tr>
        <td class="py-2.5 px-3 font-mono font-bold text-red-700 whitespace-nowrap">${escapeHtml(c.id)}</td>
        <td class="py-2.5 px-3 font-semibold">${escapeHtml(c.library)} <span class="font-mono text-slate-500">v${escapeHtml(c.version)}</span></td>
        <td class="py-2.5 px-3 space-y-1">
          <div class="flex flex-wrap gap-1">
            <span class="px-1.5 py-0.5 rounded bg-purple-100 text-purple-900 text-[10px] font-bold">CVSS ${escapeHtml(c.cvss)}</span>
            <span class="px-1.5 py-0.5 rounded bg-orange-100 text-orange-900 text-[10px] font-bold">${escapeHtml(epssText)}</span>
            ${kevBadge}
          </div>
          <div class="text-[10px] font-bold text-slate-500">Exploitability: ${escapeHtml(c.exploitability)}</div>
        </td>
        <td class="py-2.5 px-3">
          <span class="px-2 py-0.5 rounded font-bold text-[10px] ${verdictCls}">${escapeHtml(c.applicability)}</span>
          <div class="text-[10px] text-slate-500 mt-1">FP Risk: ${escapeHtml(c.falsePositiveRisk)}</div>
        </td>
        <td class="py-2.5 px-3">${confidencePill(c.confidence)}</td>
        <td class="py-2.5 px-3 text-slate-600">
          ${c.aiReason ? `<div class="font-semibold text-purple-900 mb-1">AI: ${escapeHtml(c.aiReason)}</div>` : ''}
          <div class="text-[11px]">${escapeHtml(c.evidence)}</div>
        </td>
      </tr>`;
    })
    .join('');
}

function renderVendorsAndPaths(vendors, paths) {
  const pathsContainer = document.getElementById('attackPathsContainer');
  if (paths.length === 0) {
    pathsContainer.innerHTML = `<p class="text-xs text-emerald-700">✓ No high-risk supply-chain attack paths traced on this target.</p>`;
  } else {
    pathsContainer.innerHTML = paths
      .map((p) => {
        const sevCls =
          p.severity === 'CRITICAL'
            ? 'bg-red-100 text-red-800 border-red-200'
            : p.severity === 'HIGH'
              ? 'bg-orange-100 text-orange-900 border-orange-200'
              : 'bg-amber-50 text-amber-800 border-amber-200';

        const chainHtml = (p.chain || [])
          .map(
            (step, i) =>
              `<span class="px-2.5 py-1 rounded-md bg-white border border-slate-300 font-semibold text-[11px] text-slate-800 shadow-sm">${escapeHtml(step)}</span>${
                i < p.chain.length - 1 ? '<span class="text-slate-400 font-bold">→</span>' : ''
              }`
          )
          .join('');

        return `
        <div class="p-4 rounded-xl bg-slate-50 border border-slate-200 space-y-2.5">
          <div class="flex flex-wrap items-center justify-between gap-2">
            <div class="flex items-center gap-2">
              <span class="px-2 py-0.5 rounded border text-[10px] font-bold ${sevCls}">${escapeHtml(p.severity)}</span>
              <span class="text-xs font-bold au-purple-text">${escapeHtml(p.sourceVendor)}</span>
              <span class="text-[11px] text-slate-500">• ${escapeHtml(p.category)}</span>
            </div>
            ${confidencePill(p.confidence)}
          </div>
          <div class="flex flex-wrap items-center gap-2">${chainHtml}</div>
          <p class="text-xs text-slate-700">${escapeHtml(p.potentialImpact)}</p>
          <p class="text-[11px] text-slate-500"><strong>Evidence:</strong> ${escapeHtml(p.evidence)}</p>
        </div>`;
      })
      .join('');
  }

  const tbody = document.getElementById('vendorsTableBody');
  if (vendors.length === 0) {
    tbody.innerHTML = `<tr><td colspan="5" class="py-6 px-4 text-center text-slate-500">No external third-party dependencies detected.</td></tr>`;
    return;
  }

  tbody.innerHTML = vendors
    .map((v) => {
      const riskCls =
        v.riskLevel === 'CRITICAL'
          ? 'bg-red-100 text-red-800 font-bold'
          : v.riskLevel === 'HIGH'
            ? 'bg-orange-100 text-orange-900 font-bold'
            : v.riskLevel === 'MEDIUM'
              ? 'bg-amber-50 text-amber-800 font-semibold'
              : 'bg-emerald-50 text-emerald-700 font-semibold';

      return `<tr>
        <td class="py-2.5 px-3 font-bold text-slate-800">${escapeHtml(v.name)}</td>
        <td class="py-2.5 px-3">${escapeHtml(v.category)}</td>
        <td class="py-2.5 px-3"><span class="px-2 py-0.5 rounded text-[11px] ${riskCls}">${escapeHtml(v.riskLevel)}</span></td>
        <td class="py-2.5 px-3">${confidencePill(v.confidence)}</td>
        <td class="py-2.5 px-3 text-slate-600">${escapeHtml(v.evidence)}</td>
      </tr>`;
    })
    .join('');
}

function renderGraph(graphData) {
  const container = document.getElementById('blastGraph');
  const nodes = new vis.DataSet(graphData.nodes || []);
  const edges = new vis.DataSet(graphData.edges || []);

  const options = {
    nodes: {
      shape: 'dot',
      size: 18,
      font: { size: 12, color: '#e2e8f0', face: 'Inter' },
      borderWidth: 2
    },
    edges: {
      arrows: 'to',
      color: { color: '#94a3b8' },
      font: { size: 10, color: '#94a3b8', align: 'middle' },
      smooth: true
    },
    groups: {
      root: { color: { background: '#22d3ee', border: '#0e7490' }, size: 26, shape: 'diamond' },
      subdomain: { color: { background: '#3b82f6', border: '#1d4ed8' } },
      vendor: { color: { background: '#10b981', border: '#047857' } },
      vulnerable_vendor: { color: { background: '#F36F21', border: '#c2410c' }, size: 22 },
      cve: { color: { background: '#ef4444', border: '#991b1b' }, shape: 'triangle', size: 16 }
    },
    physics: {
      stabilization: true,
      barnesHut: { gravitationalConstant: -4200, springLength: 140 }
    }
  };

  if (networkInstance) networkInstance.destroy();
  networkInstance = new vis.Network(container, { nodes, edges }, options);

  networkInstance.on('click', (params) => {
    if (params.nodes.length > 0) {
      const clickedNode = nodes.get(params.nodes[0]);
      document.getElementById('nodeInspector').innerHTML = `<strong>Selected Node:</strong> ${escapeHtml(clickedNode.label)} <span class="uppercase text-[10px] px-1.5 py-0.5 rounded bg-purple-100 text-purple-800 ml-1">${escapeHtml(clickedNode.group)}</span><br/><span class="text-slate-600">${escapeHtml(clickedNode.title || '')}</span>`;
    }
  });
}

async function loadAuditLogs() {
  try {
    const res = await fetch('/api/audit');
    const logs = await res.json();
    const tbody = document.getElementById('auditLogBody');
    tbody.innerHTML = logs
      .slice(0, 15)
      .map((log) => {
        const badge =
          log.status === 'ALLOWED'
            ? '<span class="px-2 py-0.5 rounded bg-emerald-50 text-emerald-700 font-semibold">ALLOWED</span>'
            : '<span class="px-2 py-0.5 rounded bg-red-50 text-red-700 font-bold">BLOCKED (403)</span>';
        return `<tr>
          <td class="py-2 px-3 text-slate-500 font-mono text-[11px]">${new Date(log.timestamp).toLocaleTimeString()}</td>
          <td class="py-2 px-3 font-medium">${escapeHtml(log.domain)}</td>
          <td class="py-2 px-3">${badge}</td>
        </tr>`;
      })
      .join('');
  } catch {}
}

// Button Listeners
document.getElementById('scanBtn').addEventListener('click', runScan);

document.getElementById('simulateDriftBtn').addEventListener('click', async () => {
  const res = await fetch('/api/mock-bank/toggle-drift', { method: 'POST' });
  const data = await res.json();
  const btn = document.getElementById('simulateDriftBtn');
  btn.textContent = `Inject Sandbox Drift: ${data.driftSimulated ? 'ON' : 'OFF'}`;
  showBanner(
    'warning',
    data.driftSimulated
      ? '⚠ Sandbox Drift Injected: Lodash v4.17.15 added & HSTS header removed on /mock-bank. Click "Run Passive Scan" to detect drift!'
      : 'Sandbox restored to clean baseline.'
  );
});

document.getElementById('autoScanBtn').addEventListener('click', async () => {
  const domain = document.getElementById('domainInput').value.trim() || 'localhost';
  const res = await fetch('/api/auto-scan/toggle', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ domain })
  });
  const data = await res.json();
  const btn = document.getElementById('autoScanBtn');
  btn.textContent = data.enabled ? `Auto-Scan (${data.intervalSeconds}s): ON` : 'Auto-Scan (30s): OFF';
  showBanner('success', data.message);
});

document.getElementById('exportJsonBtn').addEventListener('click', () => {
  if (!currentScanData) return;
  const blob = new Blob([JSON.stringify(currentScanData, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `VajraTrace-Audit-${currentScanData.domain}-${Date.now()}.json`;
  a.click();
});

document.getElementById('exportPdfBtn').addEventListener('click', () => {
  window.print();
});

// SOC / SIEM Webhook Controls
function toggleWebhookPanel() {
  const drawer = document.getElementById('webhookDrawer');
  if (drawer) {
    drawer.classList.toggle('hidden');
    if (!drawer.classList.contains('hidden')) loadWebhookState();
  }
}

async function loadWebhookState() {
  try {
    const res = await fetch('/api/webhook');
    const data = await res.json();
    const cfg = data.config || {};

    const urlEl = document.getElementById('webhookUrlInput');
    if (urlEl && !urlEl.value) urlEl.value = cfg.url || '';
    const enEl = document.getElementById('webhookEnabledChk');
    if (enEl) enEl.checked = Boolean(cfg.enabled);
    const drEl = document.getElementById('webhookDriftChk');
    if (drEl) drEl.checked = cfg.notifyOnDrift !== false;
    const crEl = document.getElementById('webhookCritChk');
    if (crEl) crEl.checked = cfg.notifyOnCritical !== false;

    const dot = document.getElementById('webhookStatusDot');
    if (dot) {
      dot.className = cfg.enabled
        ? 'ml-1 inline-block w-2 h-2 rounded-full bg-emerald-400'
        : 'ml-1 inline-block w-2 h-2 rounded-full bg-slate-300';
    }

    renderAlertHistory(data.history || []);
  } catch {}
}

function renderAlertHistory(history) {
  const tbody = document.getElementById('alertHistoryBody');
  if (!tbody) return;
  if (!history || history.length === 0) {
    tbody.innerHTML = `<tr><td class="py-2.5 px-3 text-slate-400">No SOC alerts dispatched yet. Inject sandbox drift or click "Send Test Alert".</td></tr>`;
    return;
  }

  tbody.innerHTML = history
    .slice(0, 10)
    .map((h) => {
      const badgeCls =
        h.status === 'DISPATCHED' || h.status === 'TEST_OK'
          ? 'bg-emerald-50 text-emerald-700'
          : h.status === 'LOGGED_ONLY'
            ? 'bg-amber-50 text-amber-800'
            : 'bg-red-50 text-red-700';

      return `<tr>
        <td class="py-1.5 px-3 font-mono text-slate-500 whitespace-nowrap">${new Date(h.timestamp).toLocaleTimeString()}</td>
        <td class="py-1.5 px-3 font-semibold text-slate-800">${escapeHtml(h.domain)}</td>
        <td class="py-1.5 px-3"><span class="px-1.5 py-0.5 rounded font-bold text-[10px] ${badgeCls}">${escapeHtml(h.status)}</span></td>
        <td class="py-1.5 px-3 text-slate-600">${escapeHtml(h.deliveryMessage || (h.triggers || []).join('; '))}</td>
      </tr>`;
    })
    .join('');
}

async function saveWebhookSettings() {
  const url = document.getElementById('webhookUrlInput')?.value.trim() || '';
  const enabled = document.getElementById('webhookEnabledChk')?.checked || false;
  const notifyOnDrift = document.getElementById('webhookDriftChk')?.checked !== false;
  const notifyOnCritical = document.getElementById('webhookCritChk')?.checked !== false;

  const res = await fetch('/api/webhook', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ url, enabled, notifyOnDrift, notifyOnCritical })
  });
  const fb = document.getElementById('webhookFeedback');
  if (res.ok) {
    if (fb) fb.textContent = enabled && url ? '✓ Webhook active & saved' : '✓ Config saved (dispatch paused)';
    await loadWebhookState();
  }
}

async function triggerTestWebhook() {
  const url = document.getElementById('webhookUrlInput')?.value.trim() || '';
  const fb = document.getElementById('webhookFeedback');
  if (fb) fb.textContent = 'Sending test alert...';

  const res = await fetch('/api/webhook/test', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ url })
  });
  const data = await res.json();
  if (fb) fb.textContent = data.ok ? `✓ ${data.message}` : `✕ ${data.message}`;
  if (data.history) renderAlertHistory(data.history);
}

function renderPriorities(items) {
  const list = document.getElementById('priorityList');
  const summary = document.getElementById('prioritySummary');
  if (!list) return;

  if (items.length === 0) {
    summary.textContent = 'No prioritised findings';
    list.innerHTML = '<p class="text-xs text-emerald-700">✓ Nothing needs fixing on this target.</p>';
    return;
  }

  const changed = items.filter((i) => i.changedSinceLastScan).length;
  summary.textContent = `${items.length} finding(s)${changed ? ` • ${changed} new since last scan` : ''}`;

  list.innerHTML = items
    .slice(0, 5)
    .map((f) => {
      const tone =
        f.priority >= 70 ? 'bg-red-100 text-red-800 border-red-200'
        : f.priority >= 45 ? 'bg-orange-100 text-orange-900 border-orange-200'
        : 'bg-amber-50 text-amber-800 border-amber-200';
      const fx = f.factors;
      return `
      <div class="p-4 rounded-xl bg-slate-50 border border-slate-200 space-y-2">
        <div class="flex flex-wrap items-start justify-between gap-2">
          <div class="flex items-start gap-2">
            <span class="w-6 h-6 rounded-full au-purple text-white text-xs font-bold flex items-center justify-center">${f.rank}</span>
            <div>
              <p class="text-sm font-bold text-slate-800">${escapeHtml(f.title)}
                ${f.changedSinceLastScan ? '<span class="ml-1.5 px-1.5 py-0.5 rounded bg-blue-100 text-blue-800 text-[10px] font-bold">NEW</span>' : ''}
              </p>
              <p class="text-[11px] text-slate-500">${escapeHtml(f.category)} • ${escapeHtml(f.asset)}</p>
            </div>
          </div>
          <div class="flex items-center gap-2">
            <span class="px-2 py-0.5 rounded border text-xs font-bold ${tone}">Priority ${f.priority}</span>
            ${confidencePill(f.confidence)}
          </div>
        </div>
        <p class="text-xs text-slate-700"><strong>Why:</strong> ${escapeHtml(f.why)}</p>
        <p class="text-xs text-slate-800"><strong>Fix:</strong> ${escapeHtml(f.fix)}</p>
        <p class="text-[11px] text-slate-500">Severity ${fx.severity} • Exploitability ${fx.exploitability} • Exposure ${fx.exposure} • Criticality ${fx.criticality} • Business ${fx.business}</p>
        <p class="text-[10px] text-slate-400">Evidence: ${escapeHtml(f.evidence)}</p>
      </div>`;
    })
    .join('');
}

// Initial load
loadAuditLogs();
loadWebhookState();
quickScan('localhost');