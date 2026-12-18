require('dotenv').config();
const express = require('express');
const path = require('path');
const fs = require('fs');
const { scopeGate, ALLOWED_DOMAINS } = require('./lib/scopeGate');
const { runPassiveScan } = require('./lib/scanner');
const { analyzeAndSaveDrift, loadSnapshots } = require('./lib/drift');
const { evaluateHybridRisk } = require('./lib/riskEngine');
const { buildPriorities } = require('./lib/prioritizer');
const {
  getCmdbBaseline,
  setCmdbBaseline,
  approveAssetInCmdb
} = require('./lib/discoveryIntel');
const {
  loadWebhookConfig,
  saveWebhookConfig,
  loadAlertHistory,
  evaluateAndDispatchAlert,
  sendTestWebhook
} = require('./lib/alerting');

const app = express();
fs.mkdirSync(path.join(__dirname, 'data'), { recursive: true }); // runtime state folder
const PORT = process.env.PORT || 3000;

app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

// Mock Banking Sandbox State
let driftSimulated = false;

// Automatic Background Scheduler State
let autoScanTimer = null;
let autoScanTarget = 'localhost';

// Dummy Banking Portal for Safe Local Testing
app.get('/mock-bank', (req, res) => {
  if (!driftSimulated) {
    res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
    res.setHeader('X-Frame-Options', 'DENY');
  }

  const extraScript = driftSimulated
    ? `<script src="https://cdn.jsdelivr.net/npm/lodash@4.17.15/lodash.min.js"></script>`
    : '';

  res.send(`
    <!DOCTYPE html>
    <html>
      <head>
        <title>AU Demo Banking Portal</title>
        <script src="https://code.jquery.com/jquery-3.4.1.min.js"></script>
        <script src="/mock-bank/app.js"></script>
        <script src="https://widget.intercom.io/widget/demo.js"></script>
        ${extraScript}
      </head>
      <body>
        <h1>AU Demo Digital Banking Portal</h1>
        <p>Safe Sandbox Environment for VajraTrace Passive Scanning</p>
      </body>
    </html>
  `);
});

// Mock Bank ka apna JS bundle aur OpenAPI spec (scanner inhe khud dhoondhta hai)
app.get('/mock-bank/app.js', (req, res) => {
  res.type('js').send([
    "fetch('/api/v2/payments/upi-status');",
    "fetch('/api/v1/debug/customer-export');",
    "const gql = '/graphql';",
    "const soap = '/legacy/CoreBankingService.asmx?wsdl';",
    "window.jQuery && jQuery('#notice').html('<b>Welcome</b>');"
  ].join('\n'));
});

app.get('/openapi.json', (req, res) => {
  res.json({
    openapi: '3.0.0',
    info: { title: 'Mock Bank API', version: '2.0' },
    paths: { '/api/v2/payments/upi-status': { get: {} } }
  });
});

// Toggle Drift on Mock Bank
app.post('/api/mock-bank/toggle-drift', (req, res) => {
  driftSimulated = !driftSimulated;
  res.json({ driftSimulated });
});

// Complete Pipeline Helper (Scan -> Drift -> Hybrid AI Risk -> SOC Webhook Alert)
async function executeFullPipeline(domain, triggerType = 'MANUAL') {
  const scanData = await runPassiveScan(domain);
  scanData.triggerType = triggerType;
  const drift = analyzeAndSaveDrift(scanData);
  const risk = await evaluateHybridRisk(scanData, drift);

  const combined = {
    status: 'COMPLETED',
    ...scanData,
    drift,
    risk
  };

  combined.priorities = buildPriorities(combined);
  combined.socAlert = await evaluateAndDispatchAlert(combined);
  return combined;
}

// Rate limit: ek target par 30 second mein ek hi scan (localhost exempt)
const SCAN_COOLDOWN_MS = 30 * 1000;
const lastScanAt = new Map();

function cooldownSeconds(domain) {
  if (domain === 'localhost') return 0;
  const wait = SCAN_COOLDOWN_MS - (Date.now() - (lastScanAt.get(domain) || 0));
  if (wait > 0) return Math.ceil(wait / 1000);
  lastScanAt.set(domain, Date.now());
  return 0;
}

// 1. Main Scan Endpoint (Scope Gate -> Passive Scan -> Drift -> Hybrid Risk -> SOC Alert)
app.get('/api/scan', scopeGate, async (req, res) => {
  const wait = cooldownSeconds(req.cleanDomain);
  if (wait > 0) {
    return res.status(429).json({
      status: 'RATE_LIMITED',
      message: `Rate limit: wait ${wait}s before scanning ${req.cleanDomain} again (protects the target from repeated requests).`
    });
  }
  try {
    const fullResult = await executeFullPipeline(req.cleanDomain, 'MANUAL');
    res.json(fullResult);
  } catch (err) {
    res.status(500).json({ status: 'ERROR', message: err.message });
  }
});

// 2. Dynamic CMDB Baseline Management
app.get('/api/cmdb', (req, res) => {
  const domain = String(req.query.domain || 'localhost').trim().toLowerCase();
  res.json(getCmdbBaseline(domain));
});

app.post('/api/cmdb', (req, res) => {
  const { domain, hosts } = req.body || {};
  if (!domain) return res.status(400).json({ message: 'Domain is required' });

  const hostList = Array.isArray(hosts)
    ? hosts
    : String(hosts || '')
        .split(/[\n,]+/)
        .map((h) => h.trim())
        .filter(Boolean);

  const updated = setCmdbBaseline(domain, hostList);
  res.json({ status: 'UPDATED', cmdb: updated });
});

app.post('/api/cmdb/approve', (req, res) => {
  const { domain, hostname } = req.body || {};
  if (!domain || !hostname) {
    return res.status(400).json({ message: 'Domain and hostname are required' });
  }
  const updated = approveAssetInCmdb(domain, hostname);
  res.json({ status: 'APPROVED', cmdb: updated });
});

// 3. SOC / SIEM Webhook Configuration & Test Dispatch
app.get('/api/webhook', (req, res) => {
  res.json({
    config: loadWebhookConfig(),
    history: loadAlertHistory()
  });
});

app.post('/api/webhook', (req, res) => {
  const { url, enabled, notifyOnDrift, notifyOnCritical } = req.body || {};
  const saved = saveWebhookConfig({ url, enabled, notifyOnDrift, notifyOnCritical });
  res.json({ status: 'SAVED', config: saved });
});

app.post('/api/webhook/test', async (req, res) => {
  const result = await sendTestWebhook(req.body?.url);
  res.status(result.ok ? 200 : 400).json({
    ...result,
    history: loadAlertHistory()
  });
});

// 4. Automatic Scheduled Scan Toggle (Har 30 sec mein background scan)
// Band karte waqt gate nahi, chalu karte waqt Scope Gate zaroori
const autoScanGate = (req, res, next) => (autoScanTimer ? next() : scopeGate(req, res, next));

app.post('/api/auto-scan/toggle', autoScanGate, (req, res) => {
  if (autoScanTimer) {
    clearInterval(autoScanTimer);
    autoScanTimer = null;
    return res.json({ enabled: false, message: 'Automatic background scanning paused.' });
  }

  autoScanTarget = req.cleanDomain;
  const intervalMs = autoScanTarget === 'localhost' ? 30000 : 5 * 60 * 1000; // real targets: gentle
  autoScanTimer = setInterval(async () => {
    try {
      console.log(`[AUTO-SCAN] Running scheduled passive check on ${autoScanTarget}...`);
      await executeFullPipeline(autoScanTarget, 'AUTO_SCHEDULED');
    } catch (e) {
      console.error('[AUTO-SCAN] Error:', e.message);
    }
  }, intervalMs);

  res.json({
    enabled: true,
    target: autoScanTarget,
    intervalSeconds: intervalMs / 1000,
    message: `Automatic passive scan enabled every ${intervalMs / 1000}s for ${autoScanTarget}`
  });
});

app.get('/api/auto-scan/status', (req, res) => {
  res.json({ enabled: Boolean(autoScanTimer), target: autoScanTarget });
});

// 5. Scan History / Snapshots Endpoint
app.get('/api/snapshots', (req, res) => {
  res.json(loadSnapshots());
});

// 6. Audit logs endpoint
app.get('/api/audit', (req, res) => {
  const auditFile = path.join(__dirname, 'data/audit.json');
  if (!fs.existsSync(auditFile)) return res.json([]);
  res.json(JSON.parse(fs.readFileSync(auditFile, 'utf-8')));
});

// 7. Allowed domains list
app.get('/api/allowlist', (req, res) => {
  res.json({ allowedDomains: ALLOWED_DOMAINS });
});

app.listen(PORT, () => {
  console.log(`VajraTrace running at http://localhost:${PORT}`);
});