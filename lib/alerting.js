const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const DATA_DIR = path.join(__dirname, '..', 'data');
const WEBHOOK_CONFIG_FILE = path.join(DATA_DIR, 'webhook-config.json');
const ALERT_LOG_FILE = path.join(DATA_DIR, 'alert-history.json');

// In-memory fingerprint tracker for Alert Deduplication (prevents Auto-Scan spam)
const recentAlertFingerprints = new Map();
const DEDUP_WINDOW_MS = 10 * 60 * 1000; // 10 minutes

function ensureDataDir() {
  if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
}

function loadWebhookConfig() {
  try {
    if (fs.existsSync(WEBHOOK_CONFIG_FILE)) {
      return JSON.parse(fs.readFileSync(WEBHOOK_CONFIG_FILE, 'utf8'));
    }
  } catch {}
  return {
    url: process.env.SOC_WEBHOOK_URL || '',
    enabled: Boolean(process.env.SOC_WEBHOOK_URL),
    notifyOnDrift: true,
    notifyOnCritical: true,
    updatedAt: null
  };
}

function saveWebhookConfig({ url, enabled, notifyOnDrift = true, notifyOnCritical = true }) {
  ensureDataDir();
  const cleanUrl = String(url || '').trim();
  const config = {
    url: cleanUrl,
    enabled: Boolean(enabled && cleanUrl),
    notifyOnDrift: Boolean(notifyOnDrift),
    notifyOnCritical: Boolean(notifyOnCritical),
    updatedAt: new Date().toISOString()
  };
  try {
    fs.writeFileSync(WEBHOOK_CONFIG_FILE, JSON.stringify(config, null, 2), 'utf8');
  } catch (err) {
    console.warn('⚠️ Webhook config write warning:', err.message);
  }
  return config;
}

function loadAlertHistory() {
  try {
    if (fs.existsSync(ALERT_LOG_FILE)) {
      return JSON.parse(fs.readFileSync(ALERT_LOG_FILE, 'utf8'));
    }
  } catch {}
  return [];
}

function recordAlertHistory(entry) {
  ensureDataDir();
  const history = loadAlertHistory();
  history.unshift(entry);
  const trimmed = history.slice(0, 30);
  try {
    fs.writeFileSync(ALERT_LOG_FILE, JSON.stringify(trimmed, null, 2), 'utf8');
  } catch {}
  return entry;
}

// Format payload so Slack, Discord, Teams, and generic SIEM/webhook.site all render cleanly
function buildWebhookPayload(url, alertObj) {
  const headline = `🛡️ [VajraTrace SOC Alert] ${alertObj.severity} on ${alertObj.domain} (Score: ${alertObj.score}/100)`;
  const detailsText = `${headline}\n• Triggers: ${alertObj.triggers.join(' | ')}\n• Assets: ${alertObj.summary.totalAssets} (${alertObj.summary.shadowAssets} Shadow)\n• CVEs: ${alertObj.summary.totalCves} | Drift: ${alertObj.summary.driftDetected ? 'ACTIVE' : 'NONE'}\n• Time: ${alertObj.timestamp}`;

  const lower = url.toLowerCase();
  if (lower.includes('discord.com/api/webhooks')) {
    return { content: detailsText, embeds: [{ title: headline, description: alertObj.triggers.join('\n'), color: alertObj.severity === 'CRITICAL' ? 15158332 : 15105570 }] };
  }
  if (lower.includes('hooks.slack.com')) {
    return { text: detailsText };
  }
  // Generic SIEM / SOAR / webhook.site / Teams structured JSON
  return {
    text: detailsText,
    source: 'VajraTrace Passive EASM',
    ...alertObj
  };
}

async function sendWebhookRequest(url, alertObj) {
  const payload = buildWebhookPayload(url, alertObj);
  try {
    const res = await fetch(url, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'User-Agent': 'VajraTrace-SOC-Dispatcher/1.0'
      },
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(5000)
    });
    return {
      delivered: res.ok,
      httpStatus: res.status,
      message: res.ok ? `Delivered (HTTP ${res.status})` : `Endpoint returned HTTP ${res.status}`
    };
  } catch (err) {
    return {
      delivered: false,
      httpStatus: 0,
      message: `Delivery failed: ${err.message}`
    };
  }
}

async function evaluateAndDispatchAlert(scanResult) {
  const config = loadWebhookConfig();
  const triggers = [];

  const score = scanResult.risk?.stage1?.score || 0;
  const severity = scanResult.risk?.stage1?.severity || 'LOW';
  const driftDetected = Boolean(scanResult.drift?.driftDetected);
  const criticalCves = (scanResult.enrichedCves || []).filter(
    (c) => c.cisaKev || c.exploitability === 'CRITICAL'
  );
  const exposedNonProd = (scanResult.exposedNonProd || []).length;

  if (config.notifyOnDrift && driftDetected) {
    triggers.push('Configuration / Supply-Chain Drift Detected');
  }
  if (config.notifyOnCritical && (score >= 70 || severity === 'CRITICAL')) {
    triggers.push(`Critical Risk Threshold Breached (${score}/100)`);
  }
  if (config.notifyOnCritical && criticalCves.length > 0) {
    triggers.push(`${criticalCves.length} High-Exploitability CVE(s): ${criticalCves.map((c) => c.id).slice(0, 3).join(', ')}`);
  }

  if (triggers.length === 0) {
    return { triggered: false, reason: 'Below SOC alert threshold' };
  }

  // Deduplication fingerprint (domain + triggers + CVE IDs)
  const fingerprintRaw = JSON.stringify({
    domain: scanResult.domain,
    triggers,
    cves: criticalCves.map((c) => c.id).sort(),
    driftScripts: (scanResult.drift?.addedScripts || []).map((s) => `${s.library}@${s.version}`),
    driftHeaders: scanResult.drift?.headerDegradations || []
  });
  const fingerprint = crypto.createHash('sha256').update(fingerprintRaw).digest('hex').slice(0, 12);

  const lastSent = recentAlertFingerprints.get(fingerprint);
  if (lastSent && Date.now() - lastSent < DEDUP_WINDOW_MS) {
    return {
      triggered: true,
      deduplicated: true,
      fingerprint,
      message: `Alert deduplicated (same fingerprint ${fingerprint} already dispatched within 10m)`
    };
  }

  const alertObj = {
    alertId: `VT-${Date.now().toString(36).toUpperCase()}`,
    fingerprint,
    timestamp: new Date().toISOString(),
    domain: scanResult.domain,
    triggerType: scanResult.triggerType || 'MANUAL',
    score,
    severity,
    triggers,
    summary: {
      totalAssets: (scanResult.attributedAssets || []).length,
      shadowAssets: (scanResult.shadowAssets || []).length,
      exposedNonProd,
      totalCves: (scanResult.enrichedCves || []).length,
      driftDetected
    }
  };

  if (!config.enabled || !config.url) {
    const entry = recordAlertHistory({
      ...alertObj,
      status: 'LOGGED_ONLY',
      deliveryMessage: 'Threshold met; configure SOC Webhook URL to dispatch externally'
    });
    return { triggered: true, dispatched: false, entry };
  }

  const result = await sendWebhookRequest(config.url, alertObj);
  recentAlertFingerprints.set(fingerprint, Date.now());

  const entry = recordAlertHistory({
    ...alertObj,
    status: result.delivered ? 'DISPATCHED' : 'FAILED',
    httpStatus: result.httpStatus,
    deliveryMessage: result.message
  });

  console.log(`🚨 SOC Webhook [${scanResult.domain}]: ${entry.status} (${result.message})`);
  return { triggered: true, dispatched: result.delivered, entry };
}

async function sendTestWebhook(overrideUrl) {
  const config = loadWebhookConfig();
  const targetUrl = String(overrideUrl || config.url || '').trim();
  if (!targetUrl || !/^https?:\/\//i.test(targetUrl)) {
    return { ok: false, message: 'Please enter a valid https:// webhook URL first.' };
  }

  const testAlert = {
    alertId: `VT-TEST-${Date.now().toString(36).toUpperCase()}`,
    fingerprint: 'TEST-PING',
    timestamp: new Date().toISOString(),
    domain: 'localhost (Mock Bank Test)',
    triggerType: 'TEST_PING',
    score: 85,
    severity: 'CRITICAL',
    triggers: ['Test SOC Webhook Connectivity from VajraTrace Dashboard'],
    summary: {
      totalAssets: 5,
      shadowAssets: 3,
      exposedNonProd: 3,
      totalCves: 2,
      driftDetected: true
    }
  };

  const result = await sendWebhookRequest(targetUrl, testAlert);
  const entry = recordAlertHistory({
    ...testAlert,
    status: result.delivered ? 'TEST_OK' : 'FAILED',
    httpStatus: result.httpStatus,
    deliveryMessage: result.message
  });

  return { ok: result.delivered, ...result, entry };
}

module.exports = {
  loadWebhookConfig,
  saveWebhookConfig,
  loadAlertHistory,
  evaluateAndDispatchAlert,
  sendTestWebhook
};