const fs = require('fs');
const path = require('path');

const SNAPSHOT_FILE = path.join(__dirname, '../data/snapshots.json');

function loadSnapshots() {
  if (!fs.existsSync(SNAPSHOT_FILE)) return [];
  try {
    return JSON.parse(fs.readFileSync(SNAPSHOT_FILE, 'utf-8'));
  } catch {
    return [];
  }
}

function saveSnapshots(snapshots) {
  fs.writeFileSync(SNAPSHOT_FILE, JSON.stringify(snapshots.slice(0, 50), null, 2));
}

function analyzeAndSaveDrift(currentScan) {
  const snapshots = loadSnapshots();

  // Is domain ka sabse latest pichla scan dhoondho
  const previousScan = snapshots.find((s) => s.domain === currentScan.domain);

  const drift = {
    hasPreviousScan: Boolean(previousScan),
    previousScannedAt: previousScan ? previousScan.scannedAt : null,
    driftDetected: false,
    newSubdomains: [],
    addedScripts: [],
    removedScripts: [],
    headerDegradations: [],
    tlsDegraded: false
  };

  if (previousScan) {
    // 1. Naye Subdomains check karo
    const prevSubs = new Set(previousScan.subdomains || []);
    drift.newSubdomains = (currentScan.subdomains || []).filter((s) => !prevSubs.has(s));

    // 2. Nayi ya hati hui 3rd-party scripts check karo
    const prevScriptUrls = new Set((previousScan.thirdPartyScripts || []).map((s) => s.url));
    const currScriptUrls = new Set((currentScan.thirdPartyScripts || []).map((s) => s.url));

    drift.addedScripts = (currentScan.thirdPartyScripts || []).filter(
      (s) => !prevScriptUrls.has(s.url)
    );
    drift.removedScripts = (previousScan.thirdPartyScripts || []).filter(
      (s) => !currScriptUrls.has(s.url)
    );

    // 3. Security Headers degradation (pehle PRESENT tha, ab MISSING ho gaya)
    const prevHeaders = previousScan.securityHeaders || {};
    const currHeaders = currentScan.securityHeaders || {};
    Object.keys(currHeaders).forEach((header) => {
      if (prevHeaders[header] === 'PRESENT' && currHeaders[header] === 'MISSING') {
        drift.headerDegradations.push(header);
      }
    });

    // 4. TLS certificate degradation
    if (previousScan.tls?.valid && !currentScan.tls?.valid) {
      drift.tlsDegraded = true;
    }

    drift.driftDetected =
      drift.newSubdomains.length > 0 ||
      drift.addedScripts.length > 0 ||
      drift.headerDegradations.length > 0 ||
      drift.tlsDegraded;
  }

  // Current scan ko history mein sabse upar save kar do
  snapshots.unshift(currentScan);
  saveSnapshots(snapshots);

  return drift;
}

module.exports = { analyzeAndSaveDrift, loadSnapshots };