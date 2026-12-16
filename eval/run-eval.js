/**
 * Accuracy test for environment classification: rules vs AI vs the deployed combination.
 * Usage (from project root):  node eval/run-eval.js
 * The dataset is hand-written; edit eval/dataset.json to add hosts you know.
 */
require('dotenv').config();
const fs = require('fs');
const path = require('path');
const { classifyEnvironment } = require('../lib/discoveryIntel');
const { askGemini, validateVerdicts, buildPrompt } = require('../lib/aiClassifier');

const MIN_CONFIDENCE = 70; // same threshold as the app
const BATCH = 10;

function metrics(rows, key) {
  const exact = rows.filter((r) => r[key] === r.label).length;
  let tp = 0, fp = 0, fn = 0, tn = 0;
  rows.forEach((r) => {
    const actual = r.label !== 'Production';
    const predicted = r[key] !== 'Production';
    if (actual && predicted) tp++;
    else if (!actual && predicted) fp++;
    else if (actual && !predicted) fn++;
    else tn++;
  });
  const precision = tp + fp ? tp / (tp + fp) : 0;
  const recall = tp + fn ? tp / (tp + fn) : 0;
  const f1 = precision + recall ? (2 * precision * recall) / (precision + recall) : 0;
  return { accuracy: exact / rows.length, precision, recall, f1, tp, fp, fn, tn };
}

const pct = (n) => `${(n * 100).toFixed(0)}%`;

async function main() {
  const { rootDomain, hosts } = JSON.parse(fs.readFileSync(path.join(__dirname, 'dataset.json'), 'utf8'));
  const rows = hosts.map((h) => ({
    hostname: h.hostname,
    signals: h.signals,
    label: h.label,
    rules: classifyEnvironment(h.hostname, rootDomain).environment
  }));

  const apiKey = process.env.GEMINI_API_KEY?.trim();
  let unanswered = 0;

  if (apiKey) {
    for (let i = 0; i < rows.length; i += BATCH) {
      const batch = rows.slice(i, i + BATCH);
      const observations = batch.map((r) => ({ hostname: r.hostname, ...r.signals }));
      const raw = await askGemini(buildPrompt(rootDomain, observations), apiKey);
      const verdicts = raw ? validateVerdicts(raw, observations) : new Map();
      batch.forEach((r) => {
        const v = verdicts.get(r.hostname);
        r.aiVerdict = v || null;
      });
      await new Promise((resolve) => setTimeout(resolve, 1000)); // be gentle with the free tier
    }

    rows.forEach((r) => {
      if (!r.aiVerdict) unanswered++;
      r.ai = r.aiVerdict ? r.aiVerdict.environment : 'Production';
      // Same merge rule as aiClassifier.applyVerdict: AI may only upgrade to non-production
      const upgrade = r.rules === 'Production' && r.aiVerdict && r.aiVerdict.environment !== 'Production' && r.aiVerdict.confidence >= MIN_CONFIDENCE;
      r.combined = upgrade ? r.aiVerdict.environment : r.rules;
    });
  } else {
    console.log('GEMINI_API_KEY not found: showing rules only.\n');
  }

  const methods = apiKey ? [['Rules only', 'rules'], ['AI only', 'ai'], ['Rules + AI (deployed)', 'combined']] : [['Rules only', 'rules']];
  const results = {};

  console.log(`Hosts: ${rows.length} (${rows.filter((r) => r.label !== 'Production').length} non-production)\n`);
  console.log('| Method | Exact environment | Non-prod precision | Non-prod recall | Non-prod F1 |');
  console.log('|---|---|---|---|---|');
  for (const [name, key] of methods) {
    const m = metrics(rows, key);
    results[key] = m;
    console.log(`| ${name} | ${pct(m.accuracy)} | ${pct(m.precision)} | ${pct(m.recall)} | ${pct(m.f1)} |`);
  }
  if (apiKey) console.log(`\nAI gave no valid verdict for ${unanswered} host(s) (counted as Production for AI only).`);

  const worst = methods[methods.length - 1][1];
  console.log(`\nMistakes of "${methods[methods.length - 1][0]}":`);
  rows
    .filter((r) => r[worst] !== r.label)
    .forEach((r) => console.log(`- ${r.hostname}: expected ${r.label}, got ${r[worst]}`));

  fs.writeFileSync(
    path.join(__dirname, 'results.json'),
    JSON.stringify({ ranAt: new Date().toISOString(), hostCount: rows.length, unanswered, results, rows }, null, 2)
  );
  console.log('\nSaved: eval/results.json');
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});