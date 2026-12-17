# VajraTrace

**AI-assisted External Attack Surface Management (EASM) and third-party supply-chain intelligence.**
Built by Team Zerythron Hack's for the AU Small Finance Bank hackathon (problem statement UC4).

VajraTrace answers five questions about an organisation's internet-facing estate: **what is exposed, what does it depend on, what is vulnerable, what changed, and where is the greatest risk.** Every finding carries its evidence and a confidence score.

> Only authorised targets can be scanned. Discovery is passive and low-intrusion by design (see [Safety and scope](#safety-and-scope)).

---

## Quick start

Requirements: Node.js 18 or newer.

```bash
npm install
cp .env.example .env        # then add your GEMINI_API_KEY
npm start
```

Open https://vajratrace.onrender.com.

| Variable | Required | Purpose |
|---|---|---|
| `GEMINI_API_KEY` | Recommended | Enables the AI layers. Without it the app falls back to rule-based results. |
| `NVD_API_KEY` | Optional | Higher rate limit for CVSS lookups from NVD. |
| `PORT` | Optional | Default `3000`. |
| `SOC_WEBHOOK_URL` | Optional | Default SOC / SIEM webhook for alerts. |
| `GEMINI_MODEL` | Optional | Override the Gemini model alias. |

### 2-minute demo

1. Click **Scan Mock Bank**: a built-in sandbox portal with shadow APIs, exposed UAT/Dev hosts and vulnerable libraries.
2. Open **Fix This First**, **Assets**, **API Inventory**, **Vulnerabilities** and **3rd Parties** to see evidence and confidence per finding.
3. Click **Inject Sandbox Drift**, scan again, and watch the **Drift** card, the risk score and the SOC alert change.
4. Enter `google.com` and scan: the scope gate returns **HTTP 403** and logs it in the audit trail.

---

## Architecture

```mermaid
flowchart LR
  UI[Dashboard] --> API[Express API]
  API --> GATE[Scope gate and audit log]
  GATE --> SCAN[Passive scanner]
  SCAN --> DISC[Discovery, DNS, TLS, API inventory]
  DISC --> AIC[AI asset classifier]
  AIC --> SUP[Tech, CVE and vendor intelligence]
  SUP --> DRIFT[Drift detection]
  DRIFT --> RISK[Risk engine and prioritiser]
  RISK --> ALERT[SOC webhook alerts]
  RISK --> UI
```

```
server.js                 HTTP API, scheduler, mock bank sandbox
lib/scopeGate.js          allowlist, hostname validation, audit log
lib/scanner.js            discovery sources, TLS, HTTP and script collection, graph
lib/discoveryIntel.js     DNS/ASN/CDN mapping, environment rules, CMDB attribution, API inventory
lib/aiClassifier.js       AI environment and ownership classification (grounded, validated)
lib/supplyChainIntel.js   technology detection, CVE enrichment (EPSS, CISA KEV), vendors, attack paths
lib/cvss.js               real CVSS scores from NVD
lib/cveEvidence.js        AI + code evidence: is the vulnerable function actually used?
lib/vendorIntel.js        third-party vendor identification and Subresource Integrity checks
lib/drift.js              snapshot comparison
lib/riskEngine.js         risk score and grounded AI triage
lib/prioritizer.js        explainable "Fix This First" ranking
lib/alerting.js           webhook alerts with de-duplication
public/                   dashboard (Tailwind, vis-network)
eval/                     environment-classification benchmark
data/                     runtime state (snapshots, audit log, CMDB baseline)
```

---

## How the six tasks are covered

| Task | What VajraTrace does | Not covered yet |
|---|---|---|
| **1. Discovery and attribution** | Subdomains from certificate transparency (crt.sh), HackerTarget, Wayback Machine and AlienVault OTX. DNS records, SPF/DMARC, IP, ASN and cloud provider, CDN/WAF, DNS provider, TLS. Dead hostnames are separated as historical. Attribution against an editable CMDB baseline marks shadow assets. | Open-port scanning, certificate history |
| **2. Environment and APIs** | Environment (Production, UAT, QA, Development, Testing, Sandbox) from rules plus AI. REST, GraphQL and SOAP endpoints extracted from page HTML and first-party JS bundles, OpenAPI/Swagger probing, API hostnames from discovery. APIs missing from a published spec are flagged as shadow APIs. | Active authentication testing (auth type is inferred) |
| **3. Technology and CVEs** | Servers, frameworks, languages, JS libraries and cloud with product, version, evidence and confidence. JS libraries are matched to CVEs via OSV.dev, enriched with CVSS (NVD), EPSS (FIRST.org) and CISA KEV. AI checks whether the vulnerable function appears in the site's own code. | CVEs for server software (nginx, PHP), self-hosted libraries |
| **4. Third parties and attack paths** | Cloud, DNS, CDN, mail, payment, analytics and open-source components. Unknown vendors are identified by AI (labelled "AI-inferred"). Attack paths: vulnerable library, scripts without Subresource Integrity, email spoofing, DNS control plane. | CRM/HR platform discovery beyond what the page references |
| **5. Prioritisation and monitoring** | Per-finding ranking from five factors plus confidence. Drift detection for new subdomains, added/removed scripts, header regressions and TLS degradation. Manual and 30-second auto-scan, SOC webhook alerts with 10-minute de-duplication. | Scheduled multi-target monitoring |
| **6. Dashboard and graph** | Executive KPIs, "Fix This First", tabbed inventories, interactive attack-surface graph (organisation, assets, APIs, vendors, CVEs), JSON evidence export and print-to-PDF audit pack. | Technology nodes in the graph |

---

## AI/ML: what is AI, what is rules

| Capability | Method |
|---|---|
| Asset attribution and environment classification | Rules, then Gemini over observed signals (hostname, CNAME, page title, redirect, login form). |
| CVE applicability and false-positive reduction | Advisory text (OSV.dev) goes to Gemini to extract vulnerable function names. The site's own code is searched for them. Not used means lower priority, never "safe". |
| Technology identification | Deterministic signatures with confidence. |
| Dependency discovery | Known-vendor table, then Gemini for unknown hostnames. |
| Attack-path analysis | Deterministic chains built from CVEs, vendors, DNS and email posture. |
| Risk narrative and remediation | Gemini, restricted to the verified scan evidence. |
| Risk ranking | Deterministic by design, so results are reproducible and explainable. |

**Guard rails**

- Website content is treated as untrusted data in every prompt.
- Every AI verdict must cite signals that were actually observed; otherwise it is rejected.
- AI can raise an asset to non-production but can never remove a rule-based warning.
- AI-inferred vendors are capped at 85% confidence and labelled.
- If the API key is missing or Gemini fails, rule-based results are used.

### Environment-classification benchmark

`npm run eval` compares methods on 40 **hand-written** hostnames (21 non-production), including names that fool rules (`qa-help`, `dev-docs`) and hosts that only signals reveal (`portal2` with a "UAT Login" title). It is a benchmark, not a measurement of real-world accuracy.

| Method | Exact environment | Non-prod precision | Non-prod recall | Non-prod F1 |
|---|---|---|---|---|
| Rules only | 73% | 75% | 71% | 73% |
| AI only | 78% | 86% | 86% | 86% |
| Rules + AI (deployed) | 83% | 79% | 90% | 84% |

The deployed combination favours recall: it never hides a rule-based warning, so some false alarms remain. Two hosts with no observable signals (`app4`, `v2`) cannot be recovered by any method.

---

## Risk prioritisation

`priority = (0.25 x severity + 0.25 x exploitability + 0.20 x exposure + 0.15 x asset criticality + 0.15 x business importance) x 10`, scaled down for low-confidence evidence. Each factor is 0 to 10 and is shown next to the finding. The weights are our own choice, not taken from a standard.

---

## Safety and scope

- **Authorised targets only.** Requests pass an allowlist and hostname validation. Blocked requests return HTTP 403 and are written to an audit log.
- **Passive-first, low-intrusion.** Public data sources, DNS, a TLS handshake, the home page, up to five first-party scripts and three well-known API-document paths. No port scanning, no exploitation, no authentication attempts.
- **Data sent to Gemini:** hostnames, observed page titles and headings, redirect targets and advisory text. Not credentials or customer data.
- The **Mock Bank** is a local sandbox; its cloud and DNS data is simulated and labelled as such.

---

## Known limitations

- Only the home page of the scanned domain is analysed for technology, TLS and CVEs; discovered subdomains are classified but not deeply fingerprinted.
- CVE mapping covers JavaScript libraries referenced by versioned absolute URLs. Server-side software versions are detected but not mapped to CVEs.
- "Vulnerable function not observed" is not proof of safety (code may load on other pages).
- API authentication is inferred from naming and not tested.
- Public discovery sources rate-limit and time out; results vary between runs.
- The prototype dashboard has no user authentication and stores state in local JSON files.
- Confidence scores for rule-based findings are fixed heuristics, not calibrated probabilities.

## Future scope

Fingerprint and scan every live subdomain, port and certificate inventory, CPE-based CVE mapping for server software, authenticated API testing in a permitted sandbox, a persistent database, role-based access, and a calibrated confidence model trained on analyst feedback.

---

Team Zerythron Hack's
