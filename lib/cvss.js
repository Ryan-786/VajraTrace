// NVD API se asli CVSS base score laata hai (cache ke saath)
const cvssCache = new Map();

async function getCvss(cveId) {
  if (!cveId || !cveId.startsWith('CVE-')) return null;
  if (cvssCache.has(cveId)) return cvssCache.get(cveId);

  try {
    const res = await fetch(
      `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=${encodeURIComponent(cveId)}`,
      {
        headers: process.env.NVD_API_KEY ? { apiKey: process.env.NVD_API_KEY } : {},
        signal: AbortSignal.timeout(8000)
      }
    );
    if (!res.ok) return null;

    const metrics = (await res.json()).vulnerabilities?.[0]?.cve?.metrics;
    const list = metrics?.cvssMetricV31 || metrics?.cvssMetricV30 || metrics?.cvssMetricV2;
    const best = list?.find((m) => m.type === 'Primary') || list?.[0];
    const score = best?.cvssData?.baseScore ?? null;

    if (score !== null) cvssCache.set(cveId, score);
    return score;
  } catch {
    return null;
  }
}

module.exports = { getCvss };