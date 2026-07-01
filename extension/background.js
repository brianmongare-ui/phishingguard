/**
 * background.js — PhishingGuard service worker (hybrid detection)
 */

let isoModel   = null;
let modelReady = false;

// ── Suspicious URL rules ─────────────────────────────────────────────────────

const SUSPICIOUS_TLDS = new Set([
  "sbs","xyz","top","click","club","online","site","store","live",
  "shop","cc","tk","ml","ga","cf","gq","pw","rest","fun","zip","mov"
]);

const LEGIT_PLATFORMS = [
  "webflow.io","weebly.com","wix.com","wordpress.com",
  "squarespace.com","github.io","netlify.app"
];

const BRANDS = [
  "paypal","apple","google","microsoft","amazon","ebay",
  "facebook","instagram","netflix","bank","wellsfargo",
  "chase","hsbc","barclays","lloyds"
];

function urlRiskScore(url) {
  /**
   * Returns a risk level: "high", "medium", or "clean"
   * High = flag immediately regardless of model score
   * Medium = lower the threshold for model score
   * Clean = use model score only
   */
  let parsed;
  try { parsed = new URL(url); } catch { return "clean"; }

  const hostname = parsed.hostname.toLowerCase();
  const parts    = hostname.split(".");
  const tld      = parts[parts.length - 1];
  const domain   = parts.length >= 2 ? parts[parts.length - 2] : "";
  const subdomain= parts.length > 2  ? parts.slice(0, -2).join(".") : "";
  const ipPattern= /^\d{1,3}(\.\d{1,3}){3}$/;

  // Hard rules — always flag
  if (ipPattern.test(hostname)) return "high";
  if (SUSPICIOUS_TLDS.has(tld) && !hostname.includes("google") && !hostname.includes("microsoft")) return "high";
  if (BRANDS.some(b => subdomain.includes(b))) return "high";

  // Soft rules — lower the threshold
  const onLegitPlatform = LEGIT_PLATFORMS.some(p => hostname.endsWith(p));
  if (onLegitPlatform) return "medium";
  if (domain.length > 15) return "medium";
  if ((domain.match(/-/g)||[]).length >= 2) return "medium";

  return "clean";
}

// ── Model loading ─────────────────────────────────────────────────────────────

async function loadModel() {
  try {
    const url  = chrome.runtime.getURL("model.json");
    const resp = await fetch(url);
    isoModel   = await resp.json();
    modelReady = true;
    console.log("[PhishingGuard] Model loaded.",
      "Trees:", isoModel.n_estimators, "tau:", isoModel.threshold);
  } catch (e) {
    console.error("[PhishingGuard] Failed to load model:", e);
  }
}

loadModel();

// ── Isolation Forest scoring ──────────────────────────────────────────────────

function cFactor(n) {
  if (n <= 1) return 0.0;
  if (n === 2) return 1.0;
  return 2.0 * (Math.log(n - 1.0) + 0.5772156649) - 2.0 * (n - 1.0) / n;
}

function pathLength(nodes, x, nodeId=0, depth=0) {
  const LEAF = -1;
  const node = nodes[nodeId];
  if (node.left === LEAF) return depth + cFactor(node.n_samples);
  if (x[node.feature] <= node.threshold) return pathLength(nodes, x, node.left,  depth+1);
  return pathLength(nodes, x, node.right, depth+1);
}

function anomalyScore(model, featureVector) {
  const scaled = featureVector.map(
    (v, i) => (v - model.scaler_mean[i]) / model.scaler_scale[i]
  );
  let total = 0;
  for (const tree of model.trees) total += pathLength(tree, scaled);
  const avgPL = total / model.n_estimators;
  const c     = cFactor(model.max_samples);
  return -Math.pow(2, -avgPL / c);
}

// ── Message handler ───────────────────────────────────────────────────────────

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {

  if (msg.type === "CHECK_WHITELIST") {
    chrome.storage.local.get("whitelist", (data) => {
      const whitelist = data.whitelist || [];
      sendResponse({ whitelisted: whitelist.includes(msg.domain) });
    });
    return true;
  }

  if (msg.type === "SCORE_PAGE") {
    if (!modelReady) { sendResponse({ error: "Model not ready" }); return; }
    try {
      const score    = anomalyScore(isoModel, msg.features);
      const urlRisk  = urlRiskScore(msg.url);
      let isPhishing = false;
      let reason     = "";

      if (urlRisk === "high") {
        isPhishing = true;
        reason     = "suspicious_url";
      } else if (urlRisk === "medium") {
        // Lower threshold by 0.05 for medium risk URLs
        isPhishing = score < (isoModel.threshold + 0.05);
        reason     = "platform_hosted";
      } else {
        isPhishing = score < isoModel.threshold;
        reason     = "anomaly_score";
      }

      sendResponse({
        score, isPhishing, threshold: isoModel.threshold,
        urlRisk, reason
      });
    } catch (e) {
      console.error("[PhishingGuard] Scoring error:", e);
      sendResponse({ error: e.message });
    }
    return true;
  }

  if (msg.type === "ADD_TO_WHITELIST") {
    chrome.storage.local.get("whitelist", (data) => {
      const whitelist = data.whitelist || [];
      if (!whitelist.includes(msg.domain)) {
        whitelist.push(msg.domain);
        chrome.storage.local.set({ whitelist }, () => sendResponse({ ok: true }));
      } else {
        sendResponse({ ok: true, already: true });
      }
    });
    return true;
  }

  if (msg.type === "LOG_EVENT") {
    chrome.storage.local.get("log", (data) => {
      const log = data.log || [];
      log.unshift({
        timestamp:  new Date().toISOString(),
        url:        msg.url,
        score:      msg.score,
        isPhishing: msg.isPhishing,
        decision:   msg.decision,
        reason:     msg.reason || "",
      });
      chrome.storage.local.set({ log: log.slice(0, 100) });
    });
  }

  if (msg.type === "GET_STATUS") {
    chrome.storage.local.get(["log","whitelist"], (data) => {
      sendResponse({ log: (data.log||[]).slice(0,5), whitelist: data.whitelist||[] });
    });
    return true;
  }
});
