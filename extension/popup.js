/**
 * popup.js — PhishingGuard extension popup logic
 */

function escapeHtml(str) {
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;");
}

async function getCurrentTab() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  return tab;
}

async function getStorage(keys) {
  return new Promise(res => chrome.storage.local.get(keys, res));
}

function setStatus(icon, label, subText) {
  document.getElementById("status-icon").textContent  = icon;
  document.getElementById("status-label").textContent = label;
  document.getElementById("status-url").textContent   = subText;
}

function renderWhitelist(whitelist) {
  const el = document.getElementById("whitelist-list");
  if (!whitelist.length) {
    el.innerHTML = '<span class="empty">None added yet.</span>';
    return;
  }
  el.innerHTML = whitelist.map(domain => `
    <div class="whitelist-item">
      <span>🌐 ${escapeHtml(domain)}</span>
      <button class="btn-remove" data-domain="${escapeHtml(domain)}">Remove</button>
    </div>
  `).join("");

  el.querySelectorAll(".btn-remove").forEach(btn => {
    btn.addEventListener("click", () => removeDomain(btn.dataset.domain));
  });
}

function renderLog(log) {
  const el = document.getElementById("log-list");
  if (!log.length) {
    el.innerHTML = '<span class="empty">No recent activity.</span>';
    return;
  }
  el.innerHTML = log.map(entry => {
    const badge = entry.isPhishing
      ? '<span class="badge-phish">⚠ Phishing</span>'
      : '<span class="badge-safe">✓ Safe</span>';
    const shortUrl = entry.url.replace(/^https?:\/\//, "").substring(0, 40);
    return `
      <div class="log-item">
        <span class="log-url" title="${escapeHtml(entry.url)}">${escapeHtml(shortUrl)}</span>
        ${badge}
      </div>`;
  }).join("");
}

async function removeDomain(domain) {
  const data = await getStorage("whitelist");
  const whitelist = (data.whitelist || []).filter(d => d !== domain);
  await new Promise(res => chrome.storage.local.set({ whitelist }, res));
  renderWhitelist(whitelist);
}

async function addDomain(domain) {
  domain = domain.trim().replace(/^https?:\/\//, "").split("/")[0];
  if (!domain) return;
  const data = await getStorage("whitelist");
  const whitelist = data.whitelist || [];
  if (!whitelist.includes(domain)) {
    whitelist.push(domain);
    await new Promise(res => chrome.storage.local.set({ whitelist }, res));
  }
  renderWhitelist(whitelist);
  document.getElementById("new-domain").value = "";
}

async function init() {
  const tab = await getCurrentTab();
  let domain = "";
  try { domain = new URL(tab.url).hostname; } catch {}

  // Get stored data
  const data = await getStorage(["log", "whitelist"]);
  const log       = data.log       || [];
  const whitelist = data.whitelist || [];

  // Show status for current tab
  if (whitelist.includes(domain)) {
    setStatus("✅", "Site is trusted", domain);
  } else {
    const recent = log.find(e => {
      try { return new URL(e.url).hostname === domain; } catch { return false; }
    });
    if (recent) {
      if (recent.isPhishing) {
        setStatus("⚠️", "Flagged as suspicious", domain);
      } else {
        setStatus("✅", "Site appears safe", domain);
      }
    } else {
      setStatus("🔍", "Not yet analysed", domain);
    }
  }

  renderWhitelist(whitelist);
  renderLog(log);

  // Button listeners
  document.getElementById("btn-add").addEventListener("click", () => {
    addDomain(document.getElementById("new-domain").value);
  });
  document.getElementById("new-domain").addEventListener("keydown", e => {
    if (e.key === "Enter") addDomain(e.target.value);
  });
  document.getElementById("clear-log").addEventListener("click", async (e) => {
    e.preventDefault();
    await new Promise(res => chrome.storage.local.set({ log: [] }, res));
    renderLog([]);
  });
}

document.addEventListener("DOMContentLoaded", init);
