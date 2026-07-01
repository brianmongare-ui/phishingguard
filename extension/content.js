(function () {
  "use strict";

  const FEATURE_COLS = [
    "url_length","url_entropy","dot_count","special_char_count",
    "subdomain_count","ip_in_url","has_https","has_port",
    "digit_ratio_domain","domain_entropy","hyphen_count","suspicious_tld",
    "on_legit_platform","path_depth","url_digit_count","brand_in_subdomain",
    "iframe_count","form_count","hidden_element_ratio","script_count",
    "external_link_ratio","suspicious_keyword_count","dom_depth",
    "input_count","password_field_count","meta_refresh"
  ];

  const SUSPICIOUS_KEYWORDS = [
    "login","signin","verify","update","secure","account","banking",
    "password","credential","confirm","paypal","ebay","amazon","apple",
    "microsoft","google"
  ];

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

  function shannonEntropy(str) {
    const freq = {};
    for (const c of str) freq[c] = (freq[c]||0) + 1;
    const n = str.length;
    return -Object.values(freq).reduce((s,f) => s+(f/n)*Math.log2(f/n), 0);
  }

  function extractURLFeatures(url) {
    let parsed;
    try { parsed = new URL(url); } catch { return null; }
    const hostname  = parsed.hostname;
    const parts     = hostname.split(".");
    const tld       = parts[parts.length-1].toLowerCase();
    const domain    = parts.length>=2 ? parts[parts.length-2].toLowerCase() : "";
    const subdomain = parts.length>2  ? parts.slice(0,-2).join(".").toLowerCase() : "";
    const path      = parsed.pathname;
    const ipPattern = /^\d{1,3}(\.\d{1,3}){3}$/;
    return {
      url_length:          url.length,
      url_entropy:         shannonEntropy(url),
      dot_count:           (url.match(/\./g)||[]).length,
      special_char_count:  [...url].filter(c=>"@?%=&-_".includes(c)).length,
      subdomain_count:     Math.max(0,parts.length-2),
      ip_in_url:           ipPattern.test(hostname) ? 1 : 0,
      has_https:           parsed.protocol==="https:" ? 1 : 0,
      has_port:            parsed.port ? 1 : 0,
      digit_ratio_domain:  domain.length ? [...domain].filter(c=>/\d/.test(c)).length/domain.length : 0,
      domain_entropy:      shannonEntropy(domain),
      hyphen_count:        (domain.match(/-/g)||[]).length,
      suspicious_tld:      SUSPICIOUS_TLDS.has(tld) ? 1 : 0,
      on_legit_platform:   LEGIT_PLATFORMS.some(p=>hostname.endsWith(p)) ? 1 : 0,
      path_depth:          path.split("/").filter(p=>p).length,
      url_digit_count:     [...url].filter(c=>/\d/.test(c)).length,
      brand_in_subdomain:  BRANDS.some(b=>subdomain.includes(b)) ? 1 : 0,
    };
  }

  function domDepth(el, d=0) {
    const kids=[...(el.children||[])];
    if (!kids.length) return d;
    return Math.max(...kids.map(k=>domDepth(k,d+1)));
  }

  function extractDOMFeatures(url) {
    let baseDomain="";
    try { baseDomain=new URL(url).hostname; } catch {}
    const allEls   =document.querySelectorAll("*");
    const total    =Math.max(allEls.length,1);
    const allLinks =document.querySelectorAll("a[href]");
    let extLinks=0;
    for (const a of allLinks) {
      try { const h=new URL(a.href).hostname; if(h&&h!==baseDomain) extLinks++; } catch {}
    }
    let hiddenCount=0;
    for (const el of allEls) {
      const s=window.getComputedStyle(el);
      if (s.display==="none"||s.visibility==="hidden") hiddenCount++;
    }
    const pageText=document.body ? document.body.innerText.toLowerCase() : "";
    const kwCount =SUSPICIOUS_KEYWORDS.reduce((n,kw)=>n+(pageText.split(kw).length-1),0);
    const metaRefresh=document.querySelector('meta[http-equiv="refresh"],meta[http-equiv="Refresh"]') ? 1 : 0;
    return {
      iframe_count:             document.querySelectorAll("iframe").length,
      form_count:               document.querySelectorAll("form").length,
      hidden_element_ratio:     hiddenCount/total,
      script_count:             document.querySelectorAll("script").length,
      external_link_ratio:      extLinks/Math.max(allLinks.length,1),
      suspicious_keyword_count: kwCount,
      dom_depth:                domDepth(document.documentElement),
      input_count:              document.querySelectorAll("input").length,
      password_field_count:     document.querySelectorAll("input[type=password]").length,
      meta_refresh:             metaRefresh,
    };
  }

  function buildFeatureVector(feats) {
    return FEATURE_COLS.map(col=>{
      const v=feats[col];
      return (v===undefined||v===null||isNaN(v)) ? 0 : Number(v);
    });
  }

  function showWarning(score, domain, reason) {
    const old=document.getElementById("pg-overlay");
    if (old) old.remove();
    const reasonText = reason==="suspicious_url"
      ? "This URL has characteristics commonly associated with phishing."
      : reason==="platform_hosted"
      ? "This site is hosted on a platform commonly abused for phishing."
      : "PhishingGuard detected structural anomalies on this page.";
    const overlay=document.createElement("div");
    overlay.id="pg-overlay";
    overlay.style.cssText=`
      position:fixed;top:0;left:0;right:0;z-index:2147483647;
      background:#b91c1c;color:#fff;
      font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;
      font-size:15px;padding:14px 20px;
      display:flex;align-items:center;gap:16px;
      box-shadow:0 4px 16px rgba(0,0,0,0.35);
    `;
    overlay.innerHTML=`
      <span style="font-size:24px;flex-shrink:0">⚠️</span>
      <div style="flex:1">
        <strong>Warning: This website appears suspicious</strong><br>
        <span style="font-size:13px;opacity:0.9">${reasonText} (Score: ${score.toFixed(3)})</span>
      </div>
      <label style="display:flex;align-items:center;gap:6px;font-size:13px;cursor:pointer">
        <input type="checkbox" id="pg-trust"> Trust this site
      </label>
      <button id="pg-go-back" style="background:#fff;color:#b91c1c;border:none;
        padding:8px 16px;border-radius:6px;font-weight:600;cursor:pointer;font-size:14px;">
        Go Back</button>
      <button id="pg-proceed" style="background:transparent;color:#fff;
        border:2px solid rgba(255,255,255,0.6);padding:8px 16px;border-radius:6px;
        font-weight:600;cursor:pointer;font-size:14px;">
        Proceed Anyway</button>
    `;
    document.documentElement.prepend(overlay);
    document.getElementById("pg-go-back").addEventListener("click",()=>{
      const trust=document.getElementById("pg-trust").checked;
      if(trust) chrome.runtime.sendMessage({type:"ADD_TO_WHITELIST",domain});
      chrome.runtime.sendMessage({type:"LOG_EVENT",url:location.href,score,isPhishing:true,decision:"go_back",reason});
      history.back();
    });
    document.getElementById("pg-proceed").addEventListener("click",()=>{
      const trust=document.getElementById("pg-trust").checked;
      if(trust) chrome.runtime.sendMessage({type:"ADD_TO_WHITELIST",domain});
      chrome.runtime.sendMessage({type:"LOG_EVENT",url:location.href,score,isPhishing:true,decision:"proceed",reason});
      overlay.remove();
    });
  }

  async function run() {
    const url=location.href;
    let domain;
    try { domain=new URL(url).hostname; } catch { return; }
    if (!url.startsWith("http")) return;
    const wlResp=await new Promise(res=>
      chrome.runtime.sendMessage({type:"CHECK_WHITELIST",domain},res));
    if (wlResp&&wlResp.whitelisted) {
      console.log("[PhishingGuard] Whitelisted:",domain); return;
    }
    let features;
    try {
      const urlFeats=extractURLFeatures(url);
      if (!urlFeats) return;
      features=buildFeatureVector({...urlFeats,...extractDOMFeatures(url)});
    } catch(e) {
      console.error("[PhishingGuard] Feature extraction error:",e); return;
    }
    const start=performance.now();
    const resp=await new Promise(res=>
      chrome.runtime.sendMessage({type:"SCORE_PAGE",features,url},res));
    const latency=performance.now()-start;
    if (!resp||resp.error) { console.warn("[PhishingGuard] Scoring failed:",resp?.error); return; }
    console.log(`[PhishingGuard] ${domain}  score=${resp.score.toFixed(3)}  phishing=${resp.isPhishing}  risk=${resp.urlRisk}  reason=${resp.reason}  latency=${latency.toFixed(0)}ms`);
    if (resp.isPhishing) {
      showWarning(resp.score,domain,resp.reason);
      chrome.runtime.sendMessage({type:"LOG_EVENT",url,score:resp.score,isPhishing:true,decision:"warning_shown",reason:resp.reason});
    } else {
      chrome.runtime.sendMessage({type:"LOG_EVENT",url,score:resp.score,isPhishing:false,decision:"allowed"});
    }
  }

  if (document.readyState==="loading") {
    document.addEventListener("DOMContentLoaded",run);
  } else { run(); }
})();
