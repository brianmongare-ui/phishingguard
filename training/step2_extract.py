import os, re, json, math, glob
import pandas as pd
from urllib.parse import urlparse
from bs4 import BeautifulSoup

RAW_DIR = "data/raw_pages"
OUT_CSV = "data/features.csv"

SUSPICIOUS_KEYWORDS = [
    "login","signin","verify","update","secure","account","banking",
    "password","credential","confirm","paypal","ebay","amazon","apple",
    "microsoft","google"
]

SUSPICIOUS_TLDS = {
    "sbs","xyz","top","click","club","online","site","store","live",
    "shop","cc","tk","ml","ga","cf","gq","pw","rest","fun"
}

LEGIT_PLATFORMS = {"webflow.io","weebly.com","wix.com","wordpress.com",
                   "squarespace.com","github.io","netlify.app"}

def shannon_entropy(s):
    if not s: return 0.0
    freq = {}
    for c in s: freq[c]=freq.get(c,0)+1
    n=len(s)
    return -sum((f/n)*math.log2(f/n) for f in freq.values())

def extract_url_features(url):
    try: parsed = urlparse(url)
    except: return None
    hostname  = parsed.hostname or ""
    path      = parsed.path or ""
    parts     = hostname.split(".")
    tld       = parts[-1].lower() if parts else ""
    domain    = parts[-2].lower() if len(parts)>=2 else ""
    subdomain = ".".join(parts[:-2]) if len(parts)>2 else ""

    # Digit ratio in domain name
    digit_ratio = sum(c.isdigit() for c in domain) / max(len(domain),1)

    # Random-looking domain (high entropy)
    domain_entropy = shannon_entropy(domain)

    # Hyphen count in domain
    hyphen_count = domain.count("-")

    # Suspicious TLD
    susp_tld = int(tld in SUSPICIOUS_TLDS)

    # Hosted on legitimate platform (platform phishing signal)
    on_legit_platform = int(any(hostname.endswith(p) for p in LEGIT_PLATFORMS))

    # Path depth
    path_depth = len([p for p in path.split("/") if p])

    # Digit count in full URL
    url_digit_count = sum(c.isdigit() for c in url)

    # Has brand keyword in subdomain (typosquatting signal)
    brands = ["paypal","apple","google","microsoft","amazon","ebay",
              "facebook","instagram","netflix","bank"]
    brand_in_subdomain = int(any(b in subdomain.lower() for b in brands))

    return {
        # Original 8
        "url_length":         len(url),
        "url_entropy":        round(shannon_entropy(url),4),
        "dot_count":          url.count("."),
        "special_char_count": sum(url.count(c) for c in "@?%=&-_"),
        "subdomain_count":    max(0,len(parts)-2),
        "ip_in_url":          int(bool(re.match(r"^\d{1,3}(\.\d{1,3}){3}$",hostname))),
        "has_https":          int(parsed.scheme=="https"),
        "has_port":           int(bool(parsed.port)),
        # New 8
        "digit_ratio_domain": round(digit_ratio,4),
        "domain_entropy":     round(domain_entropy,4),
        "hyphen_count":       hyphen_count,
        "suspicious_tld":     susp_tld,
        "on_legit_platform":  on_legit_platform,
        "path_depth":         path_depth,
        "url_digit_count":    url_digit_count,
        "brand_in_subdomain": brand_in_subdomain,
    }

def dom_depth(soup):
    def depth(tag,d=0):
        kids=[c for c in tag.children if hasattr(c,"children")]
        return max((depth(c,d+1) for c in kids),default=d)
    try: return depth(soup.body or soup)
    except: return 10

def extract_dom_features(html, page_url):
    soup = BeautifulSoup(html,"html.parser")
    base = urlparse(page_url).netloc
    all_els = soup.find_all(True)
    total   = max(len(all_els),1)
    links   = soup.find_all("a",href=True)
    ext     = [a for a in links if urlparse(a["href"]).netloc not in ("",base)]
    text    = soup.get_text(separator=" ").lower()
    kw      = sum(text.count(k) for k in SUSPICIOUS_KEYWORDS)
    hidden  = soup.find_all(style=re.compile(r"display\s*:\s*none|visibility\s*:\s*hidden"))
    return {
        "iframe_count":             len(soup.find_all("iframe")),
        "form_count":               len(soup.find_all("form")),
        "hidden_element_ratio":     round(len(hidden)/total,4),
        "script_count":             len(soup.find_all("script")),
        "external_link_ratio":      round(len(ext)/max(len(links),1),4),
        "suspicious_keyword_count": kw,
        "dom_depth":                dom_depth(soup),
        "input_count":              len(soup.find_all("input")),
        "password_field_count":     len(soup.find_all("input",{"type":"password"})),
        "meta_refresh":             int(bool(soup.find("meta",attrs={"http-equiv":re.compile("refresh",re.I)}))),
    }

def process_file(path):
    with open(path,encoding="utf-8") as f: data=json.load(f)
    if data.get("status")!="ok": return None
    html=data.get("html",""); url=data.get("url","")
    if not html or not url: return None
    try:
        row={"url":url}
        row.update(extract_url_features(url))
        row.update(extract_dom_features(html,url))
        return row
    except Exception as e:
        print(f"  Error on {url}: {e}")
        return None

def main():
    files=glob.glob(os.path.join(RAW_DIR,"*.json"))
    print(f"Processing {len(files)} crawled pages...")
    rows=[]
    for i,path in enumerate(files,1):
        row=process_file(path)
        if row: rows.append(row)
        if i%100==0: print(f"  {i}/{len(files)} done, {len(rows)} valid rows")
    df=pd.DataFrame(rows)
    os.makedirs(os.path.dirname(OUT_CSV),exist_ok=True)
    df.to_csv(OUT_CSV,index=False)
    print(f"\n✓ Saved {len(df)} rows x {len(df.columns)} columns -> {OUT_CSV}")
    print(f"  Features: {[c for c in df.columns if c != 'url']}")

if __name__ == "__main__":
    main()
