import pandas as pd, json, math, re, numpy as np, joblib
from urllib.parse import urlparse

SUSPICIOUS_TLDS = {
    "sbs","xyz","top","click","club","online","site","store","live",
    "shop","cc","tk","ml","ga","cf","gq","pw","rest","fun"
}
LEGIT_PLATFORMS = {"webflow.io","weebly.com","wix.com","wordpress.com",
                   "squarespace.com","github.io","netlify.app"}

def shannon_entropy(s):
    if not s: return 0.0
    freq={}
    for c in s: freq[c]=freq.get(c,0)+1
    n=len(s)
    return -sum((f/n)*math.log2(f/n) for f in freq.values())

FEATURE_COLS = [
    "url_length","url_entropy","dot_count","special_char_count",
    "subdomain_count","ip_in_url","has_https","has_port",
    "digit_ratio_domain","domain_entropy","hyphen_count","suspicious_tld",
    "on_legit_platform","path_depth","url_digit_count","brand_in_subdomain",
    "iframe_count","form_count","hidden_element_ratio","script_count",
    "external_link_ratio","suspicious_keyword_count","dom_depth",
    "input_count","password_field_count","meta_refresh"
]

def url_feats(url):
    try: parsed=urlparse(url)
    except: return {}
    hostname=parsed.hostname or ""
    path=parsed.path or ""
    parts=hostname.split(".")
    tld=parts[-1].lower() if parts else ""
    domain=parts[-2].lower() if len(parts)>=2 else ""
    subdomain=".".join(parts[:-2]) if len(parts)>2 else ""
    brands=["paypal","apple","google","microsoft","amazon","ebay","facebook","instagram","netflix","bank"]
    return {
        "url_length":len(url),"url_entropy":round(shannon_entropy(url),4),
        "dot_count":url.count("."),"special_char_count":sum(url.count(c) for c in "@?%=&-_"),
        "subdomain_count":max(0,len(parts)-2),
        "ip_in_url":int(bool(re.match(r"^\d{1,3}(\.\d{1,3}){3}$",hostname))),
        "has_https":int(parsed.scheme=="https"),"has_port":int(bool(parsed.port)),
        "digit_ratio_domain":round(sum(c.isdigit() for c in domain)/max(len(domain),1),4),
        "domain_entropy":round(shannon_entropy(domain),4),
        "hyphen_count":domain.count("-"),
        "suspicious_tld":int(tld in SUSPICIOUS_TLDS),
        "on_legit_platform":int(any(hostname.endswith(p) for p in LEGIT_PLATFORMS)),
        "path_depth":len([p for p in path.split("/") if p]),
        "url_digit_count":sum(c.isdigit() for c in url),
        "brand_in_subdomain":int(any(b in subdomain.lower() for b in brands)),
        "iframe_count":0,"form_count":0,"hidden_element_ratio":0,
        "script_count":0,"external_link_ratio":0,"suspicious_keyword_count":0,
        "dom_depth":0,"input_count":0,"password_field_count":0,"meta_refresh":0,
    }

model  = joblib.load("data/model.joblib")
scaler = joblib.load("data/scaler.joblib")
df     = pd.read_csv("data/scores.csv")

# Score the known hard phishing URLs using URL features only
hard_phish = [
    "https://telegrammz.cc/",
    "https://lobstrswallet.webflow.io/",
    "https://ssisdisoidsoidi.weebly.com/",
    "https://fytewebmail.webflow.io/",
    "https://everwlseauth.weebly.com/",
    "https://dyhcjx.com/www.smbc-card.com/login",
    "https://allegrolokalnie.rezerwacja2762.sbs/",
]

print("Hard phishing URLs — URL-only scores with new features:")
for url in hard_phish:
    feats = url_feats(url)
    X = np.array([[feats.get(c,0) for c in FEATURE_COLS]])
    score = float(model.score_samples(scaler.transform(X))[0])
    hostname = urlparse(url).hostname or ""
    platform = "LEGIT-PLATFORM" if feats["on_legit_platform"] else ""
    susp_tld  = "SUSP-TLD" if feats["suspicious_tld"] else ""
    print(f"  {score:.3f}  {hostname:40s} {platform} {susp_tld}")

print()
legit_test = ["https://google.com","https://github.com",
              "https://strathmore.edu","https://wikipedia.org"]
print("Legit URLs — URL-only scores:")
for url in legit_test:
    feats = url_feats(url)
    X = np.array([[feats.get(c,0) for c in FEATURE_COLS]])
    score = float(model.score_samples(scaler.transform(X))[0])
    print(f"  {score:.3f}  {url}")
