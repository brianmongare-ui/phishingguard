import os, re, json, math, warnings
import numpy as np, pandas as pd, joblib, requests
from urllib.parse import urlparse
from bs4 import BeautifulSoup
from sklearn.metrics import roc_auc_score, roc_curve, confusion_matrix
warnings.filterwarnings("ignore")

MODEL_PATH  = "data/model.joblib"
SCALER_PATH = "data/scaler.joblib"
THRESHOLD_F = "data/threshold.json"
EVAL_CSV    = "data/eval_urls.csv"

with open(THRESHOLD_F) as f:
    meta = json.load(f)
FEATURE_COLS = meta["feature_cols"]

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
    freq={}
    for c in s: freq[c]=freq.get(c,0)+1
    n=len(s)
    return -sum((f/n)*math.log2(f/n) for f in freq.values())

def extract_features(url, html):
    try: parsed=urlparse(url)
    except: return None
    hostname=parsed.hostname or ""
    path=parsed.path or ""
    parts=hostname.split(".")
    tld=parts[-1].lower() if parts else ""
    domain=parts[-2].lower() if len(parts)>=2 else ""
    subdomain=".".join(parts[:-2]) if len(parts)>2 else ""
    brands=["paypal","apple","google","microsoft","amazon","ebay",
            "facebook","instagram","netflix","bank"]
    soup=BeautifulSoup(html,"html.parser")
    base=parsed.netloc
    all_els=soup.find_all(True)
    total=max(len(all_els),1)
    links=soup.find_all("a",href=True)
    ext=[a for a in links if urlparse(a["href"]).netloc not in ("",base)]
    text=soup.get_text(separator=" ").lower()
    kw=sum(text.count(k) for k in SUSPICIOUS_KEYWORDS)
    hidden=soup.find_all(style=re.compile(r"display\s*:\s*none|visibility\s*:\s*hidden"))
    def depth(tag,d=0):
        kids=[c for c in tag.children if hasattr(c,"children")]
        return max((depth(c,d+1) for c in kids),default=d)
    try: dd=depth(soup.body or soup)
    except: dd=10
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
        "iframe_count":len(soup.find_all("iframe")),
        "form_count":len(soup.find_all("form")),
        "hidden_element_ratio":round(len(hidden)/total,4),
        "script_count":len(soup.find_all("script")),
        "external_link_ratio":round(len(ext)/max(len(links),1),4),
        "suspicious_keyword_count":kw,"dom_depth":dd,
        "input_count":len(soup.find_all("input")),
        "password_field_count":len(soup.find_all("input",{"type":"password"})),
        "meta_refresh":int(bool(soup.find("meta",attrs={"http-equiv":re.compile("refresh",re.I)}))),
    }

def fetch(url):
    try:
        r=requests.get(url,timeout=10,allow_redirects=True,
            headers={"User-Agent":"Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/149.0"})
        return r.text, r.url
    except: return None, url

def main():
    model  = joblib.load(MODEL_PATH)
    scaler = joblib.load(SCALER_PATH)
    df     = pd.read_csv(EVAL_CSV)
    print(f"Scoring {len(df)} URLs with {len(FEATURE_COLS)} features...")

    results=[]
    for i,row in df.iterrows():
        url,label=row["url"],int(row["label"])
        print(f"  [{i+1:3d}/{len(df)}] label={label}  {url[:55]}",end="  ",flush=True)
        html,final_url=fetch(url)
        if not html or len(html)<100:
            print("✗ skip"); continue
        feats=extract_features(final_url,html)
        if not feats:
            print("✗ parse"); continue
        X=np.array([[feats.get(c,0) for c in FEATURE_COLS]])
        score=float(model.score_samples(scaler.transform(X))[0])
        results.append({"url":url,"label":label,"score":score})
        print(f"score={score:.3f}")

    df_r=pd.DataFrame(results)
    df_r.to_csv("data/scores.csv",index=False)
    print(f"\nScored {len(df_r)} URLs. Finding optimal threshold...")

    y_true=df_r["label"].values
    y_score=df_r["score"].values
    auc=roc_auc_score(y_true,-y_score)
    print(f"ROC-AUC: {auc:.3f}")

    fpr_arr,tpr_arr,thresholds=roc_curve(y_true,-y_score)
    best_tau,best_tpr,best_fpr=None,0,1
    for t,tpr_v,fpr_v in zip(thresholds,tpr_arr,fpr_arr):
        tau=-t
        if tpr_v>=0.80 and fpr_v<best_fpr:
            best_tau,best_tpr,best_fpr=tau,tpr_v,fpr_v

    if best_tau is not None:
        print(f"\nBest threshold meeting TPR>=80%:")
        print(f"  tau={best_tau:.4f}  TPR={best_tpr*100:.1f}%  FPR={best_fpr*100:.1f}%")
        preds=(y_score<best_tau).astype(int)
        tn,fp,fn,tp=confusion_matrix(y_true,preds).ravel()
        print(f"  TP={tp}  FP={fp}  TN={tn}  FN={fn}")
        for path in ["data/threshold.json",
                     r"C:\Users\brian\Desktop\phishingguard\extension\model.json"]:
            try:
                with open(path) as f: d=json.load(f)
                d["threshold"]=best_tau
                with open(path,"w") as f:
                    json.dump(d,f,separators=(",",":") if "trees" in d else None,
                              indent=None if "trees" in d else 2)
                print(f"  Updated {path}")
            except Exception as e: print(f"  Could not update {path}: {e}")
    else:
        print("\nNo threshold meets TPR>=80% and FPR<=10%")

    print("\nThreshold sweep:")
    for tau in [-0.35,-0.38,-0.40,-0.42,-0.45,-0.48,-0.50]:
        preds=(y_score<tau).astype(int)
        cm=confusion_matrix(y_true,preds)
        if cm.shape==(2,2):
            tn,fp,fn,tp=cm.ravel()
            tpr=tp/(tp+fn) if (tp+fn)>0 else 0
            fpr=fp/(fp+tn) if (fp+tn)>0 else 0
            print(f"  tau={tau:.2f}  TPR={tpr*100:.1f}%  FPR={fpr*100:.1f}%  TP={tp}  FP={fp}  TN={tn}  FN={fn}")

if __name__ == "__main__":
    main()
