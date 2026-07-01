import os, re, json, math, time, warnings
import numpy as np, pandas as pd, joblib
import requests
from urllib.parse import urlparse
from bs4 import BeautifulSoup
from selenium import webdriver
from selenium.webdriver.chrome.options import Options
from selenium.webdriver.chrome.service import Service
from selenium.common.exceptions import TimeoutException, WebDriverException
from sklearn.metrics import confusion_matrix, classification_report, roc_auc_score, roc_curve
warnings.filterwarnings("ignore")

EVAL_CSV    = "data/eval_urls.csv"
MODEL_PATH  = "data/model.joblib"
SCALER_PATH = "data/scaler.joblib"
THRESHOLD_F = "data/threshold.json"
REPORT_OUT  = "data/evaluation_report.json"
DRIVER_PATH = r"C:\Users\brian\Desktop\phishingguard\training\chromedriver-win64\chromedriver.exe"
TIMEOUT     = 15

FEATURE_COLS = [
    "url_length","url_entropy","dot_count","special_char_count",
    "subdomain_count","ip_in_url","has_https","has_port",
    "iframe_count","form_count","hidden_element_ratio","script_count",
    "external_link_ratio","suspicious_keyword_count","dom_depth",
    "input_count","password_field_count","meta_refresh"
]

SUSPICIOUS_KEYWORDS = [
    "login","signin","verify","update","secure","account",
    "banking","password","credential","confirm","paypal",
    "ebay","amazon","apple","microsoft","google"
]

def shannon_entropy(s):
    if not s: return 0.0
    freq = {}
    for c in s: freq[c] = freq.get(c,0)+1
    n = len(s)
    return -sum((f/n)*math.log2(f/n) for f in freq.values())

def extract_url_features(url):
    try: parsed = urlparse(url)
    except: return None
    hostname = parsed.hostname or ""
    return {
        "url_length":         len(url),
        "url_entropy":        round(shannon_entropy(url),4),
        "dot_count":          url.count("."),
        "special_char_count": sum(url.count(c) for c in ["@","?","%","=","&","-","_"]),
        "subdomain_count":    max(0, len(hostname.split("."))-2),
        "ip_in_url":          int(bool(__import__("re").match(r"^\d{1,3}(\.\d{1,3}){3}$",hostname))),
        "has_https":          int(parsed.scheme=="https"),
        "has_port":           int(bool(parsed.port)),
    }

def dom_depth(soup):
    def depth(tag, d=0):
        kids = [c for c in tag.children if hasattr(c,"children")]
        return max((depth(c,d+1) for c in kids), default=d)
    try: return depth(soup.body or soup)
    except: return 10

def extract_dom_features(html, url):
    soup = BeautifulSoup(html, "html.parser")
    base = urlparse(url).netloc
    all_els = soup.find_all(True)
    total   = max(len(all_els),1)
    links   = soup.find_all("a", href=True)
    ext     = [a for a in links if urlparse(a["href"]).netloc not in ("",base)]
    text    = soup.get_text(separator=" ").lower()
    kw      = sum(text.count(k) for k in SUSPICIOUS_KEYWORDS)
    hidden  = soup.find_all(style=__import__("re").compile(r"display\s*:\s*none|visibility\s*:\s*hidden"))
    return {
        "iframe_count":           len(soup.find_all("iframe")),
        "form_count":             len(soup.find_all("form")),
        "hidden_element_ratio":   round(len(hidden)/total,4),
        "script_count":           len(soup.find_all("script")),
        "external_link_ratio":    round(len(ext)/max(len(links),1),4),
        "suspicious_keyword_count": kw,
        "dom_depth":              dom_depth(soup),
        "input_count":            len(soup.find_all("input")),
        "password_field_count":   len(soup.find_all("input",{"type":"password"})),
        "meta_refresh":           int(bool(soup.find("meta",attrs={"http-equiv":__import__("re").compile("refresh",__import__("re").I)}))),
    }

def make_driver():
    opts = Options()
    opts.add_argument("--headless=new")
    opts.add_argument("--no-sandbox")
    opts.add_argument("--disable-dev-shm-usage")
    opts.add_argument("--disable-gpu")
    opts.add_argument("--user-agent=Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/149.0.0.0 Safari/537.36")
    service = Service(DRIVER_PATH)
    driver  = webdriver.Chrome(service=service, options=opts)
    driver.set_page_load_timeout(TIMEOUT)
    return driver

def fetch(driver, url):
    try:
        driver.get(url)
        time.sleep(1.0)
        return driver.page_source, driver.current_url
    except:
        try: return driver.page_source, driver.current_url
        except: return None, url

def main():
    if not os.path.exists(EVAL_CSV):
        print("ERROR: data/eval_urls.csv not found"); return
    df_eval = pd.read_csv(EVAL_CSV)
    print(f"Evaluating {len(df_eval)} URLs...")
    model  = joblib.load(MODEL_PATH)
    scaler = joblib.load(SCALER_PATH)
    with open(THRESHOLD_F) as f: meta = json.load(f)
    tau    = meta["threshold"]
    driver = make_driver()
    results = []
    for i, row in df_eval.iterrows():
        url, label = row["url"], int(row["label"])
        print(f"  [{i+1:3d}/{len(df_eval)}] label={label}  {url[:60]}", end="  ", flush=True)
        try:
            html, final_url = fetch(driver, url)
            if not html or len(html) < 200:
                print("✗ empty"); continue
            feats = extract_url_features(final_url)
            if not feats:
                print("✗ url parse"); continue
            feats.update(extract_dom_features(html, final_url))
            X       = np.array([[feats.get(c,0) for c in FEATURE_COLS]])
            X_sc    = scaler.transform(X)
            score   = float(model.score_samples(X_sc)[0])
            pred    = int(score < tau)
            correct = "✓" if pred==label else "✗"
            print(f"score={score:.3f}  pred={pred}  {correct}")
            results.append({"url":url,"true_label":label,"pred_label":pred,"score":score})
        except Exception as e:
            print(f"✗ error: {str(e)[:40]}")
        if (i+1) % 100 == 0:
            try: driver.quit()
            except: pass
            driver = make_driver()
    try: driver.quit()
    except: pass

    df_res  = pd.DataFrame(results)
    y_true  = df_res["true_label"].values
    y_pred  = df_res["pred_label"].values
    y_score = df_res["score"].values
    cm      = confusion_matrix(y_true, y_pred)
    tn,fp,fn,tp = cm.ravel()
    tpr = tp/(tp+fn) if (tp+fn)>0 else 0
    fpr = fp/(fp+tn) if (fp+tn)>0 else 0
    auc = roc_auc_score(y_true, -y_score)
    print("\n"+"="*50)
    print("EVALUATION RESULTS")
    print("="*50)
    print(f"Confusion Matrix:\n  TN={tn}  FP={fp}\n  FN={fn}  TP={tp}")
    print(f"\nTPR: {tpr*100:.1f}%  (target >= 80%)")
    print(f"FPR: {fpr*100:.1f}%  (target <= 10%)")
    print(f"ROC-AUC: {auc:.3f}")
    print()
    print(classification_report(y_true, y_pred, target_names=["Legit","Phishing"]))
    report = {
        "n_evaluated":len(df_res),"threshold":tau,
        "TP":int(tp),"TN":int(tn),"FP":int(fp),"FN":int(fn),
        "TPR":round(tpr,4),"FPR":round(fpr,4),"ROC_AUC":round(auc,4),
        "target_tpr_met":bool(tpr>=0.80),"target_fpr_met":bool(fpr<=0.10),
    }
    with open(REPORT_OUT,"w") as f: json.dump(report,f,indent=2)
    print(f"Report saved -> {REPORT_OUT}")

if __name__ == "__main__":
    main()
