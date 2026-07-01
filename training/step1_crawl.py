import os, json, time, requests
from selenium import webdriver
from selenium.webdriver.chrome.options import Options
from selenium.webdriver.chrome.service import Service
from selenium.common.exceptions import TimeoutException, WebDriverException

OUTPUT_DIR  = "data/raw_pages"
TRANCO_URL  = "https://tranco-list.eu/top-1m.csv.zip"
MAX_SITES   = 1000
TIMEOUT_SEC = 20
DELAY_SEC   = 0.5
DRIVER_PATH = r"C:\Users\brian\Desktop\phishingguard\training\chromedriver-win64\chromedriver.exe"

os.makedirs(OUTPUT_DIR, exist_ok=True)

def get_tranco_domains(n=MAX_SITES):
    import zipfile, io
    print("Downloading Tranco list...")
    r = requests.get(TRANCO_URL, timeout=30)
    z = zipfile.ZipFile(io.BytesIO(r.content))
    with z.open("top-1m.csv") as f:
        lines = f.read().decode().splitlines()
    domains = []
    for line in lines[:n]:
        parts = line.split(",")
        if len(parts) == 2:
            domains.append(parts[1].strip())
    print(f"  Got {len(domains)} domains")
    return domains

def make_driver():
    opts = Options()
    opts.add_argument("--headless=new")
    opts.add_argument("--no-sandbox")
    opts.add_argument("--disable-dev-shm-usage")
    opts.add_argument("--disable-gpu")
    opts.add_argument("--window-size=1280,800")
    opts.add_argument("--user-agent=Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0.0.0 Safari/537.36")
    service = Service(DRIVER_PATH)
    driver  = webdriver.Chrome(service=service, options=opts)
    driver.set_page_load_timeout(TIMEOUT_SEC)
    return driver

def crawl_site(driver, domain):
    for scheme in ["https", "http"]:
        url = f"{scheme}://{domain}"
        try:
            driver.get(url)
            time.sleep(1.0)
            html = driver.page_source
            if len(html) < 500:
                continue
            return {"url": driver.current_url, "domain": domain, "html": html, "title": driver.title, "status": "ok"}
        except TimeoutException:
            try:
                html = driver.page_source
                if html and len(html) > 500:
                    return {"url": driver.current_url, "domain": domain, "html": html, "title": driver.title, "status": "ok"}
            except Exception:
                pass
            continue
        except WebDriverException:
            continue
    return {"url": f"https://{domain}", "domain": domain, "status": "error"}

def main():
    domains = get_tranco_domains()
    driver  = make_driver()
    ok, skip, fail = 0, 0, 0
    for i, domain in enumerate(domains, 1):
        out_path = os.path.join(OUTPUT_DIR, f"{domain.replace('.', '_')}.json")
        if os.path.exists(out_path):
            ok += 1
            skip += 1
            continue
        print(f"[{i:4d}/{len(domains)}] {domain}", end="  ", flush=True)
        result = crawl_site(driver, domain)
        if result["status"] == "ok":
            with open(out_path, "w", encoding="utf-8") as f:
                json.dump(result, f, ensure_ascii=False)
            print("✓")
            ok += 1
        else:
            print("✗")
            fail += 1
        time.sleep(DELAY_SEC)
        if i % 150 == 0:
            try:
                driver.quit()
            except Exception:
                pass
            driver = make_driver()
            print(f"  --- driver restarted (saved so far: {ok - skip}) ---")
    try:
        driver.quit()
    except Exception:
        pass
    print(f"\nDone. {ok} total saved ({ok-skip} new this run), {fail} failed.")

if __name__ == "__main__":
    main()
