import requests
from bs4 import BeautifulSoup
import json
import os
import time
import argparse

def scrape_cert_cc(limit):
    url = "https://www.kb.cert.org/vuls/"
    headers = {'User-Agent': 'Mozilla/5.0'}
    
    print(f"Mengambil {limit} advisories dari CERT/CC...")
    time.sleep(1) 
    
    try:
        response = requests.get(url, headers=headers)
        response.raise_for_status()
        
        soup = BeautifulSoup(response.text, 'html.parser')
        advisories = []
        
        items = soup.select('div.vulnerability-item')[:limit]
        
        for item in items:
            title_tag = item.find('a')
            date_tag = item.find('span', class_='date')
            
            advisories.append({
                "title": title_tag.text.strip() if title_tag else "No Title",
                "date": date_tag.text.strip() if date_tag else "N/A",
                "url": "https://www.kb.cert.org" + title_tag['href'] if title_tag else "N/A"
            })
            
        return advisories
    except Exception as e:
        print(f"Error saat scraping: {e}")
        return []

def scrape_nvd(limit):
    # Menggunakan API NVD versi 2.0 untuk mendapatkan CVE terbaru
    url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage={limit}&startIndex=0"
    headers = {
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36',
        'Accept': 'application/json',
        'Accept-Language': 'en-US,en;q=0.9',
    }
    
    print(f"Mengambil {limit} CVE dari NVD...")
    time.sleep(1)  # Jeda untuk menghormati rate limit
    
    try:
        response = requests.get(url, headers=headers)
        response.raise_for_status()
        
        data = response.json()
        advisories = []
        
        for item in data.get('vulnerabilities', []):
            cve = item['cve']
            advisories.append({
                "title": cve['id'],
                "date": cve['published'],
                "url": f"https://nvd.nist.gov/vuln/detail/{cve['id']}",
                "description": cve['descriptions'][0]['value'] if cve['descriptions'] else "N/A"
            })
            
        return advisories
    except Exception as e:
        print(f"Error saat scraping NVD: {e}")
        return []

def main():
    parser = argparse.ArgumentParser(description="Web Scraper untuk Advisori Keamanan")
    parser.add_argument("--source", required=True, help="Sumber advisori (nvd/cert)")
    parser.add_argument("--limit", type=int, default=20, help="Jumlah maksimal data")
    args = parser.parse_args()

    if args.source.lower() == "cert":
        data = scrape_cert_cc(args.limit)
    elif args.source.lower() == "nvd":
        data = scrape_nvd(args.limit)
    else:
        print("Sumber tidak didukung. Gunakan 'nvd' atau 'cert'.")
        return
    
    os.makedirs('outputs', exist_ok=True)
    
    with open('outputs/scraped_alerts.json', 'w') as f:
        json.dump(data, f, indent=4)
        
    print(f"Berhasil menyimpan {len(data)} data ke outputs/scraped_alerts.json")

if __name__ == "__main__":
    main()