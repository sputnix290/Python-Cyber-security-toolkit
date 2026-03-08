import subprocess
import json
import logging
import argparse
import os
from datetime import datetime

# Setup logging ke outputs/run.log
os.makedirs("outputs", exist_ok=True)
logging.basicConfig(
    filename="outputs/run.log",
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s"
)

def run_task(command, task_name):
    logging.info(f"Memulai: {task_name}")
    try:
        subprocess.run(command, check=True)
        logging.info(f"Selesai: {task_name}")
    except subprocess.CalledProcessError as e:
        logging.error(f"Gagal menjalankan {task_name}: {e}")

def generate_summary():
    try:
        with open("outputs/scan_results.json", "r") as f:
            scan_data = json.load(f)
            open_ports = [p for p in scan_data if p['status'] == 'open']
            
        with open("outputs/hashes_report.json", "r") as f:
            hash_data = json.load(f)
            
        with open("outputs/scraped_alerts.json", "r") as f:
            scrape_data = json.load(f)
            
        summary = {
            "scan_summary": {
                "open_ports_count": len(open_ports),
                "top_banners": [p['banner'] for p in open_ports if p['banner']]
            },
            "hash_report_summary": {"files_hashed": len(hash_data)},
            "scraper_summary": {
                "advisories_collected": len(scrape_data),
                "latest_title": scrape_data[0]['title'] if scrape_data else "None"
            }
        }
        
        with open("outputs/summary.json", "w") as f:
            json.dump(summary, f, indent=4)
        logging.info("Summary berhasil dibuat di outputs/summary.json")
    except Exception as e:
        logging.error(f"Gagal membuat summary: {e}")

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--ports", required=True)
    parser.add_argument("--scrape-source", default="nvd")
    parser.add_argument("--limit", type=int, default=10)
    args = parser.parse_args()

    run_task(["python", "src/scanner.py", "--host", args.host, "--ports", args.ports], "Socket Scan")
    
    run_task(["python", "src/crypto_tools.py", "report", "--dir", "./outputs", "--algo", "sha256"], "Crypto Report")
    
    run_task(["python", "src/scraper.py", "--source", args.scrape_source, "--limit", str(args.limit)], "Web Scraper")
    
    generate_summary()

if __name__ == "__main__":
    main()