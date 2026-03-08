# Python Cyber Security toolkit

Proyek ini berisi alat-alat untuk analisis keamanan siber menggunakan Python, termasuk pemindaian port, alat kriptografi, dan pengumpulan data kerentanan.

#Struktur Proyek

- `src/`: Kode sumber utama
  - `scanner.py`: Pemindai port TCP
  - `crypto_tools.py`: Alat untuk hashing dan verifikasi integritas file
  - `automate.py`: Otomasi untuk menjalankan semua alat
  - `scraper.py`: Pengumpul data kerentanan dari NVD dan CERT/CC
  - `common.py`: Fungsi umum

- `outputs/`: Hasil output dari alat-alat
  - `scan_results.json`: Hasil pemindaian port
  - `hashes_report.json`: Laporan hash file
  - `scraped_alerts.json`: Data kerentanan yang dikumpulkan
  - `summary.json`: Ringkasan hasil
  - `run.log`: Log eksekusi

#Cara Penggunaan

#Jalankan Otomasi Lengkap

```bash
python src/automate.py --host 127.0.0.1 --ports 1-1000, 3306 --scrape-source nvd --limit 10
```

#Pemindaian Port

```bash
python src/scanner.py --host 127.0.0.1 --ports 1-1000
```

#Alat Kriptografi

```bash
# Hitung hash file
python src/crypto_tools.py hash --file file.txt --algo sha256 --save

# Verifikasi integritas
python src/crypto_tools.py verify --file file.txt --algo sha256 --hash <hash_value>

# Hash semua port dari hasil scan
python src/crypto_tools.py hash-ports --file outputs/scan_results.json --algo sha256 --save

# Buat laporan hash untuk direktori
python src/crypto_tools.py report --dir outputs --algo sha256
```

#Pengumpulan Data Kerentanan

```bash
# Dari NVD
python src/scraper.py --source nvd --limit 50

# Dari CERT/CC
python src/scraper.py --source cert --limit 50
```

#Fitur

- Pemindaian Port: Mendukung range port dan daftar port campuran (contoh: 1-100,443,8080)
- Kriptografi: Hashing MD5, SHA1, SHA256 dengan penyimpanan laporan
- Pengumpulan Data: API NVD untuk CVE, scraping CERT/CC
- Otomasi: Jalankan semua alat dalam satu perintah
- Logging: Log eksekusi ke file
- Ringkasan: Buat ringkasan hasil analisis

#Persyaratan

- Python 3.7+
- requests
- beautifulsoup4

Install dependencies:

```bash
pip install requests beautifulsoup4
```
