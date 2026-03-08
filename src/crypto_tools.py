import hashlib
import argparse
import json
import os
from datetime import datetime

OUTPUT_DIR = "outputs"
os.makedirs(OUTPUT_DIR, exist_ok=True)

def compute_hash(file_path, algo):
    """Compute hash of a file using specified algorithm."""
    hash_func = None
    algo = algo.lower()
    
    if algo == "md5":
        hash_func = hashlib.md5()
    elif algo == "sha1":
        hash_func = hashlib.sha1()
    elif algo == "sha256":
        hash_func = hashlib.sha256()
    else:
        raise ValueError("Unsupported algorithm. Use md5, sha1, or sha256.")

    with open(file_path, "rb") as f:
        while chunk := f.read(8192):
            hash_func.update(chunk)
    
    return hash_func.hexdigest()

def hash_file(args):
    h = compute_hash(args.file, args.algo)
    print(f"File: {args.file}")
    print(f"Algoritma: {args.algo}")
    print(f"Hash: {h}")

    # optionally save result to output report
    if getattr(args, "save", False):
        entry = {
            "filename": os.path.basename(args.file),
            "size": os.path.getsize(args.file),
            "algorithm": args.algo,
            "hash": h,
            "timestamp": datetime.utcnow().isoformat()
        }
        report_path = os.path.join(OUTPUT_DIR, "hashes_report.json")
        # read existing if present, otherwise start new list
        if os.path.exists(report_path):
            try:
                with open(report_path, "r") as f:
                    data = json.load(f)
            except json.JSONDecodeError:
                data = []
        else:
            data = []
        data.append(entry)
        with open(report_path, "w") as f:
            json.dump(data, f, indent=4)
        print(f"Disimpan entri hash ke {report_path}")

def verify_file(args):
    computed = compute_hash(args.file, args.algo)
    if computed.lower() == args.hash.lower():
        print("Integritas terverifikasi ✅")
    else:
        print("Integritas GAGAL ❌")
        print(f"Diharapkan: {args.hash}")
        print(f"Dihitung : {computed}")

def generate_report(args):
    report = []
    for filename in os.listdir(args.dir):
        file_path = os.path.join(args.dir, filename)
        if os.path.isfile(file_path):
            file_hash = compute_hash(file_path, args.algo)
            report.append({
                "filename": filename,
                "size": os.path.getsize(file_path),
                "algorithm": args.algo,
                "hash": file_hash,
                "timestamp": datetime.utcnow().isoformat()
            })
    report_path = os.path.join(OUTPUT_DIR, "hashes_report.json")
    with open(report_path, "w") as f:
        json.dump(report, f, indent=4)
    print(f"Laporan disimpan ke {report_path}")


def hash_ports(args):
    """Baca file JSON hasil scan dan hitung hash untuk setiap entri port."""
    try:
        with open(args.file, "r", encoding="utf-8") as f:
            data = json.load(f)
    except Exception as e:
        print(f"Gagal membuka file JSON: {e}")
        return

    report = []
    for entry in data:
        entry_str = json.dumps(entry, sort_keys=True)
        h = hashlib.new(args.algo.lower())
        h.update(entry_str.encode("utf-8"))
        digest = h.hexdigest()
        port = entry.get("port")
        print(f"Port: {port}, Hash: {digest}")

        if getattr(args, "save", False):
            report.append({
                "port": port,
                "algorithm": args.algo,
                "hash": digest,
                "timestamp": datetime.utcnow().isoformat()
            })

    if getattr(args, "save", False) and report:
        report_path = os.path.join(OUTPUT_DIR, "hashes_report.json")
        if os.path.exists(report_path):
            try:
                with open(report_path, "r") as f:
                    existing = json.load(f)
            except json.JSONDecodeError:
                existing = []
        else:
            existing = []
        existing.extend(report)
        with open(report_path, "w") as f:
            json.dump(existing, f, indent=4)
        print(f"Hash per port disimpan ke {report_path}")

def main():
    parser = argparse.ArgumentParser(description="Crypto Tool: Hashing & Integrity Check")
    subparsers = parser.add_subparsers(dest="command")

    # Hash subcommand
    parser_hash = subparsers.add_parser("hash", help="Compute hash of a file")
    parser_hash.add_argument("--file", required=True, help="File to hash")
    parser_hash.add_argument("--algo", required=True, help="Algorithm: md5, sha1, sha256")
    parser_hash.add_argument("--save", action="store_true", help="Save hash result to hashes_report.json")

    # Verify subcommand
    parser_verify = subparsers.add_parser("verify", help="Verify file integrity")
    parser_verify.add_argument("--file", required=True, help="File to verify")
    parser_verify.add_argument("--algo", required=True, help="Algorithm: md5, sha1, sha256")
    parser_verify.add_argument("--hash", required=True, help="Expected hash value")

    # Report subcommand
    parser_report = subparsers.add_parser("report", help="Generate chain-of-custody report")
    parser_report.add_argument("--dir", required=True, help="Directory containing files")
    parser_report.add_argument("--algo", required=True, help="Algorithm: md5, sha1, sha256")

    # Hash ports from scan result JSON
    parser_ports = subparsers.add_parser("hash-ports", help="Hash setiap port dari file JSON scan")
    parser_ports.add_argument("--file", required=True, help="File JSON hasil scan (scan_results.json)")
    parser_ports.add_argument("--algo", required=True, help="Algorithm: md5, sha1, sha256")
    parser_ports.add_argument("--save", action="store_true", help="Simpan hasil ke hashes_report.json")

    args = parser.parse_args()

    if args.command == "hash":
        hash_file(args)
    elif args.command == "verify":
        verify_file(args)
    elif args.command == "report":
        generate_report(args)
    elif args.command == "hash-ports":
        hash_ports(args)
    else:
        parser.print_help()

if __name__ == "__main__":
    main()