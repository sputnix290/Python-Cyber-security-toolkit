import socket
import argparse
import json
import os
import time
from datetime import datetime


DEFAULT_HOST = "127.0.0.1"
TIMEOUT = 3  


def parse_ports(port_input):
    ports = []
    parts = port_input.split(",")
    for part in parts:
        part = part.strip()
        if "-" in part:
            start, end = part.split("-")
            ports.extend(range(int(start), int(end) + 1))
        else:
            ports.append(int(part))
    return list(set(ports))  

    return ports


def scan_port(host, port):
    result = {
        "port": port,
        "status": None,
        "timestamp": datetime.utcnow().isoformat(),
        "banner": None,
        "latency_ms": None
    }

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(TIMEOUT)

    start_time = time.time()

    try:
        sock.connect((host, port))
        latency = (time.time() - start_time) * 1000
        result["latency_ms"] = round(latency, 2)
        result["status"] = "open"

        # Banner grabbing
        try:
            if port == 80:
                request = b"GET / HTTP/1.0\r\n\r\n"
                sock.sendall(request)
                banner = sock.recv(1024)
                result["banner"] = banner.decode(errors="ignore").strip()

            elif port == 443:
                # Skip HTTPS unless TLS implemented
                result["banner"] = None

            else:
                banner = sock.recv(1024)
                if banner:
                    result["banner"] = banner.decode(errors="ignore").strip()

        except Exception:
            result["banner"] = None

    except socket.timeout:
        result["status"] = "filtered/timeout"

    except ConnectionRefusedError:
        result["status"] = "closed"

    except Exception:
        result["status"] = "filtered/timeout"

    finally:
        sock.close()

    return result


def save_results(results):
    os.makedirs("outputs", exist_ok=True)

    with open("outputs/scan_results.json", "w") as f:
        json.dump(results, f, indent=4)


def main():
    parser = argparse.ArgumentParser(description="Simple TCP Port Scanner")
    parser.add_argument("--host", type=str, default=DEFAULT_HOST,
                        help="Target host (default: 127.0.0.1)")
    parser.add_argument("--ports", type=str, required=True,
                        help="Port range (e.g., 20-100) or list (e.g., 80,443,22)")

    args = parser.parse_args()

    host = args.host
    ports = parse_ports(args.ports)

    results = []

    for port in ports:
        print(f"Scanning {host}:{port} ...")
        result = scan_port(host, port)
        results.append(result)

    save_results(results)
    print("\nScan completed. Results saved to outputs/scan_results.json")


if __name__ == "__main__":
    main()