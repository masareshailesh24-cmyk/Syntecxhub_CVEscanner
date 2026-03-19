#!/usr/bin/env python3

import socket
import re
import requests
import argparse
from concurrent.futures import ThreadPoolExecutor

# ---------------- CONFIG ----------------
TIMEOUT = 1
MAX_THREADS = 50
COMMON_PORTS = [21,22,23,25,53,80,110,139,143,443,445,3306,3389,8080]
VULNERS_API = "https://vulners.com/api/v3/search/lucene/"

# ---------------- PORT SCANNER ----------------
def scan_port(host, port):
    try:
        s = socket.socket()
        s.settimeout(TIMEOUT)
        s.connect((host, port))
        s.close()
        return port
    except:
        return None

def scan_ports(host, ports):
    open_ports = []
    with ThreadPoolExecutor(max_workers=MAX_THREADS) as executor:
        results = executor.map(lambda p: scan_port(host, p), ports)
    for port in results:
        if port:
            open_ports.append(port)
    return open_ports

# ---------------- BANNER GRAB ----------------
def grab_banner(host, port):
    try:
        s = socket.socket()
        s.settimeout(2)
        s.connect((host, port))

        try:
            s.send(b"HEAD / HTTP/1.0\r\n\r\n")
        except:
            pass

        banner = s.recv(1024).decode(errors="ignore")
        s.close()
        return banner
    except:
        return ""

# ---------------- SERVICE DETECTION ----------------
def extract_service_version(banner):
    patterns = [
        r'(Apache)/([\d\.]+)',
        r'(nginx)/([\d\.]+)',
        r'(OpenSSH)[_/]?([\d\.p]+)',
        r'(Microsoft-IIS)/([\d\.]+)'
    ]

    for pattern in patterns:
        match = re.search(pattern, banner, re.IGNORECASE)
        if match:
            return match.group(1), match.group(2)

    return None, None

# ---------------- CVE LOOKUP ----------------
def search_cves(product, version):
    query = f"{product} {version}".lower()

    try:
        response = requests.post(VULNERS_API, json={
            "query": query,
            "size": 5
        })

        data = response.json()

        results = []
        for item in data.get("data", {}).get("search", []):
            source = item.get("_source", {})

            cve_id = source.get("id")
            title = source.get("title", "")
            cvss = source.get("cvss", {}).get("score", 0)

            if cve_id and cve_id.startswith("CVE"):
                results.append({
                    "id": cve_id,
                    "title": title,
                    "cvss": cvss
                })

        return results

    except Exception as e:
        print(f"[!] CVE lookup error: {e}")
        return []

# ---------------- REPORT ----------------
def classify_severity(score):
    if score >= 9:
        return "Critical"
    elif score >= 7:
        return "High"
    elif score >= 4:
        return "Medium"
    else:
        return "Low"

def print_report(target, findings):
    print("\n=== 🦇 BatScan Report ===\n")

    if not findings:
        print("[-] No services with CVEs found\n")
        return

    for f in findings:
        print(f"[+] Port {f['port']} → {f['service']} {f['version']}")

        if not f["cves"]:
            print("    - No CVEs found")
        else:
            for cve in f["cves"]:
                sev = classify_severity(cve["cvss"])
                print(f"    - {cve['id']} ({sev})")

        print()

# ---------------- MAIN ----------------
def main():
    parser = argparse.ArgumentParser(description="🦇 BatScan - CVE Scanner")
    parser.add_argument("target", help="Target IP or domain")
    args = parser.parse_args()

    target = args.target

    print(r"""
🦇 BatScan - SyntecxHub Edition
--------------------------------
""")

    print(f"[*] Scanning {target}...\n")

    open_ports = scan_ports(target, COMMON_PORTS)
    print(f"[+] Open ports: {open_ports}\n")

    findings = []

    for port in open_ports:
        banner = grab_banner(target, port)

        print(f"[DEBUG] Port {port} Banner: {banner.strip()}")

        service, version = extract_service_version(banner)

        if not service:
            continue

        print(f"[+] Detected {service} {version} on port {port}")

        cves = search_cves(service, version)

        findings.append({
            "port": port,
            "service": service,
            "version": version,
            "cves": cves
        })

    print_report(target, findings)

if __name__ == "__main__":
    main()