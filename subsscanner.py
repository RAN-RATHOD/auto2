#!/usr/bin/env python3

import os
import sys
import subprocess
from datetime import datetime

BASE_DIR = "daily"
SUBFINDER_BIN = "subfinder"
DNS_SCANNER = os.path.join(os.path.dirname(__file__), "dnsscanner_daily.sh")


def ensure_dir(path):
    os.makedirs(path, exist_ok=True)


def run_for_domain(day_dir, domain):
    domain_dir = os.path.join(day_dir, domain)
    ensure_dir(domain_dir)

    subs_path = os.path.join(domain_dir, "subs.txt")

    print(f"[+] Running subfinder for {domain}")

    try:
        proc = subprocess.run(
            [SUBFINDER_BIN, "-silent", "-d", domain],
            capture_output=True,
            text=True,
            check=True
        )
        subs = [l.strip() for l in proc.stdout.splitlines() if l.strip()]

        with open(subs_path, "w") as f:
            for s in subs:
                f.write(s + "\n")

        print(f"    [+] Found {len(subs)} subdomains")

    except Exception as e:
        print(f"[!] Subfinder failed for {domain}: {e}")
        return

    # Run takeover
    takeover_dir = os.path.join(domain_dir, "takeover")
    ensure_dir(takeover_dir)

    print(f"[+] Running takeover for {domain}")

    try:
        subprocess.run(
            ["bash", DNS_SCANNER, subs_path],
            cwd=takeover_dir,
            check=True
        )
    except Exception as e:
        print(f"[!] Takeover scan failed for {domain}: {e}")


def main(domains):
    today = datetime.now().strftime("%Y-%m-%d")
    day_dir = os.path.join(BASE_DIR, today)
    ensure_dir(day_dir)

    for d in domains:
        d = d.strip()
        if not d:
            continue
        run_for_domain(day_dir, d)

    print("[+] Daily subscan finished")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python3 subsscanner.py domain1.com domain2.com ...")
        sys.exit(1)

    main(sys.argv[1:])
