#!/usr/bin/env python3

import os
import sys
import subprocess
from typing import List
from datetime import datetime

BASE_DIR = "targets"
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))

SUBFINDER_BIN = "subfinder"  # must be in PATH
DNS_SCANNER = os.path.join(SCRIPT_DIR, "dnsscanner.sh")


def target_path(target: str) -> str:
    return os.path.join(BASE_DIR, target)


def dom_file(target: str) -> str:
    return os.path.join(target_path(target), "dom.txt")


def subs_file(target: str) -> str:
    return os.path.join(target_path(target), "subs.txt")


def takeover_dir(target: str) -> str:
    return os.path.join(target_path(target), "takeover")


def read_lines(path: str) -> List[str]:
    if not os.path.exists(path):
        return []
    with open(path, "r") as f:
        return [l.strip() for l in f if l.strip()]


def write_lines(path: str, lines: List[str]):
    with open(path, "w") as f:
        for l in lines:
            f.write(l + "\n")


def ensure_target_exists(target: str):
    tpath = target_path(target)
    if not os.path.isdir(tpath):
        print("[!] Target does not exist. Create it first using target_manage.py")
        sys.exit(1)


def run_subfinder_and_takeover(target: str):
    ensure_target_exists(target)

    dfile = dom_file(target)
    if not os.path.exists(dfile):
        print("[!] dom.txt not found for target")
        sys.exit(1)

    domains = read_lines(dfile)
    if not domains:
        print("[!] dom.txt is empty")
        sys.exit(1)

    print(f"[+] Running subfinder for target: {target}")
    print(f"[*] Domains: {len(domains)}")

    target_dir = target_path(target)
    tdir = takeover_dir(target)
    os.makedirs(tdir, exist_ok=True)

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

    # Existing primary subs
    primary_subs_path = subs_file(target)
    existing_subs = set(read_lines(primary_subs_path))

    all_new_unique = set()

    # -----------------------------
    # Per-domain subfinder + takeover
    # -----------------------------
    for d in domains:
        safe_d = d.replace("/", "_")
        out_file = os.path.join(target_dir, f"subs_{safe_d}_{timestamp}.txt")

        print(f"[*] Subfinder -> {d}")
        try:
            proc = subprocess.run(
                [SUBFINDER_BIN, "-silent", "-d", d],
                capture_output=True,
                text=True,
                check=True
            )
            found = sorted(set(l.strip() for l in proc.stdout.splitlines() if l.strip()))
            write_lines(out_file, found)

            print(f"    [+] Found {len(found)} subdomains")
            print(f"    [+] Saved to {out_file}")

            # Compute new uniques vs subs.txt
            new_unique = set(found) - existing_subs
            print(f"    [+] New unique vs subs.txt: {len(new_unique)}")

            all_new_unique.update(new_unique)

            # ---- Run takeover per domain file ----
            domain_takeover_dir = os.path.join(tdir, safe_d)
            os.makedirs(domain_takeover_dir, exist_ok=True)

            print(f"    [*] Running takeover scan for {d}")
            subprocess.run(
                ["bash", DNS_SCANNER, out_file, domain_takeover_dir],
                check=True
            )

            print(f"    [+] Takeover results in: {domain_takeover_dir}")

        except FileNotFoundError:
            print("[!] subfinder or dnsscanner.sh not found")
            sys.exit(1)
        except subprocess.CalledProcessError as e:
            print(f"[!] subfinder or dnsscanner failed for {d}")
            print(e)
            continue

    # -----------------------------
    # Ask user whether to merge
    # -----------------------------
    if all_new_unique:
        print("\n[+] Summary:")
        print(f"    New unique subdomains found: {len(all_new_unique)}")

        choice = input("Do you want to merge these into subs.txt? (y/n): ").strip().lower()
        if choice == "y":
            merged = sorted(existing_subs.union(all_new_unique))
            write_lines(primary_subs_path, merged)
            print(f"[+] Merged {len(all_new_unique)} new subdomains into subs.txt")
        else:
            print("[*] Skipped merging into subs.txt")
    else:
        print("[*] No new unique subdomains found compared to subs.txt")

    # -----------------------------
    # Run MAIN takeover on subs.txt
    # -----------------------------
    if os.path.exists(primary_subs_path) and os.path.getsize(primary_subs_path) > 0:
        print("\n[+] Running MAIN takeover scan on subs.txt")

        try:
            subprocess.run(
                ["bash", DNS_SCANNER, primary_subs_path, tdir],
                check=True
            )
            print(f"[+] Main takeover results written to: {tdir}")
            print("    - cname.txt")
            print("    - unavail.txt")
            print("    - dangled.txt")
        except subprocess.CalledProcessError as e:
            print("[!] Main takeover scan failed")
            print(e)
    else:
        print("[!] subs.txt is empty, skipping MAIN takeover scan")

    print("[+] Done.")


def usage():
    print("Usage:")
    print("  python3 domain_manage.py run <target>")
    print("")
    print("This will:")
    print("  1) Run subfinder per domain in dom.txt")
    print("  2) Save subs_<domain>_<timestamp>.txt files")
    print("  3) Compare with subs.txt")
    print("  4) Ask before merging new uniques into subs.txt")
    print("  5) Run dnsscanner.sh per-domain")
    print("  6) Run dnsscanner.sh on subs.txt for MAIN takeover")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        usage()
        sys.exit(1)

    cmd = sys.argv[1]
    target = sys.argv[2]

    if cmd == "run":
        run_subfinder_and_takeover(target)
    else:
        usage()
        sys.exit(1)
