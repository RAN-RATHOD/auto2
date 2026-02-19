#!/usr/bin/env python3

import os
import sys
from typing import List

BASE_DIR = "targets"


def ensure_base():
    os.makedirs(BASE_DIR, exist_ok=True)


def target_path(target: str) -> str:
    return os.path.join(BASE_DIR, target)


def dom_file_path(target: str) -> str:
    return os.path.join(target_path(target), "dom.txt")


def subs_file_path(target: str) -> str:
    return os.path.join(target_path(target), "subs.txt")


def scans_dir_path(target: str) -> str:
    return os.path.join(target_path(target), "scans")


def create_target(target: str):
    ensure_base()
    path = target_path(target)

    os.makedirs(path, exist_ok=True)
    os.makedirs(scans_dir_path(target), exist_ok=True)

    dom_file = dom_file_path(target)
    subs_file = subs_file_path(target)

    if not os.path.exists(dom_file):
        with open(dom_file, "w") as f:
            f.write(target + "\n")

    if not os.path.exists(subs_file):
        open(subs_file, "w").close()

    print(f"[+] Target created/exists: {path}")
    print("    - dom.txt")
    print("    - subs.txt")
    print("    - scans/")


def read_lines(path: str) -> List[str]:
    if not os.path.exists(path):
        return []
    with open(path, "r") as f:
        return [line.strip() for line in f if line.strip()]


def write_lines(path: str, lines: List[str]):
    with open(path, "w") as f:
        for l in lines:
            f.write(l + "\n")


def add_domains(target: str, domains: List[str]):
    path = dom_file_path(target)
    if not os.path.exists(path):
        print("[!] Target does not exist. Create it first.")
        return

    existing = set(read_lines(path))
    added = 0

    with open(path, "a") as f:
        for d in domains:
            d = d.strip()
            if d and d not in existing:
                f.write(d + "\n")
                added += 1

    print(f"[+] Added {added} new domains to {path}")


def add_subdomains(target: str, subdomains: List[str]):
    path = subs_file_path(target)
    if not os.path.exists(path):
        print("[!] Target does not exist. Create it first.")
        return

    existing = set(read_lines(path))
    added = 0

    with open(path, "a") as f:
        for s in subdomains:
            s = s.strip()
            if s and s not in existing:
                f.write(s + "\n")
                added += 1

    print(f"[+] Added {added} new subdomains to {path}")


def list_targets():
    ensure_base()
    targets = sorted(os.listdir(BASE_DIR))

    if not targets:
        print("[*] No targets found.")
        return

    print("[*] Targets:")
    for t in targets:
        doms = read_lines(dom_file_path(t))
        subs = read_lines(subs_file_path(t))
        scans_dir = scans_dir_path(t)
        scans = os.listdir(scans_dir) if os.path.exists(scans_dir) else []

        print(f" - {t}")
        print(f"    Domains    : {len(doms)}")
        print(f"    Subdomains : {len(subs)}")
        print(f"    Scans      : {len(scans)}")


def list_scans(target: str):
    path = scans_dir_path(target)
    if not os.path.exists(path):
        print("[!] Target does not exist.")
        return

    scans = sorted(os.listdir(path))
    if not scans:
        print("[*] No scans found for target:", target)
        return

    print(f"[*] Scans for {target}:")
    for i, s in enumerate(scans, 1):
        print(f" {i}. {s}")


def list_domains(target: str):
    path = dom_file_path(target)
    if not os.path.exists(path):
        print("[!] Target does not exist.")
        return

    doms = read_lines(path)
    if not doms:
        print("[*] No domains found.")
        return

    print(f"[*] Domains for {target}:")
    for i, d in enumerate(doms, 1):
        print(f" {i}. {d}")


def list_subdomains(target: str):
    path = subs_file_path(target)
    if not os.path.exists(path):
        print("[!] Target does not exist.")
        return

    subs = read_lines(path)
    if not subs:
        print("[*] No subdomains found.")
        return

    print(f"[*] Subdomains for {target}:")
    for i, s in enumerate(subs, 1):
        print(f" {i}. {s}")


def remove_domain(target: str, index: int):
    path = dom_file_path(target)
    doms = read_lines(path)

    if index < 1 or index > len(doms):
        print("[!] Invalid index")
        return

    removed = doms.pop(index - 1)
    write_lines(path, doms)
    print(f"[-] Removed domain: {removed}")


def remove_subdomain(target: str, index: int):
    path = subs_file_path(target)
    subs = read_lines(path)

    if index < 1 or index > len(subs):
        print("[!] Invalid index")
        return

    removed = subs.pop(index - 1)
    write_lines(path, subs)
    print(f"[-] Removed subdomain: {removed}")


def usage():
    print("Usage:")
    print("  python3 target_manage.py create <target>")
    print("  python3 target_manage.py list")
    print("  python3 target_manage.py scans <target>")
    print("  python3 target_manage.py list-dom <target>")
    print("  python3 target_manage.py list-sub <target>")
    print("  python3 target_manage.py add-dom <target> d1 d2 d3")
    print("  python3 target_manage.py add-sub <target> s1 s2 s3")
    print("  python3 target_manage.py del-dom <target> <index>")
    print("  python3 target_manage.py del-sub <target> <index>")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        usage()
        sys.exit(1)

    cmd = sys.argv[1]

    if cmd == "create" and len(sys.argv) >= 3:
        create_target(sys.argv[2])

    elif cmd == "list":
        list_targets()

    elif cmd == "scans" and len(sys.argv) >= 3:
        list_scans(sys.argv[2])

    elif cmd == "list-dom" and len(sys.argv) >= 3:
        list_domains(sys.argv[2])

    elif cmd == "list-sub" and len(sys.argv) >= 3:
        list_subdomains(sys.argv[2])

    elif cmd == "add-dom" and len(sys.argv) >= 4:
        add_domains(sys.argv[2], sys.argv[3:])

    elif cmd == "add-sub" and len(sys.argv) >= 4:
        add_subdomains(sys.argv[2], sys.argv[3:])

    elif cmd == "del-dom" and len(sys.argv) == 4:
        remove_domain(sys.argv[2], int(sys.argv[3]))

    elif cmd == "del-sub" and len(sys.argv) == 4:
        remove_subdomain(sys.argv[2], int(sys.argv[3]))

    else:
        usage()
