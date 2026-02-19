#!/usr/bin/env python3

import argparse
import subprocess
import os
import sys
from datetime import datetime

# Base directory for all targets
BASE_TARGETS_DIR = "targets"

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
TARGET_MANAGER = os.path.join(SCRIPT_DIR, "target_manage.py")


def sanitize_target(t: str) -> str:
    t = t.strip()
    t = t.replace("https://", "").replace("http://", "")
    t = t.replace("/", "")
    return t


def ensure_target_dir(target: str):
    os.makedirs(BASE_TARGETS_DIR, exist_ok=True)

    safe_target = sanitize_target(target)

    try:
        subprocess.run(
            ["python3", TARGET_MANAGER, "create", safe_target],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    except Exception as e:
        print("[!] Failed to call target_manage.py:", e)
        sys.exit(1)

    scans_dir = os.path.join(BASE_TARGETS_DIR, safe_target, "scans")
    os.makedirs(scans_dir, exist_ok=True)

    subs_file = os.path.join(BASE_TARGETS_DIR, safe_target, "subs.txt")

    return scans_dir, safe_target, subs_file


def update_nuclei_and_templates():
    print("[*] Updating nuclei binary (best effort)...")
    try:
        subprocess.run(["nuclei", "-update"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        print("[+] Nuclei update command executed")
    except Exception:
        print("[!] Failed to run nuclei -update (continuing anyway)")

    print("[*] Updating nuclei templates...")
    try:
        subprocess.run(["nuclei", "-update-templates"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        print("[+] Templates update command executed")
    except Exception:
        print("[!] Failed to update templates (continuing anyway)")


def run_in_screen(session_name: str, command: str, log_file: str, status_file: str):
    # Run nuclei, log output, wait for "Scan completed", then mark completed and kill screen
    wrapped_cmd = (
        f"({command} 2>&1 | tee -a '{log_file}') & "
        f"PID=$!; "
        f"grep -m1 -E 'Scan completed' <(tail -F '{log_file}'); "
        f"echo completed > '{status_file}'; "
        f"echo '[+] Scan completed detected. Closing screen...'; "
        f"kill $PID; "
        f"exit"
    )

    screen_cmd = [
        "screen",
        "-dmS", session_name,
        "bash", "-lc",
        wrapped_cmd
    ]

    print("[*] Launching screen session:", session_name)
    print("[*] Screen command:")
    print("    " + " ".join(screen_cmd))

    subprocess.run(screen_cmd, check=False)


def main():
    print("[+] nuclei.py started")

    parser = argparse.ArgumentParser(description="Nuclei Job Runner (Screen-based, Log-triggered)")

    parser.add_argument("-u", "--url", dest="target", help="Single target URL/domain")
    parser.add_argument("-l", "--input-list", dest="input_list", help="File with list of targets")
    parser.add_argument("--hosts", help="Comma-separated list of hosts (for multi target scan)")

    parser.add_argument("-t", "--templates", help="Nuclei templates file or directory")
    parser.add_argument("-severity", help="Severity filter (e.g. low,medium,high,critical)")
    parser.add_argument("-tags", help="Run only templates with these tags")
    parser.add_argument("-exclude-tags", help="Exclude templates with these tags")

    parser.add_argument("-rate-limit", dest="rate_limit", help="Rate limit")
    parser.add_argument("-timeout", help="Timeout per request")
    parser.add_argument("-retries", help="Number of retries")
    parser.add_argument("-c", "--concurrency", help="Concurrency")
    parser.add_argument("--project", required=True, help="Project/target name for output folder")


    parser.add_argument("--extra", nargs=argparse.REMAINDER, help="Extra nuclei flags")

    # You wanted this for API usage
    parser.add_argument("--new-templates", action="store_true", help="Use only new templates")

    args = parser.parse_args()

    print("[*] Arguments:", args)

    if not args.target and not args.input_list:
        print("[!] Either -u or -l is required")
        sys.exit(1)

    # Update nuclei + templates before scan
    update_nuclei_and_templates()

    # Decide output directory
    # Always use project name for output folder
    project_name = sanitize_target(args.project)
    scans_dir, safe_target, subs_file = ensure_target_dir(project_name)
    target_name = safe_target


    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    scan_id = f"{target_name}_{timestamp}"

    output_file = os.path.join(scans_dir, f"{scan_id}.json")
    status_file = os.path.join(scans_dir, f"{scan_id}.status")
    screen_log = output_file + ".screen.log"

    # Initial status
    with open(status_file, "w") as f:
        f.write("running")

    # Build nuclei command
    cmd_parts = ["nuclei", "-jsonl", "-o", output_file]

    if args.new_templates:
        cmd_parts.append("-new-templates")

    used_input = False

    # 1) If --hosts is provided (comma-separated)

    # 2) If -l / --input-list is provided
    if args.input_list:
        cmd_parts.extend(["-l", args.input_list])
        print("[*] Using input list:", args.input_list)
        used_input = True

    # 3) If single -u target is provided
    elif args.target:
        cmd_parts.extend(["-u", args.target])
        print("[*] Using single target:", args.target)
        used_input = True

    if not used_input:
        print("[!] No valid input target found")
        with open(status_file, "w") as f:
            f.write("error")
        sys.exit(1)

    if args.templates:
        cmd_parts.extend(["-t", args.templates])

    if args.severity:
        cmd_parts.extend(["-severity", args.severity])

    if args.tags:
        cmd_parts.extend(["-tags", args.tags])

    if args.exclude_tags:
        cmd_parts.extend(["-exclude-tags", args.exclude_tags])

    if args.rate_limit:
        cmd_parts.extend(["-rate-limit", str(args.rate_limit)])

    if args.timeout:
        cmd_parts.extend(["-timeout", str(args.timeout)])

    if args.retries:
        cmd_parts.extend(["-retries", str(args.retries)])

    if args.concurrency:
        cmd_parts.extend(["-c", str(args.concurrency)])

    if args.extra:
        cmd_parts.extend(args.extra)

    cmd_str = " ".join(cmd_parts)

    session_name = f"nuclei_{scan_id}"

    print("[+] Scan started")
    print("[+] Target:", target_name)
    print("[+] Scan ID:", scan_id)
    print("[+] Output file:", output_file)
    print("[+] Screen session:", session_name)
    print("[*] Command:")
    print("    " + cmd_str)
    print("-" * 60)

    run_in_screen(session_name, cmd_str, screen_log, status_file)

    print(f"[+] Screen session created: {session_name}")
    print(f"[+] Attach using: screen -r {session_name}")

    sys.exit(0)


if __name__ == "__main__":
    main()
