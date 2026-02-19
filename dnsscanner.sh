#!/bin/bash

# Usage:
#   dnsscanner.sh <input_file> <output_dir>

input_file="$1"
output_dir="$2"

if [[ -z "$input_file" || -z "$output_dir" ]]; then
  echo "Usage: $0 <input_file> <output_dir>"
  exit 1
fi

if [[ ! -f "$input_file" ]]; then
  echo "[!] Input file not found: $input_file"
  exit 1
fi

mkdir -p "$output_dir"

STATUS_FILE="$output_dir/status.txt"
LOG_FILE="$output_dir/scan.log"
CNAME_FILE="$output_dir/cname.txt"
UNAVAIL_FILE="$output_dir/unavail_cname.txt"
DANGLED_FILE="$output_dir/dangled_cname.txt"

# Initialize files
echo "running" > "$STATUS_FILE"
> "$CNAME_FILE"
> "$UNAVAIL_FILE"
> "$DANGLED_FILE"
> "$LOG_FILE"

# Redirect all output to log (and stdout if attached)
exec > >(tee -a "$LOG_FILE") 2>&1

echo "[*] ========================================="
echo "[*] DNS Takeover Scan Started"
echo "[*] Time: $(date)"
echo "[*] Input file: $input_file"
echo "[*] Output dir: $output_dir"
echo "[*] ========================================="

total=0
processed=0

# Count lines for progress (best effort)
total=$(grep -cve '^\s*$' "$input_file" 2>/dev/null || echo 0)

echo "[*] Total entries: $total"
echo ""

while IFS= read -r domain; do
  domain="$(echo "$domain" | xargs)"  # trim spaces
  [[ -z "$domain" ]] && continue

  processed=$((processed + 1))
  echo "[*] [$processed/$total] Checking: $domain"

  cname=$(dig +short CNAME "$domain")

  if [[ -n "$cname" ]]; then
    echo "[+] CNAME found: $domain -> $cname"
    echo "$domain -> $cname" >> "$CNAME_FILE"

    # Remove trailing dot
    cname_clean="${cname%.}"

    # Check if CNAME target resolves
    cname_a=$(dig +short A "$cname_clean")

    if [[ -z "$cname_a" ]]; then
      dig_output=$(dig "$cname_clean" A +noall +comments)

      if echo "$dig_output" | grep -q "NXDOMAIN"; then
        echo "[!] NXDOMAIN: $domain -> $cname_clean"
        echo "$domain -> $cname (NXDOMAIN)" >> "$UNAVAIL_FILE"
      else
        echo "[!] Dangling: $domain -> $cname_clean"
        echo "$domain -> $cname (dangling)" >> "$DANGLED_FILE"
      fi
    else
      echo "[+] Target resolves: $cname_clean"
    fi
  else
    echo "[-] No CNAME: $domain"
  fi

done < "$input_file"

echo ""
echo "[*] ========================================="
echo "[+] Scan completed"
echo "[*] Time: $(date)"
echo "[*] Results:"
echo "    - CNAME:    $CNAME_FILE"
echo "    - UNAVAIL:  $UNAVAIL_FILE"
echo "    - DANGLED:  $DANGLED_FILE"
echo "[*] ========================================="

echo "completed" > "$STATUS_FILE"
exit 0
