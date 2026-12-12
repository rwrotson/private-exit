#!/bin/sh
# DEPRECATED: checks the legacy local Xray chain, not paired Happ profiles.
set -eu
sudo -n /usr/local/sbin/private-exit-pf-check >/dev/null
proxy=http://127.0.0.1:18080
repo_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
expected=$(/usr/bin/python3 "$repo_dir/scripts/private_exit_config.py" ipv4)
actual=$(curl --fail --silent --show-error --max-time 15 --proxy "$proxy" https://api.ipify.org)
if [ "$actual" != "$expected" ]; then
  printf 'Unexpected exit address: %s\n' "$actual" >&2
  exit 1
fi
printf 'Exit address: %s\n' "$actual"
bytes=$(curl --fail --silent --show-error --max-time 25 --proxy "$proxy" \
  --output /dev/null --write-out '%{size_download}' 'https://www.cloudflare.com/')
if [ "$bytes" -lt 16000 ]; then
  printf 'Disposable transfer too small: %s bytes\n' "$bytes" >&2
  exit 1
fi
printf 'Disposable transfer: %s bytes\n' "$bytes"
