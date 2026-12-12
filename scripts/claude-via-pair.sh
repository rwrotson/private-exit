#!/bin/sh
set -eu
repo_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
config="$repo_dir/scripts/private_exit_config.py"
proxy=http://127.0.0.1:$(/usr/bin/python3 "$config" happ_http_port)
expected=$(/usr/bin/python3 "$config" ipv4)
"$repo_dir/scripts/check-private-exit-lulu.sh" Claude --offer-refresh
unset NO_PROXY no_proxy
actual=$(/usr/bin/curl --fail --silent --show-error --max-time 15 --noproxy '' --proxy "$proxy" https://api.ipify.org) || {
  printf 'Paired Happ proxy is unavailable; refusing to start Claude.\n' >&2
  exit 1
}
if [ "$actual" != "$expected" ]; then
  printf 'Paired Happ profile is unavailable (exit: %s).\n' "$actual" >&2
  exit 1
fi
"$repo_dir/scripts/check-private-exit-lulu.sh" Claude
export HTTP_PROXY="$proxy" HTTPS_PROXY="$proxy" ALL_PROXY="$proxy"
export http_proxy="$proxy" https_proxy="$proxy" all_proxy="$proxy"
export NO_PROXY=localhost,127.0.0.1,::1 no_proxy=localhost,127.0.0.1,::1
printf 'Protected \n'
exec "$HOME/.local/bin/claude" "$@"
