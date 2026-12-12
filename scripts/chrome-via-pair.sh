#!/bin/sh
set -eu

repo_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
config="$repo_dir/scripts/private_exit_config.py"
proxy=http://127.0.0.1:$(/usr/bin/python3 "$config" happ_http_port)
expected=$(/usr/bin/python3 "$config" ipv4)

if [ "${1:-}" != --status ]; then
  "$repo_dir/scripts/check-private-exit-lulu.sh" Chrome --offer-refresh
fi

if chrome_pids=$(/usr/bin/pgrep -f '^/Applications/Google Chrome.app/Contents/MacOS/Google Chrome( |$)'); then
  :
else
  case "$?" in
    1) chrome_pids= ;;
    *) printf 'Cannot inspect running Chrome processes; refusing to start.\n' >&2; exit 1 ;;
  esac
fi
chrome_state=absent
if [ -n "$chrome_pids" ]; then
  chrome_state=current
  for chrome_pid in $chrome_pids; do
    chrome_command=$(/bin/ps -p "$chrome_pid" -o command= 2>/dev/null || true)
    for required_flag in \
      "--proxy-server=$proxy" \
      '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1, EXCLUDE localhost' \
      '--force-webrtc-ip-handling-policy=disable_non_proxied_udp' \
      '--disable-quic'; do
      case " $chrome_command " in
        *" $required_flag "*) ;;
        *)
          chrome_state=stale
          ;;
      esac
    done
    case " $chrome_command " in
      *' --no-proxy-server '*|*' --proxy-bypass-list='*) chrome_state=stale ;;
      *) ;;
    esac
  done
fi
if [ "${1:-}" = --status ]; then
  printf '%s\n' "$chrome_state"
  exit 0
fi
if [ "$chrome_state" = stale ]; then
  printf 'Chrome is running with obsolete or unverified proxy flags. Quit Chrome completely, then retry.\n' >&2
  exit 1
fi

unset NO_PROXY no_proxy
actual=$(/usr/bin/curl --fail --silent --show-error --max-time 15 --noproxy '' --proxy "$proxy" https://api.ipify.org) || {
  printf 'Paired Happ proxy is unavailable; refusing to start Chrome.\n' >&2
  exit 1
}
if [ "$actual" != "$expected" ]; then
  printf 'Expected German exit %s, got %s; refusing to start Chrome.\n' "$expected" "$actual" >&2
  exit 1
fi
"$repo_dir/scripts/check-private-exit-lulu.sh" Chrome

if [ -n "$chrome_pids" ]; then
  exec /usr/bin/open -a 'Google Chrome' "$@"
fi

exec /usr/bin/open -na 'Google Chrome' --args \
  "--proxy-server=$proxy" \
  '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1, EXCLUDE localhost' \
  '--force-webrtc-ip-handling-policy=disable_non_proxied_udp' \
  '--disable-quic' \
  "$@"
