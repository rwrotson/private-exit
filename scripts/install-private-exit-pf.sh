#!/bin/sh
set -eu
if [ "$(id -u)" -ne 0 ]; then
  echo 'Run as root: sudo scripts/install-private-exit-pf.sh' >&2
  exit 1
fi
repo_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
config="$repo_dir/inventory/group_vars/all/private_exit.json"
if [ ! -f "$config" ]; then
  echo "Copy $config.example to $config and fill in your VPS settings." >&2
  exit 1
fi
operator=${1:-${SUDO_USER:-}}
if [ -z "$operator" ] || [ "$operator" = root ]; then
  echo 'Supply the macOS operator account.' >&2
  exit 1
fi
if [ -e /etc/private-exit-pair-guard.enabled ]; then
  echo 'Turn off the pair guard before replacing its installed files.' >&2
  exit 1
fi
stage=$(mktemp -d /etc/.private-exit-pf.XXXXXX)
trap 'rm -rf "$stage"' EXIT
/usr/bin/python3 - "$config" "$repo_dir" "$operator" "$stage" <<'PY'
import ipaddress
import json
from pathlib import Path
import pwd
import re
import sys

config_path, repo, account, directory = sys.argv[1:]
if not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_-]*', account):
    raise SystemExit('Invalid operator username')
repo, stage = Path(repo), Path(directory)
config = json.loads(Path(config_path).read_text())['private_exit']
v4 = ipaddress.IPv4Address(config['ipv4'])
v6 = ipaddress.IPv6Address(config['ipv6'])
transport = int(config['transport_port'])
http = int(config['happ_http_port'])
if not all(1 <= port <= 65535 for port in (transport, http)):
    raise SystemExit('Invalid private-exit port')
anchor = 'dev.rwrotson.private-exit'
(stage / 'legacy').write_text(f'block drop out quick inet proto tcp to {v4} port {transport}\n'
                              f'block drop out quick inet6 proto tcp to {v6} port {transport}\n')
(stage / 'guard.json').write_text(json.dumps({
    'ipv4': str(v4), 'happ_http_port': http, 'home': pwd.getpwnam(account).pw_dir,
    'feed': str(repo / 'secrets/private-exit/paired-subscription.json'),
}))
(stage / 'sudoers').write_text(f'{account} ALL=(root) NOPASSWD: /usr/local/sbin/private-exit-pf-check\n')
lines = Path('/etc/pf.conf').read_text().splitlines()
call = f'anchor "{anchor}"'
load = f'load anchor "{anchor}" from "/etc/pf.anchors/{anchor}"'
if call not in lines:
    lines.insert(lines.index('anchor "com.apple/*"'), call)
if '# ' + load in lines:
    lines[lines.index('# ' + load)] = load
elif load not in lines:
    lines.insert(lines.index(call) + 1, load)
candidate = '\n'.join(lines) + '\n'
(stage / 'pf.conf').write_text(candidate)
(stage / 'validate.conf').write_text(candidate.replace(load, f'load anchor "{anchor}" from "{stage}/legacy"'))
PY
/sbin/pfctl -nf "$stage/validate.conf"
/usr/sbin/visudo -cf "$stage/sudoers"
anchor=/etc/pf.anchors/dev.rwrotson.private-exit
changed=false
install_changed() {
  mode=$1
  source=$2
  destination=$3
  if ! cmp -s "$source" "$destination" ||
     [ "$(/usr/bin/stat -f '%Lp:%u:%g' "$destination" 2>/dev/null)" != "${mode#0}:0:0" ]; then
    install -o root -g wheel -m "$mode" "$source" "$destination"
    changed=true
  fi
}
install -d -m 0755 /usr/local/share /usr/local/sbin
install_changed 0600 "$stage/legacy" "$anchor"
install_changed 0600 "$stage/legacy" /usr/local/share/private-exit-legacy.pf
install_changed 0600 "$stage/guard.json" /etc/private-exit-pair-guard.json
install_changed 0440 "$stage/sudoers" /etc/sudoers.d/private-exit-pf-check
for script in pf-rescue pf-check pf-boot; do
  install_changed 0755 "$repo_dir/files/private-exit/$script.sh" "/usr/local/sbin/private-exit-$script"
done
install_changed 0755 "$repo_dir/files/private-exit/pair-guard.py" /usr/local/sbin/private-exit-pair-guard
if ! cmp -s "$stage/pf.conf" /etc/pf.conf; then
  /sbin/pfctl -nf "$stage/pf.conf"
  cp -p /etc/pf.conf /etc/pf.conf.private-exit-before
  chmod "$(stat -f %Lp /etc/pf.conf)" "$stage/pf.conf"
  chown root:wheel "$stage/pf.conf"
  mv -f "$stage/pf.conf" /etc/pf.conf
  changed=true
fi
for job in pf-daemon pair-guard; do
  label=$job
  if [ "$job" = pf-daemon ]; then label=pf; fi
  name=dev.rwrotson.private-exit-$label
  plist=/Library/LaunchDaemons/$name.plist
  install_changed 0644 "$repo_dir/files/private-exit/$job.plist" "$plist"
  if ! launchctl print "system/$name" >/dev/null 2>&1; then
    launchctl bootstrap system "$plist"
    changed=true
  fi
done
if [ "$changed" = true ] || ! /usr/local/sbin/private-exit-pf-check; then
  /usr/local/sbin/private-exit-pf-boot
  changed=true
fi
printf 'changed=%s\n' "$changed"
