#!/bin/sh
set -eu
if [ ! -e /etc/private-exit-pair-guard.enabled ]; then
  install -m 0600 /usr/local/share/private-exit-legacy.pf /etc/pf.anchors/dev.rwrotson.private-exit
fi
/sbin/pfctl -nf /etc/pf.conf
/sbin/pfctl -f /etc/pf.conf
if ! /sbin/pfctl -s info | grep -q "^Status: Enabled"; then
  /sbin/pfctl -E >/dev/null
fi
/usr/local/sbin/private-exit-pair-guard refresh
/usr/local/sbin/private-exit-pf-check
