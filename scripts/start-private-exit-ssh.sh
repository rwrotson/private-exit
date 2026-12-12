#!/bin/sh
set -eu
sudo -n /usr/local/sbin/private-exit-pf-check >/dev/null
exec /usr/bin/ssh "$@"
