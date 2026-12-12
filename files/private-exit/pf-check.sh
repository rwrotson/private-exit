#!/bin/sh
set -eu
/sbin/pfctl -s info | grep -q '^Status: Enabled'
/sbin/pfctl -sr | grep -q '^anchor "dev.rwrotson.private-exit"'
rules=$(/sbin/pfctl -a dev.rwrotson.private-exit -sr)
legacy=/usr/local/share/private-exit-legacy.pf
[ "$(wc -l < "$legacy" | tr -d ' ')" -eq 2 ]
while read -r action disposition direction quick family protocol tcp to address port number; do
  printf '%s\n' "$rules" | grep '^block drop out quick ' | grep -F "$address" | grep -Eq "port (= )?$number([[:space:]]|$)"
done < "$legacy"
