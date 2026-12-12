#!/bin/sh
# DEPRECATED: legacy browser proxy path; use paired Happ profiles instead.
set -eu
exec "$(dirname "$0")/browser-via-de.sh" chrome "$@"
