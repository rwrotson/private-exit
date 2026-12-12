#!/bin/sh
# DEPRECATED: legacy local Xray path; use claude-via-pair.sh instead.
set -eu
repo_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
"$repo_dir/scripts/check-private-exit.sh" >/dev/null
export HTTP_PROXY=http://127.0.0.1:18080
export HTTPS_PROXY=http://127.0.0.1:18080
unset NO_PROXY no_proxy
exec claude "$@"
