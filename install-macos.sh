#!/bin/bash
# Backward-compatible entry point; all desktop setup lives in the shared installer.
set -euo pipefail
exec /bin/bash "$(cd "$(dirname "$0")" && pwd -P)/install-desktop.sh" "$@"
