#!/bin/bash
set -euo pipefail
data="$(cd "$(dirname "$0")" && pwd -P)"
agent_exports=$("$data/ensure-agent.sh")
eval "$agent_exports"
IFS= read -r portal < "$data/portal-origin"
IFS= read -r public_key < "$data/public-key"
IFS= read -r guest_public < "$data/guest-identity"
exec "$data/venv/bin/openstack-portal-mcp" --portal "$portal" --public-key "$public_key" \
  --download-dir "$data/downloads" --ssh-identity "$guest_public" "$@"
