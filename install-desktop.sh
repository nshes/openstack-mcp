#!/bin/bash
set -euo pipefail
umask 077
exec </dev/null
export HOMEBREW_NO_SUDO=1 PIP_NO_INPUT=1 GIT_TERMINAL_PROMPT=0
unset HOMEBREW_ASK

die() { printf 'Error: %s\n' "$*" >&2; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }

GUEST_PUBLIC=
PORTAL=
PUBLIC_KEY=
DEFAULT_GUEST="$HOME/.ssh/portal_vm_mldsa44.pub"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --portal|--public-key)
      [[ $# -ge 2 && -n "$2" ]] || die "$1 requires a value."
      case "$1" in --portal) PORTAL="$2" ;; --public-key) PUBLIC_KEY="$2" ;; esac
      shift 2
      ;;
    --ssh-identity)
      [[ $# -ge 2 && -n "$2" ]] || die '--ssh-identity requires an absolute guest .pub path.'
      GUEST_PUBLIC="$2"
      shift 2
      ;;
    *) die 'Usage: install-desktop.sh [--portal https://portal.example] [--public-key /absolute/portal.pub] [--ssh-identity /absolute/guest.pub]' ;;
  esac
done
PLATFORM="$(uname -s)"
case "$PLATFORM" in
  Darwin) ;;
  Linux)
    [[ -n "${WSL_DISTRO_NAME:-}" && "$(uname -r)" == *WSL2* ]] || die 'On Windows, run install-windows.ps1 with a WSL2 Ubuntu 24.04+ distro.'
    ;;
  *) die 'This installer supports macOS and WSL2 Ubuntu 24.04+.' ;;
esac
owner() { if [[ "$PLATFORM" == Darwin ]]; then stat -f %u "$1"; else stat -c %u "$1"; fi; }
sha256() { if [[ "$PLATFORM" == Darwin ]]; then shasum -a 256; else sha256sum; fi; }
mode() { if [[ "$PLATFORM" == Darwin ]]; then stat -f %Lp "$1"; else stat -c %a "$1"; fi; }
prerequisites() {
  die 'WSL Ubuntu prerequisites are missing. In your chosen WSL2 Ubuntu 24.04+ terminal, run: sudo apt-get update && sudo apt-get install -y python3 python3-venv build-essential libssl-dev zlib1g-dev curl ca-certificates zenity util-linux; then rerun this installer. The installer never runs sudo.'
}
[[ -f "$(dirname "$0")/pyproject.toml" ]] || die 'Run this script from the extracted openstack-portal-mcp directory.'

ROOT="$(cd "$(dirname "$0")" && pwd -P)"
DATA="$HOME/.local/share/portal-mcp"
VENV="$DATA/venv"
SOCKET="$DATA/ssh-agent.sock"
KEY="$HOME/.ssh/portal_mcp"
PUB="$KEY.pub"
SOURCE_TMP=
HELPER_TMP=
cleanup() { [[ -z "$SOURCE_TMP" ]] || rm -rf "$SOURCE_TMP"; [[ -z "$HELPER_TMP" ]] || rm -f "$HELPER_TMP"; }
trap cleanup EXIT

mkdir -p "$DATA"
[[ ! -L "$DATA" ]] || die "$DATA is a symlink; refusing to use it."
[[ "$(owner "$DATA")" == "$(id -u)" ]] || die "$DATA is not owned by this user."
chmod go-rwx "$DATA"

read_setting() {
  local file="$DATA/$1" value
  if [[ -e "$file" || -L "$file" ]]; then
    [[ -f "$file" && ! -L "$file" ]] || die "Expected a regular file at $file."
    IFS= read -r value < "$file" || die "Expected a value at $file."
    [[ -n "$value" ]] || die "Expected a value at $file."
    if [[ -z "${!2}" ]]; then printf -v "$2" '%s' "$value"; fi
  fi
}
GUEST_SETTING="$DATA/guest-identity"
read_setting guest-identity GUEST_PUBLIC
read_setting portal-origin PORTAL
read_setting public-key PUBLIC_KEY
GUEST_PUBLIC=${GUEST_PUBLIC:-$DEFAULT_GUEST}
PUBLIC_KEY=${PUBLIC_KEY:-$PUB}
PORTAL=${PORTAL:-https://cloud.mingyo.kim}
for identity in "$GUEST_PUBLIC" "$PUBLIC_KEY"; do
  [[ "$identity" == /*.pub && "$identity" != *$'\n'* && "$identity" != *$'\r'* ]] || die 'Identity must be an absolute .pub path on one line.'
  if [[ -e "$identity" || -L "$identity" ]]; then
    [[ -f "$identity" && ! -L "$identity" ]] || die 'Identity must be a regular public key file without a symlink.'
  fi
done

probe_ssh() {
  SSH_VERSION="$("$SSH" -V 2>&1 | sed -E 's/^OpenSSH_([0-9]+)\.([0-9]+).*/\1 \2/')"
  [[ "$SSH_VERSION" =~ ^[0-9]+[[:space:]][0-9]+$ ]] || return 1
  read -r SSH_MAJOR SSH_MINOR <<<"$SSH_VERSION"
  (( SSH_MAJOR > 10 || (SSH_MAJOR == 10 && SSH_MINOR >= 6) )) &&
    "$SSH" -Q key | grep -qx 'ssh-mldsa44-ed25519'
}
if [[ "$PLATFORM" == Darwin ]]; then
  have brew || die 'Install Homebrew first: https://brew.sh'
  if ! brew list --versions openssh >/dev/null 2>&1; then brew install openssh; fi
  SSH_BIN="$(brew --prefix openssh)/bin"
  SSH="$SSH_BIN/ssh"
  if ! probe_ssh; then
    brew upgrade openssh || die 'Upgrade Homebrew OpenSSH to 10.6+ (with ssh-mldsa44-ed25519) and rerun.'
    probe_ssh || die "Homebrew OpenSSH 10.6+ with ssh-mldsa44-ed25519 support is required (found $SSH_VERSION)."
  fi
  PYTHON="$(command -v python3 || true)"
  # The macOS developer-tools shim can open a GUI installer on first use.
  if [[ "$PYTHON" == /usr/bin/python3 ]] && ! /usr/bin/xcode-select -p >/dev/null 2>&1; then PYTHON=; fi
  if [[ -z "$PYTHON" ]] || ! "$PYTHON" -c 'import sys; sys.exit(sys.version_info < (3, 11))'; then
    brew list --versions python@3.13 >/dev/null 2>&1 || brew install python@3.13
    PYTHON="$(brew --prefix python@3.13)/bin/python3.13"
  fi
else
  have python3 && have zenity && have flock || prerequisites
  PYTHON="$(command -v python3)"
  "$PYTHON" -c 'import sys, venv, ensurepip; sys.exit(sys.version_info < (3, 11))' || prerequisites
  SSH_BIN="$(dirname "$(command -v ssh || printf /usr/bin/ssh)")"
  SSH="$SSH_BIN/ssh"
  if ! probe_ssh; then
    SSH_BIN="$DATA/openssh-build/openssh-10.6p2"
    SSH="$SSH_BIN/ssh"
    if [[ ! -x "$SSH" ]] || ! probe_ssh; then
      for command in cc make curl tar sha256sum; do have "$command" || prerequisites; done
      printf 'Building pinned OpenSSH hybrid client in %s (no sudo).\n' "$DATA/openssh-build" >&2
      bash "$ROOT/.github/build-test-openssh.sh" "$DATA/openssh-build" >&2 || prerequisites
      probe_ssh || die 'The built OpenSSH client lacks ssh-mldsa44-ed25519.'
    fi
  fi
fi
SSH_KEYGEN="$SSH_BIN/ssh-keygen"
SSH_AGENT="$SSH_BIN/ssh-agent"
SSH_ADD="$SSH_BIN/ssh-add"
[[ -x "$SSH" && -x "$SSH_KEYGEN" && -x "$SSH_AGENT" && -x "$SSH_ADD" ]] || die 'OpenSSH 10.6+ client binaries are missing.'
[[ -x "$PYTHON" ]] || die 'Python 3.11+ was not found.'
"$PYTHON" -c 'import sys; sys.exit(sys.version_info < (3, 11))' || die 'Python 3.11+ is required.'
PORTAL=$("$PYTHON" -c 'import sys; sys.path.insert(0, sys.argv[1]); from portal_mcp_key import canonical_origin; print(canonical_origin(sys.argv[2]))' "$ROOT" "$PORTAL") || die 'Configure an HTTPS portal origin without a path or credentials.'

if [[ -e "$VENV" || -L "$VENV" ]]; then
  [[ ! -L "$VENV" ]] || die "$VENV is a symlink; refusing to use it."
  [[ -f "$VENV/pyvenv.cfg" && -x "$VENV/bin/python" ]] || die "$VENV exists but is not a Python virtual environment; refusing to overwrite it."
  "$VENV/bin/python" -c 'import sys; sys.exit(sys.version_info < (3, 11))' || die "$VENV uses Python older than 3.11; move it aside to replace it."
else
  "$PYTHON" -m venv "$VENV"
fi
INSTALL_ROOT="$ROOT"
if [[ "$PLATFORM" == Linux ]]; then
  # Build on the private Linux filesystem; Windows mounts do not provide Unix permissions.
  SOURCE_TMP=$(mktemp -d "$DATA/.install-source.XXXXXX")
  tar -C "$ROOT" --exclude=.git --exclude=__pycache__ --exclude='*.egg-info' --exclude=.venv -cf - . | tar -C "$SOURCE_TMP" -xf -
  INSTALL_ROOT="$SOURCE_TMP"
fi
"$VENV/bin/python" -m pip install "$INSTALL_ROOT"
if [[ -n "$SOURCE_TMP" ]]; then rm -rf "$SOURCE_TMP"; SOURCE_TMP=; fi

mkdir -p "$HOME/.ssh"
[[ ! -L "$HOME/.ssh" ]] || die '~/.ssh is a symlink; refusing to use it.'
ensure_hybrid_pair() {
  local private="$1" public="$1.pub" comment="$2"
  if [[ ! -e "$private" && ! -L "$private" && ! -e "$public" && ! -L "$public" ]]; then
    (
      temp=$(mktemp -d "$HOME/.ssh/.portal-key.XXXXXX")
      trap 'rm -f "$temp/key" "$temp/key.pub"; rmdir "$temp"' EXIT
      "$SSH_KEYGEN" -q -t mldsa44-ed25519 -N '' -f "$temp/key" -C "$comment"
      # Publish without an overwrite question, even if two installers start together.
      ln "$temp/key" "$private"
      if ! ln "$temp/key.pub" "$public"; then
        if [[ "$private" -ef "$temp/key" ]]; then rm -f "$private"; fi
        exit 1
      fi
    )
  fi
  [[ -f "$private" && ! -L "$private" && -f "$public" && ! -L "$public" ]] || die "Incomplete or symlinked key pair at $private."
  [[ "$(awk 'NR == 1 {print $1}' "$public")" == ssh-mldsa44-ed25519 ]] || die "Expected an existing hybrid key at $public."
}
if [[ "$PUBLIC_KEY" == "$PUB" ]]; then ensure_hybrid_pair "$KEY" portal-mcp; fi
[[ -f "$PUBLIC_KEY" && ! -L "$PUBLIC_KEY" ]] || die "Missing portal public key at $PUBLIC_KEY."
[[ "$(awk 'NR == 1 {print $1}' "$PUBLIC_KEY")" == ssh-mldsa44-ed25519 ]] || die 'Portal signing requires ssh-mldsa44-ed25519.'
if [[ "$GUEST_PUBLIC" == "$DEFAULT_GUEST" ]]; then
  ensure_hybrid_pair "${DEFAULT_GUEST%.pub}" portal-vm
fi

[[ ! -L "$DATA/ensure-agent.sh" ]] || die "$DATA/ensure-agent.sh is a symlink; refusing to overwrite it."
HELPER_TMP="$(mktemp "$DATA/.ensure-agent.XXXXXX")"
printf '#!/bin/bash\nset -euo pipefail\n' >"$HELPER_TMP"
printf 'PATH=%q:"$PATH"\nexport PATH\n' "$SSH_BIN" >>"$HELPER_TMP"
printf 'socket=%q\nkey=%q\npub=%q\nssh_agent=%q\nssh_keygen=%q\nssh_add=%q\n' \
  "$SOCKET" "$KEY" "$PUB" "$SSH_AGENT" "$SSH_KEYGEN" "$SSH_ADD" >>"$HELPER_TMP"
# Only replace a known, unmodified release helper with the same generated paths.
installed_helper="$DATA/ensure-agent.sh"
legacy_helper=false
if [[ -e "$installed_helper" ]]; then
  [[ -f "$installed_helper" ]] || die "Expected a regular file at $installed_helper."
  header_lines=$(awk 'END {print NR}' "$HELPER_TMP")
  if cmp -s "$HELPER_TMP" <(head -n "$header_lines" "$installed_helper"); then
    body_hash=$(tail -n "+$((header_lines + 1))" "$installed_helper" | sha256 | awk '{print $1}')
    case "$body_hash" in
      76818b45e5dc752af27be9f42862e1a7d85f676e91bc37b5e2bb99023a3381a0|5a9a3c8408df7b550ced0120ebfdb3fbf272dbf44d47b4237aba96a14f2f8998|c9d6d1d1c4d17ebcfa07faa642e02999fd9ac2f51742ec9e164ef3843c1a37db)
        legacy_helper=true ;;
    esac
  fi
fi
cat >>"$HELPER_TMP" <<'EOF'
export SSH_AUTH_SOCK="$socket"
umask 077
if [[ -n "${WSL_DISTRO_NAME:-}" ]]; then
  lock="${socket%/*}/agent.lock"
  [[ ! -L "$lock" && ( ! -e "$lock" || ( -f "$lock" && -O "$lock" ) ) ]] || { echo "Unsafe agent lock path: $lock." >&2; exit 1; }
  exec 9>"$lock"
  flock -x 9
fi
IFS= read -r pub < "${socket%/*}/public-key"
[[ "$pub" == /*.pub && ! -L "$pub" ]] || exit 1
key=${pub%.pub}
if [[ -S $socket && ! -L $socket ]]; then
  set +e
  "$ssh_add" -l >/dev/null 2>&1
  status=$?
  set -e
  if [[ $status -gt 1 ]]; then
    [[ -n "${WSL_DISTRO_NAME:-}" ]] || { echo "Agent socket exists but is not usable: $socket. Inspect it; installer will not remove it." >&2; exit 1; }
    [[ -O $socket && -S $socket && ! -L $socket ]] || { echo "Refusing to replace an unowned agent socket: $socket." >&2; exit 1; }
    # WSL shutdown or a reboot can leave the dedicated agent's owned socket behind.
    rm -f -- "$socket"
    "$ssh_agent" -a "$socket" -s 9>&- >/dev/null
  fi
elif [[ -e $socket || -L $socket ]]; then
  echo "Agent path exists but is not a usable socket: $socket. Inspect it; installer will not remove it." >&2
  exit 1
else
  "$ssh_agent" -a "$socket" -s 9>&- >/dev/null
fi
agent_has_key() {
  "$ssh_add" -l | awk -v fingerprint="$1" '$2 == fingerprint {found=1} END {exit !found}'
}
load_identity() {
  local private="$1" public="$2" fingerprint
  [[ -f "$public" && ! -L "$public" ]] || { echo "Expected a regular public key at $public." >&2; return 1; }
  fingerprint=$("$ssh_keygen" -lf "$public" | awk '{print $2}')
  if agent_has_key "$fingerprint"; then return 0; fi
  if [[ -f "$private" && ! -L "$private" ]]; then
    # A closed stdin alone lets OpenSSH fall back to /dev/tty or a graphical askpass.
    if ! SSH_ASKPASS_REQUIRE=force SSH_ASKPASS=/usr/bin/false "$ssh_add" "$private" </dev/null; then
      printf 'Cannot load %s unattended. An encrypted key must already be unlocked in the dedicated SSH agent.\n' "$private" >&2
      return 1
    fi
    agent_has_key "$fingerprint" || { echo "Loaded key does not match $public." >&2; return 1; }
  elif [[ "$public" == "$pub" ]]; then
    echo "Missing portal signing key at $private." >&2; return 1
  else
    printf 'Load the identity for %s into the dedicated SSH agent to use guest SSH.\n' "$public" >&2
  fi
}
load_identity "$key" "$pub"
IFS= read -r guest_public < "${socket%/*}/guest-identity"
[[ "$guest_public" == /*.pub && ! -L "$guest_public" ]] || exit 1
if [[ -f "$guest_public" ]]; then
  load_identity "${guest_public%.pub}" "$guest_public"
else
  printf 'Guest SSH key is not present: %s\n' "$guest_public" >&2
fi
printf 'export SSH_AUTH_SOCK=%q\n' "$socket"
printf 'export PATH=%q\n' "$PATH"
EOF
chmod 700 "$HELPER_TMP"
if "$legacy_helper"; then
  mv -f "$HELPER_TMP" "$DATA/ensure-agent.sh"
elif [[ -e "$DATA/ensure-agent.sh" ]]; then
  cmp -s "$HELPER_TMP" "$DATA/ensure-agent.sh" || die "$DATA/ensure-agent.sh already exists with different contents; refusing to overwrite it."
else
  ln "$HELPER_TMP" "$DATA/ensure-agent.sh" || die 'Could not install the agent helper because its path already exists.'
fi
rm -f "$HELPER_TMP"
HELPER_TMP=$(mktemp "$DATA/.guest-identity.XXXXXX")
printf '%s\n' "$GUEST_PUBLIC" > "$HELPER_TMP"
mv -f "$HELPER_TMP" "$GUEST_SETTING"
for setting in portal-origin public-key; do
  [[ ! -L "$DATA/$setting" ]] || die "$DATA/$setting is a symlink."
  HELPER_TMP=$(mktemp "$DATA/.$setting.XXXXXX")
  case "$setting" in portal-origin) printf '%s\n' "$PORTAL" ;; public-key) printf '%s\n' "$PUBLIC_KEY" ;; esac > "$HELPER_TMP"
  mv -f "$HELPER_TMP" "$DATA/$setting"
done
HELPER_TMP=
[[ ! -L "$DATA/launch.sh" ]] || die "$DATA/launch.sh is a symlink."
if [[ -e "$DATA/launch.sh" ]]; then
  cmp -s "$ROOT/desktop-launcher.sh" "$DATA/launch.sh" || die "$DATA/launch.sh already exists with different contents."
else
  cp "$ROOT/desktop-launcher.sh" "$DATA/launch.sh"
  chmod 700 "$DATA/launch.sh"
fi

agent_exports=$("$DATA/ensure-agent.sh")
eval "$agent_exports"
downloads="$DATA/downloads"
if [[ ! -e "$downloads" && ! -L "$downloads" ]]; then
  mkdir -m 700 "$downloads"
fi
[[ -d "$downloads" && ! -L "$downloads" && "$(owner "$downloads")" == "$(id -u)" && "$(mode "$downloads")" == 700 ]] || die 'Object downloads require an owner-only downloads directory.'
printf '\nInstalled. MCP launcher: %s/launch.sh\n' "$DATA"
printf 'Dedicated agent socket: %s\n' "$SOCKET"
printf 'Future Terminal sessions: eval "$(%q)"\n' "$DATA/ensure-agent.sh"
printf '\nEnrollment command (replace USER_UUID with the ID shown by your portal):\n'
printf '%q --enroll-for USER_UUID\n' "$DATA/launch.sh"
printf '\nGuest SSH identity for desktop tools: %s\n' "$GUEST_PUBLIC"
printf 'An opted-in VM can accept this key for one connection with ssh_session_open(..., temporary_key=true). Otherwise authorize the public key in the VM first.\n'
printf 'Approve one SSH session plan, optional temporary key registration and at most one additional command plan. Command output is visible to the MCP client/model.\n'
printf '\nCodex CLI registration (run in your macOS or WSL terminal):\n'
printf 'codex mcp add openstack-portal -- %q\n' "$DATA/launch.sh"
printf '\nMCP server config JSON:\n'
"$VENV/bin/python" -c 'import json, sys; print(json.dumps({"mcpServers": {"openstack-portal": {"command": sys.argv[1]}}}, indent=2))' "$DATA/launch.sh"
