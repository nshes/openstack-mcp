#!/usr/bin/env bash
set -euo pipefail
umask 077

build_dir=${1:-${RUNNER_TEMP:-/var/tmp}/portal-openssh-10.6p2}
mkdir -p "$build_dir"
[[ -d "$build_dir" && ! -L "$build_dir" && -O "$build_dir" ]] || {
  echo 'OpenSSH build directory must be owned by this user, without a symlink.' >&2
  exit 1
}
chmod 700 "$build_dir"
build_dir=$(cd "$build_dir" && pwd)
archive="$build_dir/openssh-10.6p2.tar.gz"
curl --fail --location --silent --show-error \
  https://cdn.openbsd.org/pub/OpenBSD/OpenSSH/portable/openssh-10.6p2.tar.gz \
  --output "$archive"
printf '%s  %s\n' \
  9ae44872090cf2f06b3cf9ff147e7f16f309671340763ed2f99248398ae29d5b \
  "$archive" | sha256sum --check --status
tar -xzf "$archive" -C "$build_dir"
cd "$build_dir/openssh-10.6p2"
configure_args=(--without-pam --without-kerberos5)
targets=(ssh ssh-agent ssh-add ssh-keygen)
if [[ ${PORTAL_TEST_BUILD_SSHD:-0} == 1 ]]; then
  mkdir -p "$build_dir/empty"
  chmod 700 "$build_dir/empty"
  configure_args+=(--with-privsep-user="$(id -un)" --with-privsep-path="$build_dir/empty"
                    --libexecdir="$PWD")
  targets+=(sshd sshd-session sshd-auth)
fi
./configure "${configure_args[@]}" > "$build_dir/configure.log" 2>&1
# Configure's compiled-in paths may change when a client build is reused for CI.
make clean > "$build_dir/build.log" 2>&1
make -j"$(getconf _NPROCESSORS_ONLN)" "${targets[@]}" \
  >> "$build_dir/build.log" 2>&1
export PATH="$PWD:$PATH"
ssh -V

test_dir=$(mktemp -d "$build_dir/hybrid-test.XXXXXX")
agent_pid=
trap 'if [[ -n "$agent_pid" ]]; then kill "$agent_pid"; fi; rm -rf "$test_dir"' EXIT
eval "$(ssh-agent -s)" > /dev/null
agent_pid=$SSH_AGENT_PID
ssh-keygen -q -t mldsa44-ed25519 -N '' -C portal-mcp-fixture -f "$test_dir/key"
ssh-add "$test_dir/key"
printf 'portal-mcp hybrid signing smoke test\n' > "$test_dir/message"
ssh-keygen -Y sign -f "$test_dir/key.pub" -n portal-mcp-test "$test_dir/message"
printf 'test %s\n' "$(cat "$test_dir/key.pub")" > "$test_dir/allowed_signers"
ssh-keygen -Y verify -f "$test_dir/allowed_signers" -I test -n portal-mcp-test \
  -s "$test_dir/message.sig" < "$test_dir/message"
if printf 'modified message\n' | ssh-keygen -Y verify -f "$test_dir/allowed_signers" \
  -I test -n portal-mcp-test -s "$test_dir/message.sig"; then
  echo 'Modified-message signature verification unexpectedly succeeded.' >&2
  exit 1
fi
if [[ -n ${GITHUB_PATH:-} ]]; then
  printf '%s\n' "$PWD" >> "$GITHUB_PATH"
fi
if [[ ${PORTAL_TEST_BUILD_SSHD:-0} == 1 && -n ${GITHUB_ENV:-} ]]; then
  printf 'PORTAL_TEST_OPENSSH_DIR=%s\nPORTAL_TEST_OPENSSH_AGENT_DIR=%s\n' "$PWD" "$PWD" >> "$GITHUB_ENV"
fi
printf 'OpenSSH client tools ready: %s\n' "$PWD"
