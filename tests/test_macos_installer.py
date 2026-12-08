"""Exercise the shell installer without Homebrew, pip, or a user's SSH agent."""
import fcntl
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import termios
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]

# Exact 0.4.0 helper body, after its generated paths.
OLD_HELPER = r'''if [[ -S $socket && ! -L $socket ]]; then
  set +e
  SSH_AUTH_SOCK=$socket "$ssh_add" -l >/dev/null 2>&1
  status=$?
  set -e
  [[ $status -le 1 ]] || { echo "Agent socket exists but is not usable: $socket. Inspect it; installer will not remove it." >&2; exit 1; }
elif [[ -e $socket || -L $socket ]]; then
  echo "Agent path exists but is not a usable socket: $socket. Inspect it; installer will not remove it." >&2
  exit 1
else
  agent_exports=$("$ssh_agent" -a "$socket" -s)
  eval "$agent_exports" >&2
fi
fingerprint=$("$ssh_keygen" -lf "$pub" | awk '{print $2}')
if ! SSH_AUTH_SOCK=$socket "$ssh_add" -l 2>/dev/null | grep -Fq -- "$fingerprint"; then
  SSH_AUTH_SOCK=$socket "$ssh_add" "$key"
fi
printf 'export SSH_AUTH_SOCK=%q\n' "$socket"
printf 'export PATH=%q\n' "$PATH"
'''


class MacosInstallerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        candidates = [os.environ.get('PORTAL_TEST_OPENSSH_BIN'),
                      '/opt/homebrew/opt/openssh/bin',
                      '/usr/local/opt/openssh/bin', str(Path(shutil.which('ssh') or '/usr/bin/ssh').parent)]
        for directory in filter(None, candidates):
            directory = Path(directory)
            try:
                probe = subprocess.run([str(directory / 'ssh'), '-Q', 'key'],
                                       capture_output=True, text=True, timeout=10)
                if 'ssh-mldsa44-ed25519' in probe.stdout.splitlines() and all((directory / tool).is_file() for tool in ('ssh-keygen', 'ssh-agent', 'ssh-add')):
                    cls.openssh = directory
                    break
            except (OSError, subprocess.TimeoutExpired):
                pass
        else:
            raise unittest.SkipTest('OpenSSH 10.6+ with ML-DSA keygen is required (PORTAL_TEST_OPENSSH_BIN)')

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='portal-macos-test-')
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.home = self.base / 'my home'
        self.home.mkdir()
        self.bin = self.base / 'bin'
        self.bin.mkdir()
        self.brew = self.base / 'brew'
        (self.brew / 'bin').mkdir(parents=True)
        self.data = self.home / '.local/share/portal-mcp'
        self.socket = self.data / 'ssh-agent.sock'
        self.env = {key: value for key, value in os.environ.items()
                    if not key.startswith('SSH_') and key not in ('HOME', 'PATH', 'BASH_ENV', 'ENV')}
        self.env.update(HOME=str(self.home), PATH=str(self.bin) + ':/usr/bin:/bin',
                        TEST_BREW=str(self.brew), TEST_BASE=str(self.base),
                        TEST_SYSTEM_AGENT=str(self.openssh / 'ssh-agent'),
                        SSH_ASKPASS_REQUIRE='never')
        self.script(self.bin / 'uname', '#!/bin/sh\necho Darwin\n')
        self.script(self.bin / 'stat', f'''#!{sys.executable}
import os, stat, sys
info = os.stat(sys.argv[3])
if sys.argv[2] == '%u':
    print(info.st_uid)
elif sys.argv[2] == '%Lp':
    print(format(stat.S_IMODE(info.st_mode), 'o'))
else:
    sys.exit(2)
''')
        self.script(self.bin / 'brew', '''#!/bin/sh
case "$1" in
--prefix) printf '%s\n' "$TEST_BREW" ;;
list) exit 0 ;;
*) exit 2 ;;
esac
''')
        self.script(self.bin / 'python3', f'''#!{sys.executable}
import os, pathlib, shutil, sys
if sys.argv[1:3] == ['-m', 'venv']:
    target = pathlib.Path(sys.argv[3])
    (target / 'bin').mkdir(parents=True)
    (target / 'pyvenv.cfg').write_text('home = fake-test-python\\n')
    shutil.copyfile(__file__, target / 'bin/python')
    (target / 'bin/python').chmod(0o700)
elif sys.argv[1:3] == ['-m', 'pip']:
    pathlib.Path(os.environ['TEST_BASE'], 'pip-source').write_text(sys.argv[-1])
else:
    os.execv({sys.executable!r}, [{sys.executable!r}] + sys.argv[1:])
''')
        for name in ('ssh', 'ssh-keygen', 'ssh-add'):
            (self.brew / 'bin' / name).symlink_to(self.openssh / name)
        # Record only agents started by this test so teardown cannot touch a user's agent.
        self.script(self.brew / 'bin/ssh-agent', f'''#!{sys.executable}
import os, pathlib, re, subprocess, sys
result = subprocess.run([os.environ['TEST_SYSTEM_AGENT']] + sys.argv[1:], capture_output=True, text=True)
match = re.search(r'SSH_AGENT_PID=(\\d+)', result.stdout)
if match:
    with open(pathlib.Path(os.environ['TEST_BASE']) / 'agent-pids', 'a') as out:
        out.write(match[1] + '\\n')
print(result.stdout, end='')
print(result.stderr, end='', file=sys.stderr)
sys.exit(result.returncode)
''')
        self.addCleanup(self.stop_agents)

    def script(self, path, content):
        path.write_text(content)
        path.chmod(0o700)

    def stop_agents(self):
        pid_file = self.base / 'agent-pids'
        if pid_file.exists():
            for pid in pid_file.read_text().splitlines():
                try:
                    os.kill(int(pid), signal.SIGTERM)
                except ProcessLookupError:
                    pass

    def run_install(self, *args):
        result = subprocess.run(['/bin/bash', str(ROOT / 'install-macos.sh'), *args],
                                env=self.env, stdin=subprocess.DEVNULL,
                                capture_output=True, text=True, timeout=40, start_new_session=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn('Enter passphrase', result.stderr)
        return result.stdout

    def generate(self, key, passphrase=''):
        key.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run([str(self.openssh / 'ssh-keygen'), '-q', '-t', 'mldsa44-ed25519',
                        '-N', passphrase, '-f', str(key)], env=self.env, stdin=subprocess.DEVNULL,
                       capture_output=True, check=True, timeout=20)

    def inherited_askpass(self):
        askpass = self.base / 'inherited-askpass'
        self.script(askpass, '#!/bin/sh\nprintf used >> "$TEST_BASE/askpass-used"\nprintf synthetic-passphrase\n')
        return dict(self.env, SSH_ASKPASS=str(askpass), SSH_ASKPASS_REQUIRE='force', DISPLAY=':99')

    def run_with_tty(self, command, env):
        master, slave = os.openpty()
        self.addCleanup(os.close, master)

        def controlling_terminal():
            os.setsid()
            fcntl.ioctl(0, termios.TIOCSCTTY, 0)

        # A pipe/DEVNULL alone misses OpenSSH's direct reads from /dev/tty.
        process = subprocess.Popen(command, env=env, stdin=slave, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, text=True, preexec_fn=controlling_terminal)
        os.close(slave)
        try:
            stdout, stderr = process.communicate(timeout=15)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            stdout, stderr = process.communicate()
            self.fail('Key setup blocked on a controlling terminal: ' + stdout + stderr)
        os.set_blocking(master, False)
        terminal = b''
        while True:
            try:
                chunk = os.read(master, 65536)
            except (BlockingIOError, OSError):
                break
            if not chunk:
                break
            terminal += chunk
        output = stdout + stderr + terminal.decode(errors='replace')
        self.assertNotIn('Enter passphrase', output)
        self.assertFalse((self.base / 'askpass-used').exists(), output)
        return process.returncode, output

    def assert_encrypted_key_setup_does_not_prompt(self, name):
        portal = self.home / '.ssh/portal_mcp'
        guest = self.home / '.ssh/portal_vm_mldsa44'
        for key in (portal, guest):
            self.generate(key, 'synthetic-passphrase' if key.name == name else '')
        paths = [path for key in (portal, guest) for path in (key, Path(str(key) + '.pub'))]
        before = {path: path.read_bytes() for path in paths}
        status, output = self.run_with_tty(['/bin/bash', str(ROOT / 'install-macos.sh')], self.inherited_askpass())
        self.assertNotEqual(status, 0, output)
        self.assertIn(str(self.home / '.ssh' / name), output)
        self.assertEqual(before, {path: path.read_bytes() for path in paths})

    def test_encrypted_portal_key_setup_never_prompts(self):
        self.assert_encrypted_key_setup_does_not_prompt('portal_mcp')

    def test_encrypted_guest_key_setup_never_prompts(self):
        self.assert_encrypted_key_setup_does_not_prompt('portal_vm_mldsa44')

    def test_loaded_encrypted_keys_are_reused_without_prompts(self):
        keys = [self.home / '.ssh' / name for name in ('portal_mcp', 'portal_vm_mldsa44')]
        for key in keys:
            self.generate(key, 'synthetic-passphrase')
        before = {path: path.read_bytes() for key in keys for path in (key, Path(str(key) + '.pub'))}
        self.data.mkdir(parents=True, mode=0o700)
        subprocess.run([str(self.brew / 'bin/ssh-agent'), '-a', str(self.socket), '-s'],
                       env=self.env, capture_output=True, check=True, timeout=10)
        env = dict(self.inherited_askpass(), SSH_AUTH_SOCK=str(self.socket))
        subprocess.run([str(self.brew / 'bin/ssh-add'), *map(str, keys)], env=env,
                       stdin=subprocess.DEVNULL, capture_output=True, check=True, timeout=10)
        (self.base / 'askpass-used').unlink()
        status, output = self.run_with_tty(['/bin/bash', str(ROOT / 'install-macos.sh')], env)
        self.assertEqual(status, 0, output)
        self.assertEqual(before, {path: path.read_bytes() for path in before})
        self.assertCountEqual(self.agent_keys(), [Path(str(key) + '.pub').read_text().split()[:2] for key in keys])
        helper = [str(self.data / 'ensure-agent.sh')]
        status, output = self.run_with_tty(helper, env)
        self.assertEqual(status, 0, output)
        subprocess.run([str(self.brew / 'bin/ssh-add'), '-D'], env=env,
                       capture_output=True, check=True, timeout=10)
        status, output = self.run_with_tty(helper, env)
        self.assertNotEqual(status, 0, output)

    def assert_unencrypted_pair(self, key):
        public = Path(str(key) + '.pub').read_text()
        self.assertEqual(public.split()[0], 'ssh-mldsa44-ed25519')
        result = subprocess.run([str(self.openssh / 'ssh-keygen'), '-y', '-P', '', '-f', str(key)],
                                env=self.env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.split()[:2], public.split()[:2])
        self.assertEqual(key.stat().st_mode & 0o777, 0o600)
        return public.split()[:2]

    def agent_keys(self):
        env = dict(self.env, SSH_AUTH_SOCK=str(self.socket))
        result = subprocess.run([str(self.brew / 'bin/ssh-add'), '-L'], env=env,
                                capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        return [line.split()[:2] for line in result.stdout.splitlines()]

    def test_unattended_fresh_install_and_rerun_preserve_both_keys(self):
        output = self.run_install()
        portal = self.home / '.ssh/portal_mcp'
        guest = self.home / '.ssh/portal_vm_mldsa44'
        expected = [self.assert_unencrypted_pair(key) for key in (portal, guest)]
        self.assertCountEqual(self.agent_keys(), expected)
        self.assertIn(str(guest) + '.pub', output)
        paths = [portal, Path(str(portal) + '.pub'), guest, Path(str(guest) + '.pub')]
        before = {path: path.read_bytes() for path in paths}
        self.run_install()
        self.assertEqual(before, {path: path.read_bytes() for path in paths})
        self.assertCountEqual(self.agent_keys(), expected)
        subprocess.run([str(self.openssh / 'ssh-add'), '-D'], check=True,
                       env=dict(self.env, SSH_AUTH_SOCK=str(self.socket)), capture_output=True)
        subprocess.run([str(self.data / 'ensure-agent.sh')], check=True, env=self.env,
                       stdin=subprocess.DEVNULL, start_new_session=True, capture_output=True, timeout=10)
        self.assertCountEqual(self.agent_keys(), expected)

    def test_upgrade_accepts_exact_040_helper_and_preserves_portal_key(self):
        portal = self.home / '.ssh/portal_mcp'
        self.generate(portal)
        self.data.mkdir(parents=True, mode=0o700)
        prefix = '#!/bin/bash\nset -euo pipefail\n'
        # Bash printf %q matches the 0.4.0 installer's generated helper exactly.
        fields = [('socket', self.socket), ('key', portal), ('pub', str(portal) + '.pub'),
                  ('ssh_agent', self.brew / 'bin/ssh-agent'), ('ssh_keygen', self.brew / 'bin/ssh-keygen'),
                  ('ssh_add', self.brew / 'bin/ssh-add')]
        command = 'printf \'PATH=%q:"$PATH"\\nexport PATH\\n\' "$1"; shift; '
        command += 'while (($#)); do printf \'%s=%q\\n\' "$1" "$2"; shift 2; done'
        values = [str(value) for pair in fields for value in pair]
        generated = subprocess.check_output(['/bin/bash', '-c', command, 'test', str(self.brew / 'bin'), *values], text=True)
        helper = self.data / 'ensure-agent.sh'
        self.script(helper, prefix + generated + OLD_HELPER)
        before = portal.read_bytes()
        self.run_install()
        self.assertEqual(portal.read_bytes(), before)
        expected = [self.assert_unencrypted_pair(key) for key in
                    (portal, self.home / '.ssh/portal_vm_mldsa44')]
        self.assertCountEqual(self.agent_keys(), expected)
        self.run_install()

    def test_explicit_public_only_identity_does_not_require_a_private_key(self):
        external = self.base / 'external'
        self.generate(external)
        public = self.home / 'custom guest.pub'
        shutil.copyfile(str(external) + '.pub', public)
        external.unlink()
        before = public.read_bytes()
        self.run_install('--ssh-identity', str(public))
        self.assertEqual(public.read_bytes(), before)
        self.assertFalse(public.with_suffix('').exists())
        self.assertFalse((self.home / '.ssh/portal_vm_mldsa44').exists())
        portal = self.assert_unencrypted_pair(self.home / '.ssh/portal_mcp')
        self.assertEqual(self.agent_keys(), [portal])

    def test_explicit_public_only_identity_is_preserved_and_works_via_agent(self):
        external = self.base / 'external'
        self.generate(external)
        public = self.home / 'custom guest.pub'
        shutil.copyfile(str(external) + '.pub', public)
        expected_public = public.read_bytes()
        # Provision only the isolated agent, then remove the on-disk private key.
        self.data.mkdir(parents=True, mode=0o700)
        subprocess.run([str(self.brew / 'bin/ssh-agent'), '-a', str(self.socket), '-s'],
                       env=self.env, capture_output=True, check=True)
        subprocess.run([str(self.brew / 'bin/ssh-add'), str(external)],
                       env=dict(self.env, SSH_AUTH_SOCK=str(self.socket)), capture_output=True, check=True)
        external.unlink()
        output = self.run_install('--ssh-identity', str(public))
        self.assertEqual(public.read_bytes(), expected_public)
        self.assertFalse(public.with_suffix('').exists())
        self.assertIn(str(public), output)
        self.assertIn(public.read_text().split()[:2], self.agent_keys())
        self.assertFalse((self.home / '.ssh/portal_vm_mldsa44').exists())

    def test_custom_portal_signing_and_guest_settings_survive_reinstall(self):
        public_key = self.home / 'custom portal'
        guest = self.home / 'custom guest'
        for key in (public_key, guest):
            self.generate(key)
        before = {path: path.read_bytes() for key in (public_key, guest)
                  for path in (key, Path(str(key) + '.pub'))}
        self.run_install('--portal', 'https://PORTAL.example:443/', '--public-key', str(public_key) + '.pub',
                         '--ssh-identity', str(guest) + '.pub')
        self.run_install()
        self.assertEqual(before, {path: path.read_bytes() for path in before})
        self.assertEqual((self.data / 'portal-origin').read_text(), 'https://portal.example\n')
        self.assertEqual((self.data / 'public-key').read_text(), str(public_key) + '.pub\n')
        self.assertEqual((self.data / 'guest-identity').read_text(), str(guest) + '.pub\n')
        self.assertFalse((self.home / '.ssh/portal_mcp').exists())
        self.assertFalse((self.home / '.ssh/portal_vm_mldsa44').exists())
        self.assertCountEqual(self.agent_keys(), [Path(str(key) + '.pub').read_text().split()[:2]
                                                for key in (public_key, guest)])

    def test_http_and_credentialed_or_path_portals_are_rejected_before_key_creation(self):
        for portal in ('http://portal.example', 'https://user@portal.example', 'https://portal.example/api'):
            result = subprocess.run(['/bin/bash', str(ROOT / 'install-desktop.sh'), '--portal', portal],
                                    env=self.env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=20)
            self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn('HTTPS portal origin', result.stderr)
            self.assertFalse((self.home / '.ssh').exists())

    def test_launcher_restores_agent_and_preserves_stdio_and_environment(self):
        output = self.run_install('--portal', 'https://portal.example')
        launcher = self.data / 'launch.sh'
        self.assertIn('codex mcp add openstack-portal -- ', output)
        self.assertIn('launch.sh', output)
        self.script(self.data / 'venv/bin/openstack-portal-mcp', f'''#!{sys.executable}
import json, os, sys
print(json.dumps({{'args': sys.argv[1:], 'socket': os.environ.get('SSH_AUTH_SOCK'),
                  'display': os.environ.get('DISPLAY'), 'wayland': os.environ.get('WAYLAND_DISPLAY'),
                  'message': sys.stdin.readline()}}))
''')
        # Abrupt shutdown leaves an owned Unix socket on Linux, as a WSL shutdown can.
        pids = (self.base / 'agent-pids').read_text().splitlines()
        for pid in pids:
            os.kill(int(pid), signal.SIGKILL if self.env.get('WSL_DISTRO_NAME') else signal.SIGTERM)
        if not self.env.get('WSL_DISTRO_NAME'):
            for _ in range(100):
                if not self.socket.exists():
                    break
                time.sleep(0.01)
        result = subprocess.run([str(launcher), '--enroll-for', 'USER_UUID'],
                                env=dict(self.env, DISPLAY=':0', WAYLAND_DISPLAY='wayland-0'),
                                input='protocol input\n', capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        payload = json.loads(result.stdout)
        self.assertEqual(payload, {'args': ['--portal', 'https://portal.example', '--public-key',
            str(self.home / '.ssh/portal_mcp.pub'), '--download-dir', str(self.data / 'downloads'),
            '--ssh-identity', str(self.home / '.ssh/portal_vm_mldsa44.pub'), '--enroll-for', 'USER_UUID'],
            'socket': str(self.socket), 'display': ':0', 'wayland': 'wayland-0', 'message': 'protocol input\n'})
        self.assertEqual(len(self.agent_keys()), 2)


class WslInstallerTests(MacosInstallerTests):
    def setUp(self):
        super().setUp()
        self.env.update(WSL_DISTRO_NAME='Ubuntu',
                        PATH=str(self.brew / 'bin') + ':' + self.env['PATH'])
        self.script(self.bin / 'uname', '#!/bin/sh\ncase "$1" in -r) echo 6.6.87.2-microsoft-standard-WSL2 ;; *) echo Linux ;; esac\n')
        (self.bin / 'stat').unlink()
        self.script(self.bin / 'zenity', '#!/bin/sh\nexit 1\n')

    def test_wsl_pip_uses_cleaned_private_source_copy(self):
        self.run_install()
        source = Path((self.base / 'pip-source').read_text())
        self.assertEqual(source.parent, self.data)
        self.assertTrue(source.name.startswith('.install-source.'))
        self.assertFalse(source.exists())
        self.assertTrue((self.data / 'launch.sh').is_file())

    def test_missing_zenity_prints_prerequisites_without_sudo(self):
        (self.bin / 'zenity').unlink()
        # Also deny any real zenity installed on the build host.
        self.script(self.bin / 'python3', '#!/bin/sh\nexit 1\n')
        result = subprocess.run(['/bin/bash', str(ROOT / 'install-desktop.sh')], env=self.env,
                                stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=10)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('sudo apt-get install -y python3 python3-venv', result.stderr)
        self.assertIn('zenity', result.stderr)
        self.assertIn('never runs sudo', result.stderr)
        self.assertFalse((self.home / '.ssh').exists())

    def test_parallel_wsl_startup_replaces_one_stale_socket(self):
        self.run_install()
        for pid in (self.base / 'agent-pids').read_text().splitlines():
            os.kill(int(pid), signal.SIGKILL)
        self.assertTrue(self.socket.exists())
        children = [subprocess.Popen([str(self.data / 'ensure-agent.sh')], env=self.env,
                                     stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                     text=True) for _ in range(8)]
        for child in children:
            stdout, stderr = child.communicate(timeout=20)
            self.assertEqual(child.returncode, 0, stdout + stderr)
            self.assertIn('export SSH_AUTH_SOCK=', stdout)
        self.assertEqual(len((self.base / 'agent-pids').read_text().splitlines()), 2)
        self.assertEqual(len(self.agent_keys()), 2)

    def test_pinned_client_fallback_is_persistent_and_reused(self):
        source = self.base / 'extracted Windows folder'
        shutil.copytree(ROOT, source, ignore=shutil.ignore_patterns('__pycache__', '*.egg-info', '.git'))
        self.script(self.bin / 'ssh', '#!/bin/sh\necho OpenSSH_9.6p1 >&2\nexit 0\n')
        self.env['PATH'] = str(self.bin) + ':/usr/bin:/bin'
        self.env['TEST_HYBRID_BIN'] = str(self.brew / 'bin')
        self.script(source / '.github/build-test-openssh.sh', '''#!/bin/bash
set -euo pipefail
mkdir -p "$1/openssh-10.6p2"
printf called >> "$TEST_BASE/build-called"
for tool in ssh ssh-keygen ssh-agent ssh-add; do
  ln -s "$TEST_HYBRID_BIN/$tool" "$1/openssh-10.6p2/$tool"
done
''')
        for _ in range(2):
            result = subprocess.run(['/bin/bash', str(source / 'install-desktop.sh')], env=self.env,
                                    stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual((self.base / 'build-called').read_text(), 'called')
        self.assertTrue((self.data / 'openssh-build/openssh-10.6p2/ssh').exists())
        shutil.rmtree(source)
        result = subprocess.run([str(self.data / 'ensure-agent.sh')], env=self.env,
                                stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(len(self.agent_keys()), 2)


class WindowsEntryTests(unittest.TestCase):
    def test_native_codex_registration_uses_selected_distro_and_absolute_launcher(self):
        script = (ROOT / 'install-windows.ps1').read_text()
        self.assertIn("$CodexArguments = @('mcp', 'add', 'openstack-portal', '--', 'wsl.exe', '--distribution', $Distro, '--exec', $Launcher)", script)
        self.assertIn('& codex @CodexArguments', script)
        self.assertIn('$Launcher = "$LinuxHome/.local/share/portal-mcp/launch.sh"', script)
        self.assertIn('--distribution $Distro --exec printenv HOME', script)
        self.assertIn('--distribution $Distro --exec wslpath -a -u $Source', script)
        self.assertIn("$LinuxHome.StartsWith('/')", script)
        self.assertNotIn('sh -c', script)


if __name__ == '__main__':
    unittest.main()
