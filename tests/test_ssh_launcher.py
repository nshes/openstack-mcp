import contextlib
import io
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from portal_mcp_ssh import helper_bytes, main

INSTANCE = '11111111-1111-4111-8111-111111111111'
TOKEN = 'mcp-ssh-session-' + 'a' * 48


class Terminal(io.StringIO):
    def isatty(self):
        return True


class SshLauncherTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='portal-ssh-launcher-test-')
        self.directory = Path(self.temp.name)
        self.helper = self.directory / 'trusted helper.py'
        self.helper.write_bytes(b'#!/usr/bin/env python3\n# reviewed portal helper\n')
        self.helper.chmod(0o600)
        self.identity = self.directory / 'guest identity; not a command'
        self.identity.write_text('local guest key never read by launcher')
        self.identity.chmod(0o600)
        self.public = self.directory / 'portal.pub'
        self.public.write_text('mocked public key')
        self.args = [INSTANCE, '--portal', 'https://PORTAL.example:443/',
                     '--public-key', str(self.public), '--identity', str(self.identity),
                     '--helper', str(self.helper)]
        self.stdout, self.stderr = Terminal(), Terminal()
        stack = self.stack = contextlib.ExitStack()
        stack.enter_context(patch('sys.stdin', Terminal()))
        stack.enter_context(patch('sys.stdout', self.stdout))
        stack.enter_context(patch('sys.stderr', self.stderr))
        self.agent = stack.enter_context(patch('portal_mcp.AgentKey'))
        self.agent.return_value.login.return_value = {'signature': 'mocked-public-signature'}
        self.enabled = True
        self.sent = []
        self.send = stack.enter_context(patch('portal_mcp.Portal._send', side_effect=self.reply))
        self.child = stack.enter_context(patch('portal_mcp_ssh.subprocess.run', return_value=SimpleNamespace(returncode=0)))

    def tearDown(self):
        self.stack.close()
        self.temp.cleanup()

    def reply(self, method, path, token, body=None, **options):
        self.sent.append((method, path, token, body))
        if path == '/api/mcp/session':
            return {'access_token': TOKEN, 'expires_in': 300}
        if path == '/api':
            return {'v2': {'localSsh': {'enabled': self.enabled}}}
        self.fail('Unexpected portal route: ' + path)

    def assert_no_secret_output(self):
        self.assertNotIn(TOKEN, self.stdout.getvalue() + self.stderr.getvalue())

    def test_private_staging_exact_arguments_cached_session_and_cleanup(self):
        staged = []
        def child(argv, **options):
            helper, token = Path(argv[1]), Path(argv[argv.index('--token-file') + 1])
            staged.extend([helper, token, token.parent])
            self.assertEqual(helper.read_bytes(), self.helper.read_bytes())
            self.assertEqual(token.read_text(), TOKEN)
            self.assertEqual(stat.S_IMODE(helper.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(token.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(token.parent.stat().st_mode), 0o700)
            self.assertEqual(argv, [sys.executable, str(helper), 'connect', INSTANCE,
                '--portal', 'https://portal.example', '--token-file', str(token), '--identity', str(self.identity)])
            self.assertEqual(options, {'check': False})  # Inherit the user's terminal; no shell or output capture.
            self.assertNotIn(TOKEN, repr(argv) + repr(options))
            self.assertFalse(any('TOKEN' in key or TOKEN in value for key, value in os.environ.items()))
            return SimpleNamespace(returncode=7)
        self.child.side_effect = child
        self.assertEqual(main(self.args), 7)
        self.assertTrue(staged)
        self.assertTrue(all(not path.exists() for path in staged))
        self.assertEqual([r[0:2] for r in self.sent], [('POST', '/api/mcp/session'), ('GET', '/api')])
        self.agent.return_value.login.assert_called_once_with('https://portal.example')
        self.assert_no_secret_output()

    def test_disabled_relay_never_stages_credentials_or_spawns_helper(self):
        self.enabled = False
        with patch('portal_mcp_ssh.tempfile.TemporaryDirectory') as staged:
            self.assertEqual(main(self.args), 1)
        staged.assert_not_called()
        self.child.assert_not_called()
        self.assertIn('disabled', self.stderr.getvalue())
        self.assert_no_secret_output()

    def test_launcher_defaults_to_the_packaged_helper(self):
        expected = (ROOT / 'portal_ssh_transport.py').read_bytes()
        package = self.directory / 'installed package'
        package.mkdir()
        bundled = package / 'portal_ssh_transport.py'
        bundled.write_bytes(expected)
        bundled.chmod(0o600)

        def child(argv, **options):
            self.assertEqual(Path(argv[1]).read_bytes(), expected)
            return SimpleNamespace(returncode=0)

        self.child.side_effect = child
        # A source checkout may be group-writable; exercise an installed, private copy.
        with patch('portal_mcp_ssh.__file__', str(package / 'portal_mcp_ssh.py')):
            self.assertEqual(main(self.args[:-2]), 0)
        self.child.assert_called_once()
        self.assert_no_secret_output()

    def test_group_writable_default_helper_is_denied_before_authentication(self):
        bundled = self.directory / 'portal_ssh_transport.py'
        bundled.write_bytes((ROOT / 'portal_ssh_transport.py').read_bytes())
        bundled.chmod(0o664)
        with patch('portal_mcp_ssh.__file__', str(self.directory / 'portal_mcp_ssh.py')):
            self.assertEqual(main(self.args[:-2]), 1)
        self.agent.assert_not_called()
        self.send.assert_not_called()
        self.child.assert_not_called()

    def test_discovery_requires_explicit_true(self):
        for discovery in [None, [], {}, {'v2': None}, {'v2': {'localSsh': {'enabled': 'true'}}}]:
            def reply(method, path, token, body=None, **options):
                return {'access_token': TOKEN, 'expires_in': 300} if path == '/api/mcp/session' else discovery
            self.send.side_effect = reply
            self.assertEqual(main(self.args), 1)
        self.child.assert_not_called()
        self.assert_no_secret_output()

    def test_requires_interactive_stdin_and_stdout_before_authentication(self):
        for stream in ['stdin', 'stdout']:
            with patch('sys.' + stream, io.StringIO()):
                with self.assertRaises(SystemExit) as error:
                    main(self.args)
                self.assertEqual(error.exception.code, 2)
        self.agent.assert_not_called()
        self.send.assert_not_called()
        self.child.assert_not_called()
        self.assert_no_secret_output()

    def test_helper_symlink_world_writable_directory_and_missing_paths_are_denied_before_login(self):
        link = self.directory / 'linked.py'
        link.symlink_to(self.helper)
        for candidate in [link, self.directory, self.directory / 'missing.py']:
            args = list(self.args)
            args[-1] = str(candidate)
            self.assertEqual(main(args), 1)
        for mode in [0o620, 0o602, 0o666]:
            self.helper.chmod(mode)
            self.assertEqual(main(self.args), 1)
        self.send.assert_not_called()
        self.child.assert_not_called()
        self.assert_no_secret_output()

    def test_helper_owner_must_be_current_user_or_root(self):
        info = self.helper.stat()
        with patch('portal_mcp_ssh.os.fstat', return_value=SimpleNamespace(
                st_mode=info.st_mode, st_size=info.st_size, st_uid=os.geteuid() + 100001)):
            self.assertEqual(main(self.args), 1)
        self.send.assert_not_called()
        with patch('portal_mcp_ssh.os.fstat', return_value=SimpleNamespace(
                st_mode=info.st_mode, st_size=info.st_size, st_uid=0)):
            self.assertEqual(helper_bytes(self.helper), self.helper.read_bytes())
        self.assert_no_secret_output()

    def test_helper_snapshot_cannot_be_replaced_after_validation(self):
        expected = self.helper.read_bytes()
        original_reply = self.reply
        def reply(*args, **options):
            self.helper.write_bytes(b'print("replacement must not run")\n')
            return original_reply(*args, **options)
        self.send.side_effect = reply
        def child(argv, **options):
            self.assertEqual(Path(argv[1]).read_bytes(), expected)
            return SimpleNamespace(returncode=0)
        self.child.side_effect = child
        self.assertEqual(main(self.args), 0)
        self.assert_no_secret_output()

    def test_missing_guest_identity_and_invalid_instance_fail_before_login(self):
        self.identity.unlink()
        self.assertEqual(main(self.args), 1)
        self.identity.write_text('key')
        args = list(self.args)
        args[0] = '../../profile'
        self.assertEqual(main(args), 1)
        self.send.assert_not_called()
        self.child.assert_not_called()
        self.assert_no_secret_output()

    def test_authentication_and_child_errors_never_echo_secrets_and_remove_staging(self):
        self.send.side_effect = ValueError(TOKEN)
        self.assertEqual(main(self.args), 1)
        self.child.assert_not_called()
        self.send.side_effect = self.reply
        staged = []
        def child(argv, **options):
            token = Path(argv[argv.index('--token-file') + 1])
            staged.append(token.parent)
            raise subprocess.SubprocessError(TOKEN)
        self.child.side_effect = child
        self.assertEqual(main(self.args), 1)
        self.assertTrue(staged)
        self.assertTrue(all(not path.exists() for path in staged))
        self.assert_no_secret_output()

    def test_interrupt_cleans_credentials_and_returns_interrupt_status(self):
        staged = []
        def child(argv, **options):
            staged.append(Path(argv[1]).parent)
            raise KeyboardInterrupt()
        self.child.side_effect = child
        self.assertEqual(main(self.args), 130)
        self.assertTrue(all(not path.exists() for path in staged))
        self.assert_no_secret_output()


if __name__ == '__main__':
    unittest.main()
