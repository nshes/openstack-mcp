import base64
import contextlib
import datetime
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import portal_mcp_sessions as sessions
import portal_ssh_transport as transport

INSTANCE = '11111111-1111-4111-8111-111111111111'
PUBLIC = 'ssh-ed25519 ' + base64.b64encode(b'\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20' + b'x' * 32).decode()


def confirmed_grant(seconds=30, **changes):
    value = {'id': '22222222-2222-4222-8222-222222222222', 'grantToken': 'private-grant-token',
             'hostKeyAlias': 'instance-' + INSTANCE, 'username': 'ubuntu', 'websocketPath': '/ws/local-ssh',
             'knownHostsLine': 'instance-' + INSTANCE + ' ' + PUBLIC, 'guestKeyRegistered': True,
             'expiresAt': (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=seconds)).isoformat()}
    value.update(changes)
    return value


class ApprovalTests(unittest.TestCase):
    def test_non_desktop_fails_closed(self):
        with patch.object(sessions.sys, 'platform', 'linux'), patch.object(sessions.subprocess, 'run') as run:
            with self.assertRaises(ValueError):
                sessions._approve('https://portal.example', INSTANCE, 'pwd')
            run.assert_not_called()

    def test_exact_command_is_data_and_cancel_is_default(self):
        command = 'printf "hello"; $(echo approved)'
        with patch.object(sessions.sys, 'platform', 'darwin'), \
                patch.object(sessions.os, 'stat', return_value=SimpleNamespace(st_uid=os.getuid())), \
                patch.object(sessions.subprocess, 'run', return_value=SimpleNamespace(returncode=0, stdout=b'APPROVED\n')) as run:
            sessions._approve('https://portal.example', INSTANCE, command)
            argv = run.call_args.args[0]
            self.assertEqual(argv[:2], ['/usr/bin/osascript', '-'])
            self.assertNotIn(command.encode(), run.call_args.kwargs['input'])
            self.assertTrue(argv[-1].endswith(command))
            self.assertIn(b'default button "Cancel"', run.call_args.kwargs['input'])
            run.return_value.stdout = b'DENIED\n'
            with self.assertRaises(ValueError):
                sessions._approve('https://portal.example', INSTANCE, command)

    def test_temporary_key_approval_names_vm_api_registration_and_expiry(self):
        with patch.object(sessions.sys, 'platform', 'darwin'), \
                patch.object(sessions.os, 'stat', return_value=SimpleNamespace(st_uid=os.getuid())), \
                patch.object(sessions.subprocess, 'run', return_value=SimpleNamespace(returncode=0, stdout=b'APPROVED\n')) as run:
            sessions._approve('https://portal.example', INSTANCE, temporary_key=True)
            prompt = run.call_args.args[0][-1]
            for expected in (INSTANCE, 'https://portal.example', 'one connection', 'portal API', '60 seconds', 'AuthorizedKeysCommand'):
                self.assertIn(expected, prompt)


class BoundedTests(unittest.TestCase):
    def test_output_bound_and_exit(self):
        activity = Mock()
        result = sessions._bounded([sys.executable, '-c', 'import sys; print("x"*100000); print("err",file=sys.stderr); sys.exit(7)'], 3, activity)
        activity.assert_called()
        self.assertEqual(len(result['stdout']), sessions.OUTPUT_LIMIT)
        self.assertEqual(result['stderr'], 'err\n')
        self.assertEqual(result['exit_code'], 7)
        self.assertTrue(result['output_truncated'])
        self.assertFalse(result['timed_out'])

    def test_timeout_kills_process(self):
        result = sessions._bounded([sys.executable, '-c', 'import time; time.sleep(10)'], .1)
        self.assertTrue(result['timed_out'])
        self.assertLess(result['exit_code'], 0)


class SessionTests(unittest.TestCase):
    def setUp(self):
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.folder = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        self.identity = self.folder / 'guest.pub'
        self.identity.write_text(PUBLIC + ' human-managed fixture comment\n')
        self.identity.chmod(0o644)
        self.agent = socket.socket(socket.AF_UNIX)
        self.addCleanup(self.agent.close)
        self.agent.bind(str(self.folder / 'agent'))
        self.stack.enter_context(patch.dict(os.environ, {'SSH_AUTH_SOCK': str(self.folder / 'agent')}))
        self.approve = self.stack.enter_context(patch.object(sessions, '_approve'))
        self.stop = self.stack.enter_context(patch.object(sessions, '_stop'))
        self.transport = SimpleNamespace(canonical_public_key=transport.canonical_public_key,
            bearer=transport.bearer, validate_grant=transport.validate_grant,
            grant=Mock(return_value=confirmed_grant()),
            ssh_command=Mock(side_effect=lambda *args: ['/usr/bin/ssh', '-F', '/dev/null', '-o', 'IdentityAgent=none',
                '-o', 'ControlMaster=no', '-o', 'ControlPath=none', '-o', 'ProxyCommand=FIXED_WSS', 'ubuntu@alias']))
        self.stack.enter_context(patch.dict(sys.modules, {'portal_ssh_transport': self.transport}))
        self.process = Mock()
        self.process.poll.return_value = None
        def start(argv, **kwargs):
            self.master = argv
            path = Path(next(x.split('=', 1)[1] for x in argv if x.startswith('ControlPath=')))
            path.touch()
            self.directory = path.parent
            self.assertEqual(self.directory.stat().st_mode & 0o777, 0o700)
            for f in self.directory.iterdir():
                if f.name != 's':
                    self.assertEqual(f.stat().st_mode & 0o777, 0o600)
            return self.process
        self.stack.enter_context(patch.object(sessions.subprocess, 'Popen', side_effect=start))
        self.check = self.stack.enter_context(patch.object(sessions.subprocess, 'run', return_value=SimpleNamespace(returncode=0)))
        self.portal = SimpleNamespace(base_url='https://portal.example', _token=Mock(return_value='secret-fixture-token'))
        def request_grant(instance, credential, **kwargs):
            return self.transport.grant('https://portal.example', instance, credential, **kwargs)
        provider = sessions.SessionProvider('https://portal.example', self.portal._token, request_grant)
        self.manager = sessions.Sessions(provider, self.identity, '/usr/bin/ssh')
        self.addCleanup(self.manager.shutdown)

    def test_approval_precedes_grant_and_each_exact_command(self):
        self.approve.side_effect = lambda *args, **kwargs: self.assertEqual(self.transport.grant.call_count, 0)
        result = self.manager.open(INSTANCE)
        self.approve.assert_called_once_with('https://portal.example', INSTANCE, approved_commands=sessions.READ_COMMANDS)
        self.portal._token.assert_called_once_with()
        self.transport.grant.assert_called_once_with('https://portal.example', INSTANCE, 'secret-fixture-token')
        self.assertIn('check', self.check.call_args.args[0])
        self.assertFalse((self.directory / 'token').exists())
        self.assertFalse((self.directory / 'session').exists())
        self.assertIn('IdentityAgent=' + str(self.folder / 'agent'), self.master)
        self.assertLess(self.master.index('ControlMaster=yes'), self.master.index('ControlMaster=no'))
        self.approve.side_effect = None
        with patch.object(sessions, '_bounded', return_value={'exit_code': 0, 'timed_out': False}) as bounded:
            self.manager.run(result['session_id'], 'printf hello')
            self.approve.assert_called_with('https://portal.example', INSTANCE, 'printf hello', approved_commands=())
            argv = bounded.call_args.args[0]
            self.assertIn('ProxyCommand=/usr/bin/false', argv)
            self.assertEqual(argv[-2:], ['ubuntu@alias', 'printf hello'])
            self.assertNotIn('secret-fixture-token', str(argv))
        self.manager.close(result['session_id'])
        self.assertFalse(self.directory.exists())
        self.stop.assert_called_once_with(self.process)

    def test_open_denial_never_grants(self):
        self.approve.side_effect = ValueError('denied')
        with self.assertRaises(ValueError):
            self.manager.open(INSTANCE)
        self.transport.grant.assert_not_called()

    def test_temporary_key_requires_independent_approval_and_uses_only_configured_public_key(self):
        self.transport.grant.return_value = confirmed_grant()
        self.approve.side_effect = lambda *args, **kwargs: self.assertEqual(self.transport.grant.call_count, 0)
        result = self.manager.open(INSTANCE, temporary_key=True)
        self.assertEqual(self.approve.call_args_list[0].args, ('https://portal.example', INSTANCE))
        self.assertEqual(self.approve.call_args_list[1].kwargs, {'temporary_key': True})
        self.transport.grant.assert_called_once_with('https://portal.example', INSTANCE,
            'secret-fixture-token', guest_public_key=PUBLIC)
        self.assertEqual((self.directory / 'guest.pub').read_text(), PUBLIC + '\n')
        self.assertEqual(set(result), {'session_id', 'instance_id', 'expires_in'})
        self.assertIn('-N', self.master)
        self.assertEqual(self.master[-3:], ['-N', '-T', 'ubuntu@alias'])
        for forbidden in ('authorized_keys', 'tee ', 'mkdir ', 'guestPublicKey', 'secret-fixture-token'):
            self.assertNotIn(forbidden, repr(self.master) + repr(result))
        self.assertFalse((self.directory / 'token').exists())
        self.assertFalse((self.directory / 'session').exists())

    def test_registration_approval_denial_never_requests_token_or_grant(self):
        self.approve.side_effect = [None, ValueError('denied')]
        with self.assertRaises(ValueError):
            self.manager.open(INSTANCE, temporary_key=True)
        self.portal._token.assert_not_called()
        self.transport.grant.assert_not_called()

    def test_temporary_key_must_be_an_explicit_boolean(self):
        for value in ('true', 1, None, {}):
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.manager.open(INSTANCE, temporary_key=value)
        self.approve.assert_not_called()
        self.transport.grant.assert_not_called()

    def test_temporary_key_rejection_ambiguity_and_bad_expiry_never_start_ssh_or_retry(self):
        cases = [confirmed_grant(guestKeyRegistered=False), confirmed_grant(guestKeyRegistered='true'),
                 confirmed_grant(61), confirmed_grant(-1), confirmed_grant(expiresAt='invalid'),
                 confirmed_grant(expiresAt='2099-01-01T00:00:00'), {'knownHostsLine': 'alias ssh-ed25519 AAAA'}]
        for granted in cases:
            self.transport.grant.reset_mock()
            self.transport.grant.return_value = granted
            directory = self.folder / 'failed-session'
            directory.mkdir()
            with self.subTest(granted=granted), patch.object(sessions.subprocess, 'Popen') as start, \
                    patch.object(sessions.tempfile, 'mkdtemp', return_value=str(directory)):
                with self.assertRaises(ValueError):
                    self.manager.open(INSTANCE, temporary_key=True)
                start.assert_not_called()
                self.transport.grant.assert_called_once()
                self.assertFalse(self.manager._sessions)
                self.assertFalse(directory.exists())
        self.transport.grant.side_effect = transport.Denied('registration denied')
        self.transport.grant.reset_mock()
        with patch.object(sessions.subprocess, 'Popen') as start, self.assertRaises(ValueError):
            self.manager.open(INSTANCE, temporary_key=True)
        start.assert_not_called()
        self.transport.grant.assert_called_once()

    def test_upstream_expiry_bounds_check_timeout_in_both_modes(self):
        for temporary_key in (False, True):
            self.transport.grant.return_value = confirmed_grant(2)
            sid = self.manager.open(INSTANCE, temporary_key=temporary_key)['session_id']
            self.assertGreater(self.check.call_args.kwargs['timeout'], 0)
            self.assertLessEqual(self.check.call_args.kwargs['timeout'], 2)
            self.manager.close(sid)

    def test_expiry_during_master_start_or_final_check_closes_and_never_returns_session(self):
        for stage in ('start', 'check'):
            clock = [100.0]
            self.transport.grant.return_value = confirmed_grant(1)
            original_start = sessions.subprocess.Popen.side_effect
            def start(*args, **kwargs):
                process = original_start(*args, **kwargs)
                if stage == 'start':
                    clock[0] += 2
                return process
            def check(*args, **kwargs):
                self.assertLessEqual(kwargs['timeout'], 1)
                clock[0] += 2
                return SimpleNamespace(returncode=0)
            with patch.object(sessions.time, 'monotonic', side_effect=lambda: clock[0]), \
                    patch.object(sessions.subprocess, 'Popen', side_effect=start), \
                    patch.object(sessions.subprocess, 'run', side_effect=check):
                with self.assertRaises(ValueError):
                    self.manager.open(INSTANCE, temporary_key=True)
            self.assertFalse(self.directory.exists())
            self.assertFalse(self.manager._sessions)

    def test_expiry_waiting_for_socket_and_check_timeout_cleanup_without_retry(self):
        original_start = sessions.subprocess.Popen.side_effect
        self.transport.grant.return_value = confirmed_grant(1)
        clock = [100.0]
        def start(*args, **kwargs):
            process = original_start(*args, **kwargs)
            (self.directory / 's').unlink()
            return process
        with patch.object(sessions.time, 'monotonic', side_effect=lambda: clock[0]), \
                patch.object(sessions.time, 'sleep', side_effect=lambda _: clock.__setitem__(0, clock[0] + 2)), \
                patch.object(sessions.subprocess, 'Popen', side_effect=start) as spawned:
            with self.assertRaises(ValueError):
                self.manager.open(INSTANCE, temporary_key=True)
            spawned.assert_called_once()
        self.assertFalse(self.directory.exists())
        self.check.assert_not_called()
        self.transport.grant.assert_called_once()
        self.transport.grant.reset_mock()
        self.transport.grant.return_value = confirmed_grant(2)
        self.check.side_effect = subprocess.TimeoutExpired('ssh check', 2)
        with self.assertRaises(ValueError):
            self.manager.open(INSTANCE, temporary_key=True)
        self.assertFalse(self.directory.exists())
        self.assertFalse(self.manager._sessions)
        self.transport.grant.assert_called_once()

    def test_local_identity_rejects_multiple_keys_symlink_and_writable_file(self):
        for public in (PUBLIC + '\n' + PUBLIC, '-----BEGIN OPENSSH PRIVATE KEY-----\nsecret'):
            self.identity.write_text(public)
            with self.assertRaises(ValueError):
                self.manager.open(INSTANCE, temporary_key=True)
        self.identity.write_text(PUBLIC)
        self.identity.chmod(0o666)
        with self.assertRaises(ValueError):
            self.manager.open(INSTANCE, temporary_key=True)
        self.identity.chmod(0o644)
        link = self.folder / 'link.pub'
        link.symlink_to(self.identity)
        self.manager.identity = link
        with self.assertRaises(ValueError):
            self.manager.open(INSTANCE, temporary_key=True)
        self.portal._token.assert_not_called()
        self.transport.grant.assert_not_called()

    def test_bad_commands_and_denial_never_execute(self):
        sid = self.manager.open(INSTANCE)['session_id']
        with patch.object(sessions, '_bounded') as run:
            for command in ('', 'a\nb', 'a\rb', 'a\x1bb', 'x' * 513, '한글'):
                with self.assertRaises(ValueError):
                    self.manager.run(sid, command)
            self.approve.side_effect = ValueError('denied')
            with self.assertRaises(ValueError):
                self.manager.run(sid, 'printf not-yet-approved')
            run.assert_not_called()

    def test_master_death_prevents_fallback(self):
        sid = self.manager.open(INSTANCE)['session_id']
        self.process.poll.return_value = 1
        with patch.object(sessions, '_bounded') as run:
            with self.assertRaises(ValueError):
                self.manager.run(sid, 'pwd')
            run.assert_not_called()
        self.assertFalse(self.directory.exists())

    def test_only_command_input_and_output_extend_idle(self):
        with patch.object(sessions.time, 'monotonic', return_value=100) as clock, \
             patch.object(sessions.threading, 'Timer') as timer, patch.object(sessions, '_bounded') as execute:
            opened = self.manager.open(INSTANCE)
            sid = opened['session_id']
            self.assertEqual(opened['expires_in'], 7200)
            self.assertIn('ServerAliveInterval=0', self.master)
            self.assertEqual(timer.call_args.args[0], 900)
            clock.return_value = 999
            self.assertEqual(self.manager.open(INSTANCE)['session_id'], sid)
            self.assertEqual(self.manager._sessions[sid]['idle_until'], 1000)

            def output(*args, on_output):
                self.assertEqual(self.manager._sessions[sid]['idle_until'], 1899)
                clock.return_value = 1010
                on_output()
                clock.return_value = 1030  # the process exits silently after its output
                return {'exit_code': 0, 'timed_out': False}

            execute.side_effect = output
            self.manager.run(sid, 'hostname')
            self.manager._expire(sid)
            self.assertEqual(timer.call_args.args[0], 880)
            clock.return_value = 1909
            self.assertTrue(self.manager.open(INSTANCE)['reused'])
            clock.return_value = 1910
            self.manager._expire(sid)
            self.assertFalse(self.directory.exists())
            self.assertNotIn(sid, self.manager._sessions)
            self.approve.assert_called_once()

    def test_command_activity_cannot_extend_the_hard_deadline(self):
        with patch.object(sessions.time, 'monotonic', return_value=100) as clock, \
             patch.object(sessions.threading, 'Timer'), \
             patch.object(sessions, '_bounded', return_value={'exit_code': 0, 'timed_out': False}) as execute:
            sid = self.manager.open(INSTANCE)['session_id']
            for instant in range(900, 7300, 800):
                clock.return_value = instant
                self.manager.run(sid, 'pwd')
            clock.return_value = 7299
            self.manager.run(sid, 'pwd')
            self.assertEqual(execute.call_args.args[1], 1)
            clock.return_value = 7300
            with self.assertRaisesRegex(ValueError, 'expired'):
                self.manager.run(sid, 'pwd')
            self.assertFalse(self.directory.exists())

    def test_idle_expiry_while_waiting_for_supplemental_approval(self):
        with patch.object(sessions.time, 'monotonic', return_value=100) as clock, \
             patch.object(sessions.threading, 'Timer'), patch.object(sessions, '_bounded') as execute:
            sid = self.manager.open(INSTANCE)['session_id']
            clock.return_value = 998
            self.approve.side_effect = lambda *a, **kw: setattr(clock, 'return_value', 1001)
            with self.assertRaisesRegex(ValueError, 'expired during approval'):
                self.manager.run(sid, 'printf additional')
            execute.assert_not_called()

    def test_timeout_closes_master_and_private_directory(self):
        sid = self.manager.open(INSTANCE)['session_id']
        with patch.object(sessions, '_bounded', return_value={'exit_code': -15, 'timed_out': True}):
            self.manager.run(sid, 'sleep 90')
        self.assertFalse(self.directory.exists())
        self.assertFalse(self.manager._sessions)

    def test_expiry_during_approval_and_session_limit(self):
        sid = self.manager.open(INSTANCE)['session_id']
        with patch.object(sessions, 'MAX_SESSIONS', 1):
            with self.assertRaises(ValueError):
                self.manager.open('33333333-3333-4333-8333-333333333333')
        self.approve.side_effect = lambda *args, **kwargs: self.manager._sessions[sid].update(expires=0)
        with self.assertRaises(ValueError):
            self.manager.run(sid, 'printf fresh')
        self.assertFalse(self.directory.exists())

    def test_unhealthy_master_cleans_up(self):
        self.check.return_value.returncode = 255
        with self.assertRaises(ValueError):
            self.manager.open(INSTANCE)
        self.assertFalse(self.directory.exists())
        self.stop.assert_called_once_with(self.process)
        self.assertFalse(self.manager._sessions)

    def test_grant_denial_reports_http_status_only(self):
        denied = ValueError('private server error: secret-fixture-token')
        denied.http_status = 403
        self.transport.grant.side_effect = denied
        with self.assertRaisesRegex(ValueError, r'^Portal SSH grant request failed \(HTTP 403\)\.$'):
            self.manager.open(INSTANCE)

    def test_relay_errors_report_last_trusted_stage_and_clean_up(self):
        self.process.poll.return_value = 255
        start = sessions.subprocess.Popen.side_effect
        for stage, expected in (
                ('upgrade', 'WebSocket upgrade'), ('http-403', 'WebSocket upgrade failed (HTTP 403)'),
                ('redeem', 'did not confirm SSH grant redemption'), ('ready', 'returned no SSH data'),
                ('ssh-data', 'relay returned SSH data'), ('secret-fixture-token', 'Local OpenSSH failed')):
            with self.subTest(stage=stage):
                def fail(argv, **kwargs):
                    proc = start(argv, **kwargs)
                    self.assertTrue(json.loads((self.directory / 'session').read_text())['reportStage'])
                    (self.directory / 'relay-stage').write_text(stage)
                    return proc
                with patch.object(sessions.subprocess, 'Popen', side_effect=fail):
                    with self.assertRaises(ValueError) as exc:
                        self.manager.open(INSTANCE)
                self.assertIn(expected, str(exc.exception))
                self.assertNotIn('secret-fixture-token', str(exc.exception))
                self.assertFalse(self.directory.exists())

    def test_shutdown_closes_sessions(self):
        self.manager.open(INSTANCE)
        self.manager.shutdown()
        self.assertFalse(self.directory.exists())
        self.assertFalse(self.manager._sessions)

    def test_read_catalogue_reuses_one_master_without_more_dialogs(self):
        sid = self.manager.open(INSTANCE)['session_id']
        with patch.object(sessions, '_bounded', return_value={'exit_code': 0, 'timed_out': False}) as run:
            for _ in range(2):
                for command in sessions.READ_COMMANDS:
                    self.manager.run(sid, command)
        self.assertEqual(run.call_count, 2 * len(sessions.READ_COMMANDS))
        self.approve.assert_called_once()
        self.transport.grant.assert_called_once()

    def test_plans_are_exact_ordered_and_consumed_even_on_nonzero_exit(self):
        commands = ['printf first', 'printf second']
        sid = self.manager.open(INSTANCE, commands=commands)['session_id']
        self.approve.assert_called_once_with('https://portal.example', INSTANCE,
                                             approved_commands=sessions.READ_COMMANDS + tuple(commands))
        result = {'exit_code': 1, 'timed_out': False}
        with patch.object(sessions, '_bounded', return_value=result) as run:
            with self.assertRaisesRegex(ValueError, 'approved order'):
                self.manager.run(sid, 'printf second')
            run.assert_not_called()
            self.manager.run(sid, 'printf first')
            self.manager.run(sid, 'pwd')
            self.manager.run(sid, 'printf second')
            self.assertEqual(run.call_count, 3)
        self.approve.assert_called_once()
        self.assertEqual(self.manager._sessions[sid]['commands'], [])

    def test_only_one_supplemental_plan_and_no_wildcard_permission_or_offline_replay(self):
        sid = self.manager.open(INSTANCE, temporary_key=True)['session_id']
        commands = ['printf *.log', 'printf next']
        with patch.object(sessions, '_bounded', return_value={'exit_code': 0, 'timed_out': False}) as run:
            self.manager.run(sid, commands[0], additional_commands=commands[1:])
            self.approve.assert_called_with('https://portal.example', INSTANCE, commands[0],
                                            approved_commands=tuple(commands[1:]))
            self.assertEqual(self.approve.call_count, 3)
            self.manager.run(sid, 'printf next')
            for command in ('printf something.log', 'printf *.log', 'printf next', 'printf OTHER'):
                with self.subTest(command=command), self.assertRaisesRegex(ValueError, 'one supplemental approval'):
                    self.manager.run(sid, command)
            self.assertEqual(run.call_count, 2)
            self.assertEqual(self.approve.call_count, 3)

    def test_supplemental_denial_spends_attempt_but_keeps_read_permissions(self):
        sid = self.manager.open(INSTANCE)['session_id']
        self.approve.side_effect = ValueError('denied')
        with patch.object(sessions, '_bounded', return_value={'exit_code': 0, 'timed_out': False}) as run:
            with self.assertRaisesRegex(ValueError, 'denied'):
                self.manager.run(sid, 'printf denied', additional_commands=['printf extra'])
            for command in ('printf denied', 'printf extra', 'printf new'):
                with self.assertRaisesRegex(ValueError, 'one supplemental approval'):
                    self.manager.run(sid, command)
            run.assert_not_called()
            self.manager.run(sid, 'hostname')
        self.assertEqual(self.approve.call_count, 2)
        self.assertEqual(self.manager._sessions[sid]['commands'], [])

    def test_same_vm_open_reuses_session_without_new_permissions_or_dialog(self):
        first = self.manager.open(INSTANCE, commands=['printf first'])
        again = self.manager.open(INSTANCE, temporary_key=True, commands=['printf new'])
        self.assertEqual(first['session_id'], again['session_id'])
        self.assertTrue(again['reused'])
        self.assertIn('unchanged', again['instructions'])
        self.approve.assert_called_once()
        self.transport.grant.assert_called_once()
        self.assertEqual(self.manager._sessions[first['session_id']]['commands'], ['printf first'])

    def test_invalid_or_oversized_plans_never_show_dialog_or_start_commands(self):
        cases = ['printf x', ['x'] * 7, ['x' * 512, 'y' * 257], ['bad\ncommand'],
                 ['bad\rcommand'], ['bad\tcommand'], ['bad\x1bcommand'], ['fullwidth：'], [1]]
        for commands in cases:
            with self.subTest(commands=commands), self.assertRaises(ValueError):
                self.manager.open(INSTANCE, commands=commands)
        self.approve.assert_not_called()
        sid = self.manager.open(INSTANCE)['session_id']
        with patch.object(sessions, '_bounded') as run:
            for commands in cases:
                with self.subTest(commands=commands), self.assertRaises(ValueError):
                    self.manager.run(sid, 'printf supplement', additional_commands=commands)
            with self.assertRaises(ValueError):
                self.manager.run(sid, 'printf ' + 'x' * 500, additional_commands=['y' * 300])
            run.assert_not_called()
        self.approve.assert_called_once()
        self.assertFalse(self.manager._sessions[sid]['supplemental_used'])

    def test_provider_grants_always_validate_all_host_and_routing_fields(self):
        invalid = {'websocketPath': '/other-relay', 'hostKeyAlias': 'other-instance',
                   'knownHostsLine': 'unrelated ' + PUBLIC, 'username': 'root;id',
                   'id': 'invalid', 'grantToken': 'short', 'expiresAt': '2099-01-01T00:00:00Z'}
        for key, value in invalid.items():
            for candidate in (confirmed_grant(**{key: value}),
                              {k: v for k, v in confirmed_grant().items() if k != key}):
                self.transport.grant.return_value = candidate
                with self.subTest(key=key, candidate=candidate), patch.object(sessions.subprocess, 'Popen') as start:
                    with self.assertRaises(ValueError):
                        self.manager.open(INSTANCE)
                    start.assert_not_called()
                    self.assertFalse(self.manager._sessions)

    def test_private_identity_rejected(self):
        with self.assertRaises(ValueError):
            sessions.Sessions(self.manager.provider, str(self.folder / 'private'), '/usr/bin/ssh')


if __name__ == '__main__':
    unittest.main()
