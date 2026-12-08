import os
import stat
import unittest
from contextlib import ExitStack
from types import SimpleNamespace
from unittest.mock import patch

import portal_mcp_sessions as sessions


class WindowsApprovalTest(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(patch.object(sessions.sys, 'platform', 'linux'))
        stack.enter_context(patch.object(sessions.os, 'uname', return_value=SimpleNamespace(release='microsoft-standard-WSL2')))
        stack.enter_context(patch.object(sessions.os, 'getuid', return_value=1000))
        self.socket = stack.enter_context(patch.object(sessions.Path, 'lstat', autospec=True,
            return_value=SimpleNamespace(st_mode=stat.S_IFSOCK | 0o700, st_uid=1000)))
        self.run = stack.enter_context(patch.object(sessions.subprocess, 'run'))
        self.run.return_value.returncode = 0
        self.origin = 'https://portal.example'
        self.instance = '11111111-1111-4111-8111-111111111111'

    def test_plan_is_literal_and_only_local_wslg_receives_it(self):
        exact = 'printf "<b>%s</b>" "$USER"'
        with patch.dict(os.environ, {'WAYLAND_DISPLAY': '/tmp/foreign', 'DISPLAY': 'remote:0'}):
            sessions._approve(self.origin, self.instance, approved_commands=('hostname', exact))
        self.assertEqual(str(self.socket.call_args.args[0]), '/mnt/wslg/runtime-dir/wayland-0')
        argv, options = self.run.call_args.args[0], self.run.call_args.kwargs
        self.assertEqual(argv[0], '/usr/bin/zenity')
        for flag in ('--no-markup', '--default-cancel', '--timeout=60'):
            self.assertIn(flag, argv)
        for value in (self.origin, self.instance, 'hostname', exact):
            self.assertIn(value, argv[-1])
        self.assertNotIn('DISPLAY', options['env'])
        self.assertEqual(options['env']['WAYLAND_DISPLAY'], 'wayland-0')
        self.assertEqual(options['env']['GDK_BACKEND'], 'wayland')

    def test_denial_timeout_and_unavailable_desktop(self):
        for status in (1, 5, -1):
            self.run.return_value.returncode = status
            with self.assertRaisesRegex(ValueError, 'denied'):
                sessions._approve(self.origin, self.instance, temporary_key=True)
        self.run.reset_mock()
        self.socket.return_value.st_uid = 2000
        with self.assertRaises(ValueError):
            sessions._approve(self.origin, self.instance)
        self.socket.side_effect = FileNotFoundError()
        with self.assertRaisesRegex(ValueError, 'WSLg'):
            sessions._approve(self.origin, self.instance)
        self.run.assert_not_called()
