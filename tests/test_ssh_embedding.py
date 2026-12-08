"""Exercise the public SSH API with a local fixture backend, without portal APIs."""
import base64
import contextlib
import datetime
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import textwrap
import unittest
from unittest.mock import Mock, patch

from mcp.server.fastmcp import FastMCP
from mcp.server.fastmcp.exceptions import ToolError

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from ssh_mcp import READ_COMMANDS, SessionProvider, Sessions, register_ssh_tools
import portal_mcp_sessions as session_core

INSTANCE = '11111111-1111-4111-8111-111111111111'
PUBLIC = 'ssh-ed25519 ' + base64.b64encode(b'\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20' + b'x' * 32).decode()


class EmbeddingTests(unittest.IsolatedAsyncioTestCase):
    async def test_fixture_provider_mounts_only_ssh_and_executes_through_one_local_master(self):
        with contextlib.ExitStack() as stack:
            root = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix='ssh-embed-')))
            identity = root / 'guest.pub'
            identity.write_text(PUBLIC)
            identity.chmod(0o644)
            agent = stack.enter_context(socket.socket(socket.AF_UNIX))
            agent.bind(str(root / 'agent'))
            stack.enter_context(patch.dict(os.environ, {'SSH_AUTH_SOCK': str(root / 'agent')}))
            approve = stack.enter_context(patch.object(session_core, '_approve'))
            ssh = root / 'ssh'
            ssh.write_text('#!' + sys.executable + '\n' + textwrap.dedent('''\
                import json, pathlib, shlex, sys, time
                args = sys.argv[1:]
                if '-N' in args:
                    control = pathlib.Path(next(x.split('=', 1)[1] for x in args if x.startswith('ControlPath=')))
                    proxy = shlex.split(next(x.split('=', 1)[1] for x in args if x.startswith('ProxyCommand=')))
                    config = json.loads(pathlib.Path(proxy[proxy.index('--session-file') + 1]).read_text())
                    assert config['portal'] == 'https://fixture.example'
                    assert pathlib.Path(config['tokenFile']).read_text() == 'fixture-private-credential'
                    assert config['grant']['hostKeyAlias'].startswith('instance-')
                    assert 'StrictHostKeyChecking=yes' in args and 'ForwardAgent=no' in args
                    control.touch()
                    while True:
                        time.sleep(60)
                elif '-O' in args:
                    sys.exit(0 if pathlib.Path(args[args.index('-S') + 1]).exists() else 255)
                else:
                    assert 'ProxyCommand=/usr/bin/false' in args and 'IdentityAgent=none' in args
                    print('fixture:' + args[-1])
                '''))
            ssh.chmod(0o700)
            events = []
            def credential():
                events.append('credential')
                return 'fixture-private-credential'
            def request_grant(instance, token, *, guest_public_key=None):
                events.append(('fixture-grant-route', instance, token, guest_public_key))
                return {'id': '22222222-2222-4222-8222-222222222222', 'grantToken': 'fixture-private-grant',
                    'websocketPath': '/ws/local-ssh', 'hostKeyAlias': 'instance-' + instance, 'username': 'fixture',
                    'knownHostsLine': 'instance-' + instance + ' ' + PUBLIC,
                    'expiresAt': (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=30)).isoformat()}
            sessions = Sessions(SessionProvider('https://fixture.example', credential, request_grant), identity, ssh)
            stack.callback(sessions.shutdown)
            server = FastMCP('Independent fixture backend')
            register_ssh_tools(server, lambda: sessions, authorize_tool=lambda name: events.append(('authorized', name)))
            tools = await server.list_tools()
            self.assertEqual({tool.name for tool in tools}, {'ssh_session_open', 'ssh_session_run', 'ssh_session_close'})
            self.assertTrue(all(tool.meta is None for tool in tools))
            opened = (await server.call_tool('ssh_session_open', {'instance_id': INSTANCE,
                      'commands': ['printf planned']}))[1]
            sid = opened['session_id']
            private_directory = sessions._sessions[sid]['directory']
            for command in ('hostname', 'hostname', 'printf planned'):
                result = (await server.call_tool('ssh_session_run', {'session_id': sid, 'command': command}))[1]
                self.assertEqual(result['stdout'], 'fixture:' + command + '\n')
                self.assertEqual(result['exit_code'], 0)
                self.assertNotIn('fixture-private', str(result))
            reused = (await server.call_tool('ssh_session_open', {'instance_id': INSTANCE}))[1]
            self.assertEqual(reused['session_id'], sid)
            self.assertTrue(reused['reused'])
            approve.assert_called_once_with('https://fixture.example', INSTANCE,
                                           approved_commands=READ_COMMANDS + ('printf planned',))
            self.assertEqual(events[:3], [('authorized', 'ssh_session_open'), 'credential',
                ('fixture-grant-route', INSTANCE, 'fixture-private-credential', None)])
            self.assertEqual(events.count('credential'), 1)
            self.assertFalse((private_directory / 'token').exists())
            self.assertFalse((private_directory / 'session').exists())
            self.assertEqual((await server.call_tool('ssh_session_close', {'session_id': sid}))[1], {'closed': True})
            self.assertFalse(private_directory.exists())
            with self.assertRaises(ToolError):
                await server.call_tool('ssh_session_run', {'session_id': sid, 'command': 'hostname'})

    async def test_authorization_precedes_independent_session_binding_for_all_three_tools(self):
        provider = Mock(side_effect=AssertionError('must not run'))
        authorized = []
        def deny(name):
            authorized.append(name)
            raise PermissionError('private credential detail')
        server = FastMCP('Denied fixture')
        register_ssh_tools(server, provider, authorize_tool=deny)
        for name, arguments in (
                ('ssh_session_open', {'instance_id': INSTANCE}),
                ('ssh_session_run', {'session_id': 'sid', 'command': 'hostname'}),
                ('ssh_session_close', {'session_id': 'sid'})):
            with self.subTest(name=name), self.assertRaisesRegex(ToolError, 'MCP authorization denied') as error:
                await server.call_tool(name, arguments)
            self.assertNotIn('private credential', str(error.exception))
        self.assertEqual(len(authorized), 3)
        provider.assert_not_called()

    def test_public_api_imports_with_portal_adapter_modules_unavailable(self):
        result = subprocess.run([sys.executable, '-c', textwrap.dedent('''\
            import sys
            for name in ('portal_mcp', 'portal_mcp_openstack', 'portal_mcp_ssh', 'portal_mcp_instances',
                         'portal_mcp_workloads', 'portal_mcp_account', 'portal_mcp_compute', 'portal_mcp_objects'):
                sys.modules[name] = None
            from ssh_mcp import SessionProvider, Sessions, register_ssh_tools
            assert callable(register_ssh_tools)
            ''')], cwd=ROOT, capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == '__main__':
    unittest.main()
