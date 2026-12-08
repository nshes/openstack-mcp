import base64
import datetime
import hashlib
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import portal_ssh_transport as transport
from portal_mcp import build_server

INSTANCE = '11111111-1111-4111-8111-111111111111'
PUBLIC = 'ssh-ed25519 ' + base64.b64encode(b'\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20' + b'x' * 32).decode()


def granted(seconds=30, **changes):
    value = {'id': '22222222-2222-4222-8222-222222222222', 'grantToken': 'private-grant-token',
             'hostKeyAlias': 'instance-' + INSTANCE, 'username': 'ubuntu', 'websocketPath': '/ws/local-ssh',
             'knownHostsLine': 'instance-' + INSTANCE + ' ' + PUBLIC,
             'expiresAt': (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=seconds)).isoformat(),
             'guestKeyRegistered': True}
    value.update(changes)
    return value


class GrantTests(unittest.TestCase):
    def setUp(self):
        self.connection = Mock()
        self.response = self.connection.getresponse.return_value
        self.response.status = 201
        self.response.read.return_value = json.dumps(granted()).encode()
        self.https = patch.object(transport.http.client, 'HTTPSConnection', return_value=self.connection)
        self.https.start()
        self.addCleanup(self.https.stop)

    def test_temporary_payload_has_only_canonical_local_public_key_on_original_route(self):
        result = transport.grant('https://portal.example', INSTANCE, 'local-token',
                                 guest_public_key=PUBLIC + ' local-only comment\n')
        args, kwargs = self.connection.request.call_args
        self.assertEqual(args, ('POST', '/api/v2/instances/' + INSTANCE + '/ssh-grants'))
        self.assertEqual(json.loads(kwargs['body']), {'guestPublicKey': PUBLIC})
        self.assertIs(result['guestKeyRegistered'], True)
        self.connection.request.assert_called_once()
        self.connection.close.assert_called_once()

    def test_old_signature_and_empty_body_are_unchanged(self):
        result = granted(120)
        del result['guestKeyRegistered']
        self.response.read.return_value = json.dumps(result).encode()
        self.assertEqual(transport.grant('https://portal.example', INSTANCE, 'local-token', None), result)
        self.assertEqual(self.connection.request.call_args.kwargs['body'], b'{}')

    def test_http_denial_has_only_trusted_status_metadata(self):
        for status in (401, 403):
            self.response.status = status
            self.response.read.return_value = b'private-response-body'
            with self.subTest(status=status), self.assertRaises(transport.Denied) as raised:
                transport.grant('https://portal.example', INSTANCE, 'local-token')
            self.assertEqual(raised.exception.http_status, status)
            self.assertEqual(str(raised.exception), 'Portal rejected SSH access (HTTP ' + str(status) + ').')
        self.assertIsNone(transport.Denied('other failure').http_status)

    def test_registration_requires_literal_confirmation_and_expiry_at_most_60_seconds(self):
        for changes in ({'guestKeyRegistered': False}, {'guestKeyRegistered': 'true'},
                        {'guestKeyRegistered': 1}, {'expiresAt': 'invalid'},
                        {'expiresAt': '2099-01-01T00:00:00'}):
            value = granted(**changes)
            with self.subTest(changes=changes), self.assertRaises((ValueError, KeyError)):
                transport.validate_grant(value, INSTANCE, temporary_key=True)
        for seconds in (-1, 61, 300):
            with self.subTest(seconds=seconds), self.assertRaises(ValueError):
                transport.validate_grant(granted(seconds), INSTANCE, temporary_key=True)
        for key in ('guestKeyRegistered', 'expiresAt'):
            value = granted()
            del value[key]
            with self.subTest(missing=key), self.assertRaises((ValueError, KeyError)):
                transport.validate_grant(value, INSTANCE, temporary_key=True)

    def test_denial_ambiguous_reply_and_transport_error_are_never_retried(self):
        cases = [(403, b'{}'), (201, b'{}'), (201, b'not json'),
                 (201, json.dumps(granted()).encode()[:-1] + b',"guestKeyRegistered":false}'),
                 (201, json.dumps(granted(61)).encode()), (201, json.dumps(granted(guestKeyRegistered=False)).encode())]
        for status, body in cases:
            self.connection.request.reset_mock()
            self.response.status, self.response.read.return_value = status, body
            with self.subTest(status=status, body=body), self.assertRaises(ValueError):
                transport.grant('https://portal.example', INSTANCE, 'local-token', guest_public_key=PUBLIC)
            self.connection.request.assert_called_once()
        self.connection.request.reset_mock()
        self.connection.request.side_effect = OSError('ambiguous transport error')
        with self.assertRaises(OSError):
            transport.grant('https://portal.example', INSTANCE, 'local-token', guest_public_key=PUBLIC)
        self.connection.request.assert_called_once()

    def test_key_options_private_material_multiple_keys_and_mismatched_blob_fail_before_network(self):
        for key in ('command="id" ' + PUBLIC, '-----BEGIN OPENSSH PRIVATE KEY-----',
                    PUBLIC + '\n' + PUBLIC, 'ssh-rsa ' + PUBLIC.split()[1]):
            with self.subTest(key=key), self.assertRaises(ValueError):
                transport.grant('https://portal.example', INSTANCE, 'local-token', guest_public_key=key)
        self.connection.request.assert_not_called()

    def test_bundled_and_downloadable_helpers_are_identical(self):
        bundled = ROOT / 'portal_ssh_transport.py'
        self.assertEqual(bundled.resolve(), Path(transport.__file__).resolve())
        self.assertEqual(transport.canonical_public_key(PUBLIC + ' installed helper'), PUBLIC)
        canonical = ROOT.parent / 'portal/src/main/resources/static/downloads/portal_ssh.py'
        if canonical.is_file():
            self.assertEqual(bundled.read_bytes(), canonical.read_bytes())


class WebSocketHandshakeTests(unittest.TestCase):
    nonce = bytes(range(16))
    accept = base64.b64encode(hashlib.sha1(
        base64.b64encode(nonce) + b'258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest()).decode()

    def connect(self, *, status='101 Switching Protocols', version='HTTP/1.1', headers=None, tls_error=None):
        if headers is None:
            headers = ['Upgrade: websocket', 'Connection: Upgrade', 'Sec-WebSocket-Accept: ' + self.accept]
        header_bytes = headers if isinstance(headers, bytes) else '\r\n'.join(headers).encode('ascii')
        response = version.encode('ascii') + b' ' + status.encode('ascii') + b'\r\n' + header_bytes + b'\r\n\r\n'
        self.raw, self.socket = Mock(), Mock()
        self.socket.recv.side_effect = [bytes([value]) for value in response]
        context = SimpleNamespace(wrap_socket=Mock(return_value=self.socket, side_effect=tls_error))
        with patch.object(transport.ssl, 'create_default_context', return_value=context), \
             patch.object(transport.socket, 'create_connection', return_value=self.raw), \
             patch.object(transport.secrets, 'token_bytes', return_value=self.nonce):
            return transport.WebSocket('https://portal.example', '/ws/local-ssh', 'private-bearer')

    def test_repeated_diagnostics_and_split_connection_tokens_allow_valid_upgrade(self):
        ws = self.connect(headers=['Upgrade: WebSocket', 'Connection: keep-alive', 'Connection: Upgrade',
            'Sec-WebSocket-Accept: ' + self.accept, 'Server-Timing: cf;dur=1', 'Server-Timing: edge;dur=2'])
        self.socket.close.assert_not_called()
        self.socket.settimeout.assert_called_once_with(25)
        ws.close()

    def test_unknown_header_values_remain_opaque_and_success_requires_http11(self):
        headers = (b'Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: '
                   + self.accept.encode('ascii') + b'\r\nX-Unrelated: \xff\r\nX-Unrelated: \x80')
        self.connect(headers=headers).close()
        for version in ('HTTP/1.0', 'HTTP/2', 'private-protocol'):
            with self.subTest(version=version), self.assertRaises(transport.Denied):
                self.connect(version=version)
            self.socket.close.assert_called_once()

    def test_unsolicited_extensions_and_subprotocol_are_rejected(self):
        valid = ['Upgrade: websocket', 'Connection: Upgrade', 'Sec-WebSocket-Accept: ' + self.accept]
        for header in ('Sec-WebSocket-Protocol: ssh', 'Sec-WebSocket-Extensions: permessage-deflate'):
            with self.subTest(header=header), self.assertRaises(transport.Denied):
                self.connect(headers=valid + [header])
            self.socket.close.assert_called_once()

    def test_accept_must_match_exactly_and_security_headers_cannot_be_ambiguous(self):
        valid = ['Upgrade: websocket', 'Connection: Upgrade', 'Sec-WebSocket-Accept: ' + self.accept]
        cases = [valid[:-1] + ['Sec-WebSocket-Accept: wrong-accept']]
        for name, value in [('Sec-WebSocket-Accept', self.accept), ('Upgrade', 'websocket'),
                            ('Sec-WebSocket-Protocol', 'ssh'), ('Sec-WebSocket-Extensions', 'extension')]:
            cases.append(valid + [name + ': ' + value, name.lower() + ': ' + value])
        for headers in cases:
            with self.subTest(headers=headers), self.assertRaises(transport.Denied):
                self.connect(headers=headers)
            self.socket.close.assert_called_once()

    def test_http_status_precedes_header_validation_and_does_not_echo_values(self):
        for status in (401, 403):
            with self.subTest(status=status), self.assertRaises(transport.Denied) as raised:
                self.connect(status=str(status) + ' Rejected',
                    headers=b'Server-Timing: private-response\r\nServer-Timing: \xff\r\nSec-WebSocket-Accept: invalid')
            self.assertEqual(raised.exception.http_status, status)
            self.assertEqual(str(raised.exception), 'Relay WebSocket upgrade rejected (HTTP ' + str(status) + ').')
            self.socket.close.assert_called_once()

    def test_tls_failure_closes_raw_socket(self):
        with self.assertRaises(OSError):
            self.connect(tls_error=OSError('TLS failed'))
        self.raw.close.assert_called_once()

    def test_invalid_http_status_has_no_status_metadata_and_closes_socket(self):
        for status in ('000 Invalid', '999 Invalid', 'private-status'):
            with self.subTest(status=status), self.assertRaises(transport.Denied) as raised:
                self.connect(status=status)
            self.assertIsNone(raised.exception.http_status)
            self.socket.close.assert_called_once()


class RelayStageTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix='relay-stage-test-')
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.token = self.root / 'token'
        self.token.write_text('private-bearer')
        self.token.chmod(0o600)
        self.session = self.root / 'session'
        self.stage = self.root / 'relay-stage'
        self.granted = granted()

    def write_session(self, report_stage):
        self.session.write_text(json.dumps({'portal': 'https://portal.example',
            'tokenFile': str(self.token), 'grant': self.granted, 'reportStage': report_stage}))
        self.session.chmod(0o600)

    def test_optional_milestones_follow_verified_protocol_and_only_report_first_bytes(self):
        self.write_session(True)
        seen = []
        ws = Mock()
        frames = iter([(1, True, json.dumps({'type': 'ready', 'grantId': self.granted['id']}).encode()),
                       (2, True, b''), (2, False, b'SS'), (0, True, b'H-2.0-fixture\r\n'), (8, True, b'')])
        def receive():
            seen.append(self.stage.read_text())
            return next(frames)
        ws.receive.side_effect = receive
        def upgrade(*args):
            seen.append(self.stage.read_text())
            return ws
        with patch.object(transport, 'WebSocket', side_effect=upgrade), \
             patch.object(transport.threading, 'Thread'), \
             patch.object(transport.sys, 'stdout', SimpleNamespace(buffer=Mock())):
            transport.relay(self.session)
        self.assertEqual(seen, ['upgrade', 'redeem', 'ready', 'ready', 'ssh-data', 'ssh-data'])
        ws.socket.settimeout.assert_called_once_with(900)
        self.assertEqual(self.stage.read_text(), 'ssh-data')
        self.assertEqual(self.stage.stat().st_mode & 0o777, 0o600)
        ws.close.assert_called_once()

    def test_http_rejection_reports_only_status_and_reporting_requires_literal_true(self):
        for reporting in (True, False, 'true'):
            self.write_session(reporting)
            self.stage.unlink(missing_ok=True)
            with patch.object(transport, 'WebSocket', side_effect=transport.Denied('private-error', http_status=403)), \
                 self.assertRaises(transport.Denied):
                transport.relay(self.session)
            if reporting is True:
                self.assertEqual(self.stage.read_text(), 'http-403')
            else:
                self.assertFalse(self.stage.exists())

    def test_30_second_heartbeat_uses_control_frames_only(self):
        self.write_session(False)
        ws = Mock()
        ready = json.dumps({'type': 'ready', 'grantId': self.granted['id']}).encode()
        ws.receive.side_effect = [(1, True, ready), (10, True, b''), (8, True, b'')]
        with patch.object(transport, 'WebSocket', return_value=ws), \
             patch.object(transport.threading, 'Thread') as thread, \
             patch.object(transport.time, 'monotonic', return_value=0) as clock, \
             patch.object(transport.select, 'select') as select, patch.object(transport.os, 'read', return_value=b''):
            def wait(readers, writers, errors, timeout):
                self.assertEqual(timeout, 30)
                if clock.return_value == 0:
                    clock.return_value = 30
                    return [], [], []
                return [0], [], []
            select.side_effect = wait
            thread.return_value.start.side_effect = lambda: thread.call_args.kwargs['target']()
            transport.relay(self.session)
        self.assertEqual([call.args[0] for call in ws.send.call_args_list], [1, 9, 8])

    def test_reporting_rejects_public_directory_and_never_follows_stage_symlink(self):
        self.write_session(True)
        self.root.chmod(0o755)
        with patch.object(transport, 'WebSocket') as connect, self.assertRaises(transport.Denied):
            transport.relay(self.session)
        connect.assert_not_called()
        self.root.chmod(0o700)
        self.stage.symlink_to(self.token)
        with patch.object(transport, 'WebSocket') as connect, self.assertRaises(OSError):
            transport.relay(self.session)
        connect.assert_not_called()
        self.assertEqual(self.token.read_text(), 'private-bearer')


class DesktopSchemaTests(unittest.IsolatedAsyncioTestCase):
    async def test_boolean_defaults_false_and_no_model_key_username_or_path_inputs(self):
        desktop = SimpleNamespace(open=Mock(return_value={'session_id': 'opaque-session'}))
        server = build_server(lambda: SimpleNamespace(), desktop_sessions=lambda: desktop)
        tool = next(tool for tool in await server.list_tools() if tool.name == 'ssh_session_open')
        self.assertEqual(set(tool.inputSchema['properties']), {'instance_id', 'temporary_key', 'commands'})
        self.assertEqual(tool.inputSchema['properties']['temporary_key']['type'], 'boolean')
        self.assertIs(tool.inputSchema['properties']['temporary_key']['default'], False)
        self.assertEqual(tool.inputSchema['required'], ['instance_id'])
        await server.call_tool('ssh_session_open', {'instance_id': INSTANCE})
        desktop.open.assert_called_once_with(INSTANCE, temporary_key=False, commands=None)
        desktop.open.reset_mock()
        await server.call_tool('ssh_session_open', {'instance_id': INSTANCE, 'temporary_key': True})
        desktop.open.assert_called_once_with(INSTANCE, temporary_key=True, commands=None)
        desktop.open.reset_mock()
        await server.call_tool('ssh_session_open', {'instance_id': INSTANCE, 'temporary_key': True,
            'guestPublicKey': 'model-controlled key', 'username': 'root', 'identity': '/tmp/model.pub'})
        desktop.open.assert_called_once_with(INSTANCE, temporary_key=True, commands=None)
        desktop.open.reset_mock()
        for value in ('true', 1, None):
            with self.subTest(value=value), self.assertRaises(Exception):
                await server.call_tool('ssh_session_open', {'instance_id': INSTANCE, 'temporary_key': value})
        desktop.open.assert_not_called()


if __name__ == '__main__':
    unittest.main()
