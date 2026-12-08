import asyncio
import base64
import concurrent.futures
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import textwrap
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from portal_mcp import Portal
from portal_mcp_key import AgentKey, canonical_origin
from mcp.server.fastmcp.exceptions import ToolError
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

USER = '11111111-1111-4111-8111-111111111111'
TOKEN = 'mcp-session-test-' + 'a' * 48


class AgentKeyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not all(shutil.which(tool) for tool in ('ssh-agent', 'ssh-add', 'ssh-keygen')):
            raise RuntimeError('Tests require OpenSSH 10.6+ with ssh-mldsa44-ed25519 support')
        cls.files = tempfile.TemporaryDirectory(prefix='portal-mcp-agent-test-')
        cls.directory = Path(cls.files.name)
        cls.private = cls.directory / 'identity'
        cls.public = cls.directory / 'identity.pub'
        generated = subprocess.run(['ssh-keygen', '-q', '-t', 'mldsa44-ed25519', '-N', '', '-f', str(cls.private)],
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=15)
        if generated.returncode:
            cls.files.cleanup()
            raise RuntimeError('Tests require OpenSSH 10.6+ with ssh-mldsa44-ed25519 support')
        cls.socket = cls.directory / 'agent.sock'
        cls.agent = subprocess.Popen(['ssh-agent', '-D', '-a', str(cls.socket)],
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(100):
            if cls.socket.exists():
                break
            time.sleep(.02)
        else:
            cls.agent.terminate()
            cls.agent.wait(timeout=5)
            cls.files.cleanup()
            raise RuntimeError('Disposable ssh-agent did not start')
        cls.environment = patch.dict(os.environ, {'SSH_AUTH_SOCK': str(cls.socket)})
        cls.environment.start()
        subprocess.run(['ssh-add', str(cls.private)], check=True, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL)
        cls.private.unlink()  # Every signing test must work without any private key file.
        cls.key = AgentKey(cls.public)
        cls.allowed = cls.directory / 'allowed-signers'
        cls.allowed.write_text('test ' + cls.key.public_key + '\n')

    @classmethod
    def tearDownClass(cls):
        cls.environment.stop()
        cls.agent.terminate()
        cls.agent.wait(timeout=5)
        cls.files.cleanup()

    def verify(self, signature, message, namespace, *, accepted=True, allowed=None):
        path = self.directory / 'signature'
        path.write_text(signature)
        result = subprocess.run(['ssh-keygen', '-Y', 'verify', '-f', str(allowed or self.allowed), '-I', 'test',
                                 '-n', namespace, '-s', str(path)], input=message.encode('ascii'),
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5)
        if accepted:
            self.assertEqual(result.returncode, 0, result.stderr.decode())
        else:
            self.assertNotEqual(result.returncode, 0)

    def test_agent_signature_uses_only_canonical_temporary_public_material(self):
        commented = self.directory / 'commented.pub'
        commented.write_text(self.key.public_key + ' 사용자 컴퓨터 command="ignored"\n', encoding='utf-8')
        key = AgentKey(commented)
        self.assertEqual(key.public_key, self.key.public_key)
        original_run = subprocess.run
        signed = []

        def run(command, **options):
            public = Path(command[command.index('-f') + 1])
            self.assertNotEqual(public, self.public)
            self.assertEqual(public.read_text(), self.key.public_key + '\n')
            self.assertFalse(public.with_suffix('').exists())
            self.assertTrue(stat.S_IMODE(public.parent.stat().st_mode) == 0o700)
            self.assertEqual(options['env']['SSH_ASKPASS_REQUIRE'], 'never')
            self.assertTrue(options['start_new_session'])
            self.assertEqual(options['timeout'], 10)
            signed.append(public)
            return original_run(command, **options)

        origin = canonical_origin('https://CLOUD.MINGYO.KIM:443/')
        with patch('portal_mcp_key.subprocess.run', side_effect=run):
            signature = key.enrollment(origin, USER)
        self.assertTrue(signed)
        self.assertFalse(signed[0].exists())
        self.verify(signature, origin + '\n' + USER + '\n', 'portal-mcp-enroll-v1')

    def test_cli_enrollment_uses_default_portal_and_never_starts_mcp(self):
        result = subprocess.run([sys.executable, str(ROOT / 'portal_mcp.py'), '--public-key', str(self.public),
                                 '--enroll-for', USER], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                timeout=15, check=True)
        self.verify(result.stdout.decode(), 'https://cloud.mingyo.kim\n' + USER + '\n',
                    'portal-mcp-enroll-v1')
        self.assertNotIn(TOKEN, result.stderr.decode())

    def test_private_paths_symlinks_and_invalid_public_keys_are_rejected(self):
        for path in (self.private, Path('relative.pub')):
            with patch('portal_mcp_key.os.open', side_effect=AssertionError('must not open this path')):
                with self.assertRaises(ValueError):
                    AgentKey(path)
        link = self.directory / 'linked.pub'
        link.symlink_to(self.public)
        with self.assertRaises(ValueError):
            AgentKey(link)
        invalid = self.directory / 'invalid.pub'
        for data in ('-----BEGIN OPENSSH PRIVATE KEY-----', 'ssh-rsa AAAA',
                     'ssh-ed25519 ' + base64.b64encode(b'invalid').decode(),
                     'ssh-mldsa44-ed25519 ' + base64.b64encode(b'invalid').decode(),
                     self.key.public_key + '\n' + self.key.public_key):
            invalid.write_text(data)
            with self.assertRaises(ValueError):
                AgentKey(invalid)
        plain = self.directory / 'plain'
        subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(plain)], check=True)
        plain.unlink()
        with self.assertRaises(ValueError):
            AgentKey(plain.with_suffix('.pub'))
        with patch.dict(os.environ, {'SSH_AUTH_SOCK': ''}):
            with self.assertRaisesRegex(ValueError, 'ssh-agent'):
                self.key.enrollment('https://cloud.example.org', USER)

    def test_hybrid_verification_rejects_untrusted_key_message_namespace_and_each_component_tamper(self):
        message = 'https://cloud.example.org\n' + USER + '\n'
        namespace = 'portal-mcp-enroll-v1'
        signature = self.key.sign(message, namespace)
        self.verify(signature, message, namespace)
        self.verify(signature, message + 'tampered', namespace, accepted=False)
        self.verify(signature, message, 'portal-mcp-login-v1', accepted=False)
        other = self.directory / 'other'
        subprocess.run(['ssh-keygen', '-q', '-t', 'mldsa44-ed25519', '-N', '', '-f', str(other)], check=True)
        other.unlink()
        wrong = AgentKey(other.with_suffix('.pub'))
        untrusted = self.directory / 'untrusted-signers'
        untrusted.write_text('test ' + wrong.public_key + '\n')
        self.verify(signature, message, namespace, accepted=False, allowed=untrusted)
        with self.assertRaisesRegex(ValueError, 'OpenSSH 10.6'):
            wrong.sign(message, namespace)

        binary = bytearray(base64.b64decode(''.join(signature.splitlines()[1:-1])))
        self.assertEqual(binary[:10], b'SSHSIG\x00\x00\x00\x01')

        def field(offset):
            size = int.from_bytes(binary[offset:offset + 4], 'big')
            return offset + 4, offset + 4 + size

        offset = 10
        for _ in range(4):  # Public key, namespace, reserved, hash algorithm.
            _, offset = field(offset)
        signature_start, _ = field(offset)
        algorithm_start, algorithm_end = field(signature_start)
        self.assertEqual(binary[algorithm_start:algorithm_end], b'ssh-mldsa44-ed25519')
        raw_start, raw_end = field(algorithm_end)
        self.assertEqual(raw_end - raw_start, 2420 + 64)
        for component_offset in (0, 2420):
            changed = bytearray(binary)
            changed[raw_start + component_offset] ^= 1
            armor = ('-----BEGIN SSH SIGNATURE-----\n'
                     + '\n'.join(textwrap.wrap(base64.b64encode(changed).decode(), 70))
                     + '\n-----END SSH SIGNATURE-----\n')
            self.verify(armor, message, namespace, accepted=False)

    def test_real_login_fixture_caches_and_refreshes_session_without_exposing_token(self):
        requests, logins = [], []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def reply(self, status, value):
                data = json.dumps(value).encode()
                self.send_response(status)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_POST(self):
                if self.path != '/api/mcp/session' or self.headers.get('Authorization'):
                    return self.reply(400, {})
                data = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
                outer.assertEqual(set(data), {'publicKey', 'nonce', 'issuedAt', 'signature'})
                outer.assertEqual(data['publicKey'], outer.key.public_key)
                outer.assertRegex(data['nonce'], r'^[0-9a-f]{64}$')
                outer.assertIs(type(data['issuedAt']), int)
                outer.assertLess(abs(time.time() - data['issuedAt']), 10)
                outer.verify(data['signature'], origin + '\n' + str(data['issuedAt']) + '\n' + data['nonce'] + '\n',
                             'portal-mcp-login-v1')
                logins.append(data)
                self.reply(200, {'access_token': TOKEN, 'expires_in': 300})

            def do_GET(self):
                requests.append(self.headers.get('Authorization'))
                if self.headers.get('Authorization') != 'Bearer ' + TOKEN:
                    return self.reply(401, {})
                self.reply(200, [{'id': USER, 'name': 'demo ' + TOKEN, 'status': 'ACTIVE'}])

        server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        origin = 'http://127.0.0.1:' + str(server.server_port)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            portal = Portal(origin, public_key=self.public, allow_loopback_http=True)
            with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
                results = list(pool.map(lambda _: portal.instances(), range(4)))
            self.assertEqual(len(logins), 1)
            self.assertEqual(len(requests), 4)
            self.assertNotIn(TOKEN, json.dumps(results))
            portal._session_deadline = 0
            portal.instances()
            self.assertEqual(len(logins), 2)
            self.assertNotEqual(logins[0]['nonce'], logins[1]['nonce'])

            async def stdio_roundtrip():
                params = StdioServerParameters(
                    command=sys.executable,
                    args=[str(ROOT / 'portal_mcp.py'), '--portal', origin, '--public-key', str(self.public),
                          '--allow-loopback-http'],
                    env={'SSH_AUTH_SOCK': os.environ['SSH_AUTH_SOCK']},
                )
                with tempfile.TemporaryFile(mode='w+') as errors:
                    async with stdio_client(params, errlog=errors) as (reader, writer):
                        async with ClientSession(reader, writer) as client:
                            await client.initialize()
                            result = await client.call_tool('instances_list', {})
                            self.assertFalse(result.isError)
                            self.assertNotIn(TOKEN, result.model_dump_json())
                    errors.seek(0)
                    self.assertNotIn(TOKEN, errors.read())

            asyncio.run(stdio_roundtrip())
            self.assertEqual(len(logins), 3)
            self.assertFalse(self.private.exists())
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)

    def test_origin_validation_and_invalid_sessions(self):
        self.assertEqual(canonical_origin('https://EXAMPLE.ORG:443/'), 'https://example.org')
        for value in ('http://example.org', 'https://user:password@example.org', 'https://example.org/path',
                      'https://example.org?query', 'https://example.org#fragment', 'https://example.org\n',
                      'https://example.org:bad', 'https://example.org:0', 'https://-bad.example'):
            with self.assertRaises(ValueError):
                canonical_origin(value)
        portal = Portal('https://example.org', public_key=self.public)
        for value in ({}, {'access_token': TOKEN, 'expires_in': True},
                      {'access_token': TOKEN, 'expires_in': 0}, {'access_token': 'invalid', 'expires_in': 300}):
            with patch.object(portal.key, 'login', return_value={}), patch.object(portal, '_send', return_value=value):
                with self.assertRaises(ToolError):
                    portal._token()


if __name__ == '__main__':
    unittest.main()
