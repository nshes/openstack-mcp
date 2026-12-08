import base64
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import quote, unquote, urlsplit

from mcp.server.fastmcp import FastMCP
from mcp.server.fastmcp.exceptions import ToolError
from mcp.types import ToolAnnotations

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from portal_mcp import Portal
import portal_mcp_objects as objects

TOKEN = 'object-test-' + 'a' * 48
SIGNATURE = 'short-lived-secret-signature'
KEY = 'media/hello world.txt'
PRESIGN = '/api/v2/storage/buckets/assets/presign'


class ObjectTransferTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='portal-object-test-')
        self.directory = Path(self.temp.name)
        self.downloads = self.directory / 'downloads'
        self.downloads.mkdir(mode=0o700)
        self.token_file = self.directory / 'token'
        self.token_file.write_text(TOKEN)
        self.token_file.chmod(0o600)
        self.calls = []
        self.stored = {KEY: b'original object'}
        self.signed_url = None
        self.signed_method = None
        self.presign_denied = False
        self.data_error = False
        self.redirect = False
        self.truncated = False
        self.unknown_length = False
        self.denied = False
        owner = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def reply(self, code, value=b'', content_type='application/octet-stream'):
                if isinstance(value, dict):
                    value = json.dumps(value).encode()
                    content_type = 'application/json'
                self.send_response(code)
                self.send_header('Content-Type', content_type)
                self.send_header('Content-Length', str(len(value)))
                self.end_headers()
                self.wfile.write(value)

            def handle_request(self):
                body = self.rfile.read(int(self.headers.get('Content-Length', '0')))
                auth = self.headers.get('Authorization')
                owner.calls.append((self.command, self.path, auth, body))
                if self.path == PRESIGN:
                    if auth != 'Bearer ' + TOKEN or owner.presign_denied:
                        return self.reply(403, {'detail': TOKEN + ' ' + SIGNATURE})
                    payload = json.loads(body)
                    signed_url = owner.signed_url
                    if signed_url is None:
                        signed_url = owner.origin + '/s3-data/assets/' + quote(payload['key'], safe='/')
                        signed_url += '?X-Amz-Signature=' + SIGNATURE
                    return self.reply(200, {'method': owner.signed_method or payload['operation'], 'url': signed_url,
                                            'bearer': TOKEN, 'headers': {'Authorization': 'Bearer ' + TOKEN}})
                if urlsplit(self.path).path.startswith('/s3-data/assets/'):
                    if auth is not None:
                        return self.reply(403, {'detail': TOKEN})
                    if owner.data_error:
                        return self.reply(500, {'detail': TOKEN + ' ' + SIGNATURE})
                    if owner.redirect:
                        self.send_response(302)
                        self.send_header('Location', owner.origin + '/credential-trap?secret=' + SIGNATURE)
                        self.send_header('Content-Length', '0')
                        self.end_headers()
                        return
                    key = unquote(urlsplit(self.path).path.removeprefix('/s3-data/assets/'))
                    if self.command == 'PUT':
                        owner.stored[key] = body
                        return self.reply(204)
                    if key not in owner.stored:
                        return self.reply(404, {'detail': TOKEN + ' ' + SIGNATURE})
                    if self.command == 'DELETE':
                        del owner.stored[key]
                        return self.reply(204)
                    if owner.truncated:
                        self.send_response(200)
                        self.send_header('Content-Length', str(len(owner.stored[key]) + 10))
                        self.end_headers()
                        self.wfile.write(owner.stored[key])
                        self.close_connection = True
                        return
                    if owner.unknown_length:
                        self.send_response(200)
                        self.end_headers()
                        self.wfile.write(owner.stored[key])
                        return
                    return self.reply(200, owner.stored[key])
                self.reply(404, {'detail': TOKEN})

            do_POST = handle_request
            do_GET = handle_request
            do_PUT = handle_request
            do_DELETE = handle_request
        self.backend = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        self.origin = f'http://127.0.0.1:{self.backend.server_port}'
        self.thread = threading.Thread(target=self.backend.serve_forever, daemon=True)
        self.thread.start()
        self.portal = Portal(self.origin, self.token_file, allow_loopback_http=True)
        self.portal.download_dir = self.downloads
        self.server = FastMCP('object-transfers-test')

        def tool(name, *, destructive=False, idempotent=True):
            return self.server.tool(name=name, structured_output=True,
                annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=destructive,
                    idempotentHint=idempotent, openWorldHint=False),
                meta={'requiredPortalScopes': list(objects.SCOPES[name])})

        async def run(name, operation):
            if self.denied:
                raise ToolError('MCP authorization denied.')
            return operation(self.portal)

        objects.register(tool, run)

    def tearDown(self):
        self.backend.shutdown()
        self.backend.server_close()
        self.thread.join()
        self.temp.cleanup()

    async def call(self, tool_name, **arguments):
        result = (await self.server.call_tool(tool_name, arguments))[1]
        self.safe(result)
        return result

    def safe(self, value):
        for private in (TOKEN, SIGNATURE, 'X-Amz-Signature', self.origin):
            self.assertNotIn(private, str(value))

    async def upload(self, data=b'updated object', key=KEY):
        return await self.call('bucket_object_upload', name='assets', key=key,
                               content_base64=base64.b64encode(data).decode())

    async def test_real_http_upload_overwrite_download_delete_never_sends_portal_bearer_to_data(self):
        upload = await self.upload()
        self.assertEqual(upload, {'bucket': 'assets', 'key': KEY, 'bytes': 14})
        self.assertEqual(self.stored[KEY], b'updated object')
        download = await self.call('bucket_object_download', name='assets', key=KEY)
        saved = Path(download['local_file'])
        self.assertEqual(saved.parent, self.downloads)
        self.assertEqual(saved.read_bytes(), b'updated object')
        info = saved.stat()
        self.assertEqual(info.st_uid, os.geteuid())
        self.assertEqual(stat.S_IMODE(info.st_mode), 0o600)
        self.assertEqual(download['bytes'], 14)
        deleted = await self.call('bucket_object_delete', name='assets', key=KEY, confirm_key=KEY)
        self.assertEqual(deleted, {'bucket': 'assets', 'key': KEY, 'status': 'deleted'})
        self.assertNotIn(KEY, self.stored)
        presigns = [call for call in self.calls if call[1] == PRESIGN]
        data = [call for call in self.calls if call[1] != PRESIGN]
        self.assertEqual([json.loads(call[3]) for call in presigns],
                         [{'key': KEY, 'operation': operation} for operation in ('PUT', 'GET', 'DELETE')])
        self.assertTrue(all(call[0] == 'POST' and call[2] == 'Bearer ' + TOKEN for call in presigns))
        self.assertEqual([call[0] for call in data], ['PUT', 'GET', 'DELETE'])
        self.assertTrue(all(call[2] is None and SIGNATURE in call[1] for call in data))
        self.assertEqual(data[0][3], b'updated object')

    async def test_metadata_and_authorization_guard_before_presign_or_local_file(self):
        tools = {tool.name: tool for tool in await self.server.list_tools()}
        self.assertEqual(set(tools), set(objects.SCOPES))
        for name, tool in tools.items():
            self.assertEqual(tool.meta['requiredPortalScopes'], ['storage:write'])
            self.assertFalse(tool.annotations.readOnlyHint)
            self.assertFalse(tool.annotations.idempotentHint)
            self.assertEqual(tool.annotations.destructiveHint, name != 'bucket_object_download')
        self.denied = True
        for tool, arguments in [('bucket_object_upload', {'content_base64': 'dGVzdA=='}),
                                ('bucket_object_download', {}), ('bucket_object_delete', {'confirm_key': KEY})]:
            with self.assertRaisesRegex(ToolError, 'MCP authorization denied'):
                await self.server.call_tool(tool, dict(name='assets', key=KEY, **arguments))
        self.assertEqual(self.calls, [])
        self.assertEqual(list(self.downloads.iterdir()), [])

    async def test_exact_resource_origin_query_and_method_are_validated_before_data_request(self):
        resource = self.origin + '/s3-data/assets/' + quote(KEY, safe='/')
        query = '?X-Amz-Signature=' + SIGNATURE
        invalid = [resource.replace('127.0.0.1', 'localhost') + query,
                   resource.replace('/assets/', '/other-bucket/') + query,
                   resource.replace('hello%20world.txt', 'another.txt') + query,
                   resource.replace('/media/', '/media%2F') + query,
                   self.origin + '/api/profile' + query,
                   resource, resource + '?unrelated=value', resource + query + '#fragment',
                   resource + query + '&bad=has space', resource + query + '&bad=한글',
                   resource + '?X-Amz-Signature=' + 'a' * 8193]
        for index, url in enumerate(invalid):
            with self.subTest(case=index):
                self.calls.clear()
                self.signed_url = url
                with self.assertRaisesRegex(ToolError, 'configured portal') as raised:
                    await self.upload()
                self.safe(raised.exception)
                self.assertEqual(len(self.calls), 1)
                self.assertEqual(self.calls[0][1], PRESIGN)
        self.calls.clear()
        self.signed_url = None
        self.signed_method = 'GET'
        with self.assertRaisesRegex(ToolError, 'invalid object transfer'):
            await self.upload()
        self.assertEqual(len(self.calls), 1)

    async def test_invalid_keys_buckets_content_and_delete_confirmation_never_presign(self):
        for key in ('', '.', '..', 'media/../secret', 'media/./secret', 'line\nbreak', 'x' * 1025, '\ud800'):
            with self.subTest(key=repr(key)), self.assertRaises(ToolError):
                await self.upload(key=key)
        with self.assertRaises(ToolError):
            await self.call('bucket_object_upload', name='../../profile', key=KEY, content_base64='dGVzdA==')
        for content in ('not base64!', 'é'):
            with self.assertRaises(ToolError):
                await self.call('bucket_object_upload', name='assets', key=KEY, content_base64=content)
        for confirmation in ('', KEY + ' ', KEY.upper()):
            with self.assertRaisesRegex(ToolError, 'Confirmation'):
                await self.call('bucket_object_delete', name='assets', key=KEY, confirm_key=confirmation)
        self.assertEqual(self.calls, [])
        self.assertEqual(self.stored[KEY], b'original object')

    async def test_disabled_unprivate_unowned_or_symlink_directory_never_presigns(self):
        self.portal.download_dir = None
        with self.assertRaisesRegex(ToolError, 'download-dir'):
            await self.call('bucket_object_download', name='assets', key=KEY)
        self.portal.download_dir = self.downloads
        self.downloads.chmod(0o755)
        with self.assertRaisesRegex(ToolError, 'mode 0700'):
            await self.call('bucket_object_download', name='assets', key=KEY)
        self.downloads.chmod(0o700)
        with patch.object(objects.os, 'geteuid', return_value=os.geteuid() + 1):
            with self.assertRaisesRegex(ToolError, 'owned by this user'):
                await self.call('bucket_object_download', name='assets', key=KEY)
        link = self.directory / 'symlink-downloads'
        link.symlink_to(self.downloads, target_is_directory=True)
        self.portal.download_dir = link
        with self.assertRaises(ToolError):
            await self.call('bucket_object_download', name='assets', key=KEY)
        self.assertEqual(self.calls, [])
        self.assertEqual(list(self.downloads.iterdir()), [])

    async def test_download_does_not_clobber_existing_files_or_follow_file_symlinks(self):
        existing = self.downloads / ('object-' + 'a' * 32)
        existing.write_bytes(b'keep existing file')
        target = self.directory / 'target'
        target.write_bytes(b'keep symlink target')
        link = self.downloads / ('object-' + 'b' * 32)
        link.symlink_to(target)
        for identifier in ('a' * 32, 'b' * 32):
            with patch.object(objects.uuid, 'uuid4', return_value=SimpleNamespace(hex=identifier)):
                with self.assertRaises(ToolError):
                    await self.call('bucket_object_download', name='assets', key=KEY)
        self.assertEqual(existing.read_bytes(), b'keep existing file')
        self.assertEqual(target.read_bytes(), b'keep symlink target')
        self.assertTrue(link.is_symlink())
        self.assertEqual(self.calls, [])

    async def test_download_cleanup_on_authorization_data_redirect_and_local_write_errors(self):
        self.presign_denied = True
        with self.assertRaisesRegex(ToolError, 'HTTP 403') as raised:
            await self.call('bucket_object_download', name='assets', key=KEY)
        self.safe(raised.exception)
        self.assertEqual(list(self.downloads.iterdir()), [])
        self.presign_denied = False
        self.data_error = True
        with self.assertRaisesRegex(ToolError, 'HTTP 500') as raised:
            await self.call('bucket_object_download', name='assets', key=KEY)
        self.safe(raised.exception)
        self.assertEqual(list(self.downloads.iterdir()), [])
        self.data_error = False
        self.redirect = True
        with self.assertRaisesRegex(ToolError, 'HTTP 302') as raised:
            await self.call('bucket_object_download', name='assets', key=KEY)
        self.safe(raised.exception)
        self.assertFalse(any('/credential-trap' in call[1] for call in self.calls))
        self.assertEqual(list(self.downloads.iterdir()), [])
        self.redirect = False
        with patch.object(objects.os, 'fsync', side_effect=OSError(TOKEN + SIGNATURE)):
            with self.assertRaisesRegex(ToolError, 'Could not save object') as raised:
                await self.call('bucket_object_download', name='assets', key=KEY)
        self.safe(raised.exception)
        self.assertEqual(list(self.downloads.iterdir()), [])

    async def test_truncated_http_download_is_rejected_and_partial_file_removed(self):
        self.truncated = True
        with self.assertRaisesRegex(ToolError, 'interrupted') as raised:
            await self.call('bucket_object_download', name='assets', key=KEY)
        self.safe(raised.exception)
        self.assertEqual(list(self.downloads.iterdir()), [])

    async def test_upload_and_streaming_download_limits(self):
        self.assertEqual(objects.MAX_INLINE_BYTES, 1024 * 1024)
        self.assertEqual(objects.MAX_OBJECT_BYTES, 64 * 1024 * 1024)
        with patch.object(objects, 'MAX_INLINE_BYTES', 8):
            for data in (b'x' * 9, b'x' * 12):
                with self.assertRaisesRegex(ToolError, 'larger than 1 MiB'):
                    await self.upload(data)
            self.assertEqual(self.calls, [])
            self.assertEqual((await self.upload(b'x' * 8))['bytes'], 8)
        self.stored[KEY] = b'x' * 65537
        with patch.object(objects, 'MAX_OBJECT_BYTES', 65536):
            for unknown_length in (False, True):
                self.unknown_length = unknown_length
                with self.assertRaisesRegex(ToolError, '64 MiB download limit'):
                    await self.call('bucket_object_download', name='assets', key=KEY)
                self.assertEqual(list(self.downloads.iterdir()), [])


if __name__ == '__main__':
    unittest.main()
