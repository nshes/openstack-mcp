import base64
import io
import json
from pathlib import Path
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit
import zipfile

from mcp.server.fastmcp.exceptions import ToolError

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from portal_mcp import Portal, build_server
from portal_mcp_workloads import MAX_BUILD_BYTES, SCOPES

APP = '33333333-3333-4333-8333-333333333333'
VM = '11111111-1111-4111-8111-111111111111'
OTHER = '22222222-2222-4222-8222-222222222222'
SECRET = 'private-credential-value'
TOKEN = 'workload-test-' + 'a' * 48
LOG_HEADER = 'Logical runtime events. Raw container diagnostics are restricted to operators.\n'


def archive_base64():
    output = io.BytesIO()
    with zipfile.ZipFile(output, 'w', zipfile.ZIP_DEFLATED) as archive:
        archive.writestr('index.html', '<h1>Public build</h1>')
    return base64.b64encode(output.getvalue()).decode()


class RecordingPortal(Portal):
    def __init__(self):
        self.base_url = 'https://portal.example'
        self.requests = []
        self.logs = LOG_HEADER + '2026-12-07T03:04:05.123456789Z RUNNING\n2026-12-07T04:05:06Z OOM_EXIT\n'
        self.denied = False
        self.conflict = False

    def _request(self, method, path, body=None, **options):
        self.requests.append((method, path, body, options))
        if self.denied or OTHER in path:
            raise ToolError('Portal scope or ownership denied. HTTP 403.')
        if self.conflict:
            raise ToolError('Portal resource or idempotency conflict. HTTP 409.')
        if path.endswith('/logs'):
            return self.logs
        if '/usage' in path:
            return {'start': '2026-12-01T00:00:00Z', 'end': '2026-12-07T00:00:00Z',
                    'replicaSeconds': 120, 'availabilityPercent': None, 'restarts': 1,
                    'oomExits': 0, 'rawLog': SECRET, 'privateUrl': 'http://private-worker'}
        if path.startswith('/api/instances/'):
            return {'id': VM, 'status': 'ACTIVE', 'adminToken': SECRET}
        if '/objects?' in path:
            return {'objects': [], 'limit': 1000, 'secretAccessKey': SECRET}
        if path == '/api/v2/storage':
            return {'configured': True, 'buckets': [{'name': 'assets'}], 'secretAccessKey': SECRET}
        if path.endswith('/tunnel') or path.startswith('/api/v2/storage/'):
            return None
        value = {'id': APP, 'name': 'example-app', 'health': 'healthy', 'revision': 2, 'reservedNanoUnits': 0,
                 'privateUrl': 'http://private-worker', 'command': [SECRET], 'token': SECRET,
                 'replicas': [{'id': VM, 'state': 'STOPPED', 'secretAccessKey': SECRET}]}
        if path.endswith('/bucket'):
            value['bucket'] = None if method == 'DELETE' else dict(body, secretAccessKey=SECRET)
        return [value] if path == '/api/v2/apps' else value


class WorkloadToolTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.portal = RecordingPortal()
        self.server = build_server(lambda: self.portal)

    async def call(self, name, args=None):
        result = await self.server.call_tool(name, args or {})
        # FastMCP returns (content, structured_output) for tools with a dict result.
        value = result[1]
        serialized = json.dumps(value)
        self.assertNotIn(SECRET, serialized)
        self.assertNotIn('private-worker', serialized)
        self.assertNotIn('secretAccessKey', serialized)
        return value

    async def test_scopes_annotations_and_input_schemas(self):
        tools = {item.name: item for item in await self.server.list_tools()}
        for name, scopes in SCOPES.items():
            tool = tools[name]
            self.assertEqual(tool.meta['requiredPortalScopes'], list(scopes))
            self.assertEqual(tool.annotations.readOnlyHint, all(s.endswith(':read') for s in scopes))
            self.assertTrue(tool.annotations.idempotentHint)
            self.assertFalse(tool.annotations.openWorldHint)
            self.assertFalse({'project', 'user_id', 'token', 'shell', 'path'} & set(tool.inputSchema['properties']))
        for name in ['app_stop', 'app_delete', 'app_bucket_detach', 'app_tunnel_disconnect',
                     'storage_vm_detach', 'storage_credential_revoke']:
            self.assertTrue(tools[name].annotations.destructiveHint)
        self.assertEqual(tools['app_user_handoff'].inputSchema['properties']['purpose']['enum'],
                         ['private-endpoint', 'tunnel-token', 'static-site-upload'])

    async def test_keyed_app_actions_and_safe_results(self):
        for name, method, path in [('app_start', 'POST', '/actions/start'),
                                   ('app_stop', 'POST', '/actions/stop'), ('app_delete', 'DELETE', '')]:
            result = await self.call(name, {'app_id': APP, 'idempotency_key': 'action-1'})
            self.assertEqual(result['id'], APP)
            self.assertEqual(self.portal.requests[-1], (method, '/api/v2/apps/' + APP + path, None, {'key': 'action-1'}))
        for bad in ['', 'a' * 129, 'injected\r\nAuthorization: secret']:
            with self.assertRaises(ToolError):
                await self.server.call_tool('app_start', {'app_id': APP, 'idempotency_key': bad})
        self.assertEqual(len(self.portal.requests), 3)

    async def test_bucket_attach_detach_and_server_stopped_gate(self):
        result = await self.call('app_bucket_attach', {'app_id': APP, 'bucket_uri': 's3://assets/media/', 'allow_write': True})
        self.assertEqual(result['bucket'], {'uri': 's3://assets/media/', 'write': True, 'delete': False})
        self.assertEqual(self.portal.requests[-1][0:3], ('PUT', '/api/v2/apps/' + APP + '/bucket',
                         {'uri': 's3://assets/media/', 'write': True, 'delete': False}))
        await self.call('app_bucket_detach', {'app_id': APP})
        self.assertEqual(self.portal.requests[-1][0], 'DELETE')
        self.portal.conflict = True
        with self.assertRaises(ToolError) as error:
            await self.server.call_tool('app_bucket_attach', {'app_id': APP, 'bucket_uri': 's3://assets/'})
        self.assertIn('HTTP 409', str(error.exception))

    async def test_usage_query_validation_and_safe_projection(self):
        result = await self.call('app_usage', {'app_id': APP, 'start': '2026-12-01T00:00:00Z', 'end': '2026-12-07T00:00:00Z'})
        self.assertEqual(result['replicaSeconds'], 120)
        self.assertIsNone(result['availabilityPercent'])
        query = parse_qs(urlsplit(self.portal.requests[-1][1]).query)
        self.assertEqual(query['start'], ['2026-12-01T00:00:00Z'])
        for args in [{'start': '2026-12-32T00:00:00Z'}, {'start': '../profile'},
                     {'start': '2026-12-07T00:00:00Z', 'end': '2026-12-01T00:00:00Z'},
                     {'start': '2024-12-01T00:00:00Z', 'end': '2026-12-01T00:00:00Z'}]:
            with self.assertRaises(ToolError):
                await self.server.call_tool('app_usage', {'app_id': APP, **args})
        self.assertEqual(len(self.portal.requests), 1)

    async def test_runtime_events_accept_only_known_timestamp_event_lines(self):
        result = await self.call('app_logs', {'app_id': APP})
        self.assertEqual([v['kind'] for v in result['events']], ['RUNNING', 'OOM_EXIT'])
        self.assertEqual(self.portal.requests[-1][3], {'response_type': 'text'})
        for logs in [SECRET, LOG_HEADER + '2026-12-07T03:04:05Z RUNNING ' + SECRET,
                     LOG_HEADER + '2026-12-07T03:04:05Z TOKEN_' + SECRET,
                     LOG_HEADER + '2026-12-32T03:04:05Z RUNNING\n',
                     LOG_HEADER + '2026-12-07T03:04:05Z RUNNING\n' * 201]:
            self.portal.logs = logs
            with self.assertRaises(ToolError) as error:
                await self.server.call_tool('app_logs', {'app_id': APP})
            self.assertNotIn(SECRET, str(error.exception))

    async def test_static_site_exact_bytes_key_and_bounded_input(self):
        encoded = archive_base64()
        args = {'idempotency_key': 'site-v1', 'name': 'demo-site', 'build_zip_base64': encoded}
        await self.call('app_static_site_deploy', args)
        await self.call('app_static_site_deploy', args)
        self.assertEqual(self.portal.requests[0], self.portal.requests[1])
        method, path, body, options = self.portal.requests[0]
        self.assertEqual((method, path), ('POST', '/api/v2/apps/static-sites?name=demo-site'))
        self.assertEqual(body, base64.b64decode(encoded))
        self.assertEqual(options, {'key': 'site-v1', 'content_type': 'application/zip'})
        for bad in ['', 'not-base64!', base64.b64encode(b'plain file').decode(),
                    'A' * (4 * ((MAX_BUILD_BYTES + 2) // 3) + 4)]:
            with self.assertRaises(ToolError) as error:
                await self.server.call_tool('app_static_site_deploy', dict(args, build_zip_base64=bad))
            self.assertNotIn('not-base64!', str(error.exception))
        with self.assertRaises(ToolError):
            await self.server.call_tool('app_static_site_deploy', dict(args, name='../profile'))
        self.assertEqual(len(self.portal.requests), 2)

    async def test_secret_and_private_endpoint_handoffs_only_read_inventory(self):
        for purpose in ['private-endpoint', 'tunnel-token', 'static-site-upload']:
            result = await self.call('app_user_handoff', {'purpose': purpose, 'app_id': APP})
            self.assertEqual(result['portal_url'], 'https://portal.example/v2/apps')
            self.assertFalse(result['completed'])
            if purpose != 'static-site-upload':
                self.assertEqual(result['app_name'], 'example-app')
        result = await self.call('storage_vm_attach_instructions', {'instance_id': VM})
        self.assertEqual(parse_qs(urlsplit(result['portal_url']).query), {'vm': [VM]})
        result = await self.call('storage_transfer_instructions', {'name': 'assets', 'operation': 'delete'})
        self.assertEqual(result['operation'], 'delete')
        self.assertFalse(result['completed'])
        result = await self.call('storage_credentials_instructions', {'bucket_uri': 's3://assets/media/'})
        self.assertEqual(result['local_request']['json'], {'uri': 's3://assets/media/', 'write': False, 'delete': False})
        self.assertEqual(result['local_request']['required_scope'], 'storage:write')
        self.assertTrue(all(method == 'GET' for method, *_ in self.portal.requests))
        self.assertFalse(any('/presign' in path or '/credentials' in path for _, path, *_ in self.portal.requests))

    async def test_actual_revocations_consume_no_content(self):
        self.assertTrue((await self.call('app_tunnel_disconnect', {'app_id': APP}))['tunnel_disconnected'])
        self.assertTrue((await self.call('storage_vm_detach', {'instance_id': VM}))['storage_detached'])
        self.assertEqual(await self.call('storage_credential_revoke', {'binding_id': 'NUC' + 'A' * 20}), {'revoked': True})
        self.assertTrue(all(method == 'DELETE' for method, *_ in self.portal.requests))

    async def test_untrusted_route_parameters_fail_before_request(self):
        for name, args in [('app_start', {'app_id': '../profile', 'idempotency_key': 'key'}),
                           ('app_logs', {'app_id': APP + '/logs?token=evil'}),
                           ('storage_vm_detach', {'instance_id': '//profile'}),
                           ('storage_credential_revoke', {'binding_id': '../credentials'}),
                           ('storage_transfer_instructions', {'name': 'assets/../../profile'})]:
            with self.assertRaises(ToolError):
                await self.server.call_tool(name, args)
        for uri in ['http://private-worker/', 's3://user:secret@assets/', 's3://assets/private?token=secret',
                    's3://assets/noslash', 's3://assets/%00/', 's3://assets/' + 'x' * 1024 + '/']:
            with self.assertRaises(ToolError):
                await self.server.call_tool('app_bucket_attach', {'app_id': APP, 'bucket_uri': uri})
        self.assertEqual(self.portal.requests, [])

    async def test_scope_guard_and_server_ownership_fail_closed(self):
        args = {'app_start': {'app_id': APP, 'idempotency_key': 'key'},
                'app_stop': {'app_id': APP, 'idempotency_key': 'key'},
                'app_delete': {'app_id': APP, 'idempotency_key': 'key'},
                'app_usage': {'app_id': APP}, 'app_logs': {'app_id': APP},
                'app_bucket_attach': {'app_id': APP, 'bucket_uri': 's3://assets/'},
                'app_bucket_detach': {'app_id': APP}, 'app_tunnel_disconnect': {'app_id': APP},
                'app_static_site_deploy': {'idempotency_key': 'key', 'name': 'demo', 'build_zip_base64': archive_base64()},
                'app_user_handoff': {'purpose': 'private-endpoint', 'app_id': APP},
                'storage_vm_attach_instructions': {'instance_id': VM}, 'storage_vm_detach': {'instance_id': VM},
                'storage_credential_revoke': {'binding_id': 'binding-id'},
                'storage_credentials_instructions': {'bucket_uri': 's3://assets/'},
                'storage_transfer_instructions': {'name': 'assets'}}
        provided = []
        guarded = []
        def deny(name):
            guarded.append(name)
            raise PermissionError(SECRET)
        server = build_server(lambda: provided.append(True), authorize_tool=deny)
        for name in SCOPES:
            with self.assertRaises(ToolError) as error:
                await server.call_tool(name, args[name])
            self.assertIn('MCP authorization denied', str(error.exception))
            self.assertNotIn(SECRET, str(error.exception))
        self.assertEqual(set(guarded), set(SCOPES))
        self.assertEqual(provided, [])
        with self.assertRaises(ToolError) as error:
            await self.server.call_tool('app_delete', {'app_id': OTHER, 'idempotency_key': 'key'})
        self.assertIn('HTTP 403', str(error.exception))


class WorkloadTransportTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='portal-mcp-workload-test-')
        token_file = Path(self.temp.name) / 'token'
        token_file.write_text(TOKEN)
        token_file.chmod(0o600)
        self.requests = []
        owner = self
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass
            def request(self):
                body = self.rfile.read(int(self.headers.get('Content-Length', '0')))
                owner.requests.append((self.command, self.path, self.headers.get('Idempotency-Key'),
                                       self.headers.get('Content-Type'), body, self.headers.get('Authorization')))
                if self.path.endswith('/logs'):
                    value = (LOG_HEADER + '2026-12-07T00:00:00Z RUNNING\n').encode()
                    content_type = 'text/plain'
                elif self.path.endswith('/tunnel') or '/storage/' in self.path:
                    self.send_response(204)
                    self.end_headers()
                    return
                else:
                    if len(owner.requests) == 1:
                        self.send_response(503)
                        self.end_headers()
                        return
                    value = json.dumps({'id': APP, 'health': 'starting', 'claimToken': TOKEN}).encode()
                    content_type = 'application/json'
                self.send_response(200)
                self.send_header('Content-Type', content_type)
                self.send_header('Content-Length', str(len(value)))
                self.end_headers()
                self.wfile.write(value)
            do_GET = request
            do_POST = request
            do_DELETE = request
        self.backend = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        self.thread = threading.Thread(target=self.backend.serve_forever, daemon=True)
        self.thread.start()
        self.portal = Portal(f'http://127.0.0.1:{self.backend.server_port}', token_file, allow_loopback_http=True)
        self.server = build_server(lambda: self.portal)

    def tearDown(self):
        self.backend.shutdown()
        self.backend.server_close()
        self.thread.join()
        self.temp.cleanup()

    async def test_binary_static_deployment_preserves_bytes_and_key_during_retry(self):
        encoded = archive_base64()
        result = await self.server.call_tool('app_static_site_deploy', {
            'name': 'static-demo', 'idempotency_key': 'same-site-key', 'build_zip_base64': encoded})
        self.assertNotIn(TOKEN, str(result))
        self.assertEqual(len(self.requests), 2)
        self.assertEqual(self.requests[0], self.requests[1])
        self.assertEqual(self.requests[0][0:5], ('POST', '/api/v2/apps/static-sites?name=static-demo',
                          'same-site-key', 'application/zip', base64.b64decode(encoded)))

    async def test_text_runtime_events_and_empty_delete_responses(self):
        result = await self.server.call_tool('app_logs', {'app_id': APP})
        self.assertEqual(result[1]['events'][0]['kind'], 'RUNNING')
        for name, args in [('app_tunnel_disconnect', {'app_id': APP}),
                           ('storage_vm_detach', {'instance_id': VM}),
                           ('storage_credential_revoke', {'binding_id': 'NUC' + 'A' * 20})]:
            await self.server.call_tool(name, args)
        self.assertEqual([method for method, *_ in self.requests], ['GET', 'DELETE', 'DELETE', 'DELETE'])


if __name__ == '__main__':
    unittest.main()
