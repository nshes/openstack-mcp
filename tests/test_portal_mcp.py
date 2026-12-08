import asyncio
import base64
import contextlib
import io
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit
import zipfile

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.server.fastmcp.exceptions import ToolError

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from portal_mcp import DESKTOP_SSH_SCOPES, Portal, TOOL_SCOPES, build_server

OWNER = '11111111-1111-4111-8111-111111111111'
OTHER = '22222222-2222-4222-8222-222222222222'
APP = '33333333-3333-4333-8333-333333333333'
CREATE_OPERATION = '44444444-4444-4444-8444-444444444444'
DELETE_OPERATION = '55555555-5555-4555-8555-555555555555'
TOKEN = 'portal-test-' + 'a' * 48
READ_TOKEN = 'portal-read-' + 'b' * 48
DEPLOY = dict(idempotency_key='deploy-1', name='example', image='docker.io/library/demo@sha256:'+'a'*64, port=8080)


def tool_arguments(tool):
    """Supply concrete valid values for every advertised required input."""
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, 'w') as build:
        build.writestr('index.html', '<h1>Guard fixture</h1>')
    inputs = dict(instance_id=OWNER, session_id='desktop-session-fixture', command='printf guard',
                  app_id=APP, operation_id=OWNER, reference=OTHER,
                  notification_id=OWNER, invocation_id=OWNER, job_id=OWNER, service_id=OWNER,
                  name='assets', confirm_name='owned', security_group='web-access', access_rules=['web'],
                  cadence='daily', bucket_uri='s3://assets/', binding_id='binding-id',
                  key='guard.txt', confirm_key='guard.txt', content_base64=base64.b64encode(b'guard').decode(),
                  purpose='private-endpoint', sql='SELECT action FROM events LIMIT 1',
                  idempotency_key='guard-1', image=DEPLOY['image'], port=8080,
                  build_zip_base64=base64.b64encode(archive.getvalue()).decode())
    result = {key: inputs[key] for key in tool.inputSchema.get('required', [])}
    if tool.name == 'instance_create':
        result.update(name='guard-vm', vcpu=0.5, ram_mib=512, root_disk_gib=10)
    if tool.name == 'app_user_handoff':
        result['app_id'] = APP
    return result


class FakePortal:
    def __init__(self):
        self.requests = []
        self.deployments = {}
        self.transient_deploy = True
        self.profile_callback = None
        self.redirect = False
        self.ssh_enabled = True
        self.instance_status = "ACTIVE"
        self.instance_name = 'owned'
        self.instance_exists = True
        self.operations = {}
        owner = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args): pass
            def reply(self, code, body):
                data = json.dumps(body).encode()
                self.send_response(code)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(data)))
                self.end_headers()
                self.wfile.write(data)
            def handle_request(self):
                token = self.headers.get('Authorization', '').removeprefix('Bearer ')
                payload = json.loads(self.rfile.read(int(self.headers['Content-Length']))) if self.headers.get('Content-Length') else None
                owner.requests.append((self.command,self.path,token,self.headers.get('Idempotency-Key'),payload))
                if token not in (TOKEN, READ_TOKEN): return self.reply(401, {'detail': token})
                route = urlsplit(self.path)
                if self.path == '/api':
                    return self.reply(200, {'v2':{'localSsh':{'enabled':owner.ssh_enabled}}})
                if self.path == '/api/profile':
                    if owner.profile_callback: owner.profile_callback()
                    return self.reply(200, {'id': OWNER if token == TOKEN else OTHER, 'username':'user', 'tokens':[{'token':TOKEN}]})
                if self.path == '/api/v2/apps' and self.command == 'POST':
                    if token == READ_TOKEN: return self.reply(403, {'detail':'private-node '+token})
                    key = self.headers.get('Idempotency-Key')
                    if key in owner.deployments and owner.deployments[key] != payload:
                        return self.reply(409, {'detail':'private-node '+token})
                    owner.deployments[key] = payload
                    if owner.transient_deploy:
                        owner.transient_deploy = False
                        return self.reply(503, {'detail':'committed-but-response-unavailable '+token})
                    return self.reply(202, {'id':APP,'name':'example','revision':1,'health':'starting','workerId':'private-node','claimToken':TOKEN})
                if self.path == '/api/instances':
                    if self.command == 'POST':
                        if token == READ_TOKEN: return self.reply(403, {'detail': token})
                        if payload != {'name': 'sdk-lifecycle', 'vcpu': 2, 'ramMiB': 2048,
                                       'rootDiskGiB': 20, 'accessRules': ['base', 'web']}:
                            return self.reply(400, {'detail': 'Invalid create payload.'})
                        owner.instance_name = payload['name']
                        owner.instance_exists = True
                        owner.instance_status = 'BUILD'
                        owner.operations[CREATE_OPERATION] = 'create'
                        return self.reply(202, {'id': CREATE_OPERATION, 'status': 'accepted',
                            'href': '/api/operations/' + CREATE_OPERATION, 'claimToken': TOKEN})
                    if owner.redirect:
                        self.send_response(302); self.send_header('Location','/credential-trap'); self.end_headers(); return
                    if not owner.instance_exists: return self.reply(200, [])
                    return self.reply(200,[{'id':OWNER,'name':owner.instance_name,'status':owner.instance_status,'canSsh':True,
                                           'securityGroups': ['base-access', 'web-access'], 'accessRules': ['base', 'web'],
                                           'host':'private-node','adminToken':TOKEN}])
                if route.path == '/api/instances/'+OTHER: return self.reply(404,{'detail':'private-node '+TOKEN})
                if route.path == '/api/instances/'+OWNER and self.command == 'DELETE':
                    if token == READ_TOKEN: return self.reply(403, {'detail': token})
                    if not owner.instance_exists: return self.reply(404, {})
                    if parse_qs(route.query).get('confirmName') != [owner.instance_name]:
                        return self.reply(400, {'detail': 'Type the instance name to confirm deletion.'})
                    owner.instance_status = 'DELETING'
                    owner.operations[DELETE_OPERATION] = 'delete'
                    return self.reply(202, {'id': DELETE_OPERATION, 'status': 'accepted', 'worker': 'private-node'})
                if self.path.startswith('/api/instances/'):
                    if not owner.instance_exists: return self.reply(404, {})
                    return self.reply(200,{'id':OWNER,'canSsh':owner.instance_status == 'ACTIVE',
                        'status':owner.instance_status,'name':owner.instance_name,
                        'securityGroups': ['base-access', 'web-access'], 'accessRules': ['base', 'web'], 'secret':TOKEN})
                if self.path == '/api/v2/apps': return self.reply(200,[{'id':APP,'health':'healthy','token':TOKEN}])
                if self.path.startswith('/api/v2/apps/'):
                    return self.reply(200,{'id':APP,'health':'healthy','revision':1,'running':1,'healthy':1,
                                           'replicas':[{'id':OTHER,'state':'RUNNING','ready':True,'host':'private-node'}],
                                           'privateUrl':'http://private-node','command':[TOKEN]})
                if self.path.startswith('/api/operations/'):
                    operation_id = self.path.rsplit('/', 1)[1]
                    if operation_id in owner.operations:
                        if owner.operations[operation_id] == 'create': owner.instance_status = 'ACTIVE'
                        else: owner.instance_exists = False
                        return self.reply(200, {'id': operation_id, 'action': owner.operations[operation_id],
                                               'status': 'succeeded', 'message': 'private-node ' + TOKEN})
                    return self.reply(200,{'id':OWNER,'status':'succeeded','message':'private-node '+TOKEN})
                if self.path == '/api/v2/quota':
                    return self.reply(200,{'instances':[{'resource':'compute','used':1,'limit':8,'host':'private-node'}],
                        'workloads':{'apps':{'reservedNanoUnits':1,'limitNanoUnits':8,'secret':TOKEN},
                                     'appsThisMonth':None,'storage':{'bytes':10,'secretAccessKey':TOKEN}}})
                if self.path.endswith('/objects?prefix=media%2F'):
                    return self.reply(200,{'objects':[{'key':'media/a.wav','bytes':10,'modified':1,'grant':TOKEN}],
                                          'limit':1000,'secretAccessKey':TOKEN})
                if self.path == '/api/v2/storage' or self.path.startswith('/api/v2/storage/buckets'):
                    if self.command != 'GET' and token == READ_TOKEN: return self.reply(403,{'detail':TOKEN})
                    if self.command == 'DELETE' and self.path.endswith('/nonempty'): return self.reply(409,{'detail':TOKEN})
                    return self.reply(200,{'configured':True,'bytes':10,'buckets':[{'name':'assets','bytes':10,
                        'secretAccessKey':TOKEN}],'endpoint':'http://private-node','secretAccessKey':TOKEN})
                return self.reply(404,{'detail':'private route'})
            do_GET = handle_request
            do_POST = handle_request
            do_DELETE = handle_request
        self.server = ThreadingHTTPServer(('127.0.0.1',0),Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.origin = f'http://127.0.0.1:{self.server.server_port}'
    def close(self):
        self.server.shutdown(); self.server.server_close(); self.thread.join()


class PortalTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='portal-mcp-test-')
        self.token_file = Path(self.temp.name)/'token'
        self.token_file.write_text(TOKEN); self.token_file.chmod(0o600)
        self.backend = FakePortal()
    def tearDown(self):
        self.backend.close(); self.temp.cleanup()
    def portal(self, **kwargs):
        return Portal(self.backend.origin,self.token_file,allow_loopback_http=True,**kwargs)

    async def test_official_stdio_client_initialize_list_and_real_tool_calls(self):
        params = StdioServerParameters(command=sys.executable,args=[str(ROOT/'portal_mcp.py'),
            '--portal',self.backend.origin,'--token-file',str(self.token_file),'--allow-loopback-http'])
        with tempfile.TemporaryFile(mode='w+') as errors:
            async with stdio_client(params,errlog=errors) as (read,write):
                async with ClientSession(read,write) as session:
                    initialized = await session.initialize()
                    self.assertEqual(initialized.protocolVersion,'2025-11-25')
                    self.assertIsNotNone(initialized.capabilities.tools)
                    listed = (await session.list_tools()).tools
                    self.assertEqual({t.name for t in listed},set(TOOL_SCOPES))
                    self.assertFalse(next(t for t in listed if t.name=='app_deploy').annotations.readOnlyHint)
                    self.assertTrue(next(t for t in listed if t.name=='bucket_delete_empty').annotations.destructiveHint)
                    for name,args in [('instances_list',{}),('instance_detail',{'instance_id':OWNER}),
                        ('apps_list',{}),('app_deploy',DEPLOY),('app_deploy',DEPLOY),('app_poll',{'app_id':APP}),
                        ('operation_poll',{'operation_id':OWNER}),('quota_get',{}),('buckets_list',{}),
                        ('bucket_create',{'name':'assets'}),('bucket_delete_empty',{'name':'assets'}),
                        ('bucket_objects_list',{'name':'assets','prefix':'media/'}),
                        ('ssh_local_instructions',{'instance_id':OWNER})]:
                        result = await session.call_tool(name,args)
                        self.assertFalse(result.isError,(name,result))
                        serialized = result.model_dump_json()
                        self.assertNotIn(TOKEN,serialized)
                        self.assertNotIn('private-node',serialized)
                        self.assertNotIn('secretAccessKey',serialized)
                        self.assertNotIn('claimToken',serialized)
                    self.assertEqual(len(self.backend.deployments),1)
                    writes=[r for r in self.backend.requests if r[0]=='POST' and r[1]=='/api/v2/apps']
                    self.assertEqual(len(writes),3)  # transient response retry + explicit retry
                    self.assertEqual({r[3] for r in writes},{'deploy-1'})
                    conflict = await session.call_tool('app_deploy',dict(DEPLOY,port=9090))
                    self.assertTrue(conflict.isError)
                    self.assertNotIn(TOKEN,conflict.model_dump_json())
                    denied = await session.call_tool('instance_detail',{'instance_id':OTHER})
                    self.assertTrue(denied.isError)
                    self.token_file.write_text(READ_TOKEN)
                    denied = await session.call_tool('app_deploy',dict(DEPLOY,idempotency_key='forbidden'))
                    self.assertTrue(denied.isError)
                    self.assertIn('HTTP 403',denied.model_dump_json())
                    self.assertNotIn(READ_TOKEN,denied.model_dump_json())
                    bad = await session.call_tool('instance_detail',{'instance_id':'../../profile/tokens'})
                    self.assertTrue(bad.isError)
            errors.seek(0)
            logs=errors.read()
            self.assertNotIn(TOKEN,logs)
            self.assertNotIn(READ_TOKEN,logs)
            self.assertNotIn('private-node',logs)

    async def test_guard_precedes_provider_for_every_tool(self):
        provided=[]; guarded=[]; desktop_access=[]
        def desktop_sessions():
            desktop_access.append(True)
            raise AssertionError('Desktop provider must not run before authorization')
        def deny(name): guarded.append(name); raise PermissionError('private auth detail')
        def provider(): provided.append(True); return self.portal()
        server = build_server(provider,authorize_tool=deny,desktop_sessions=desktop_sessions)
        tools = {tool.name: tool for tool in await server.list_tools()}
        self.assertEqual(set(tools), set(TOOL_SCOPES))
        for name in DESKTOP_SSH_SCOPES:
            self.assertFalse(tools[name].annotations.readOnlyHint)
            self.assertEqual(tools[name].meta['requiredPortalScopes'], ['ssh:connect'])
        for name, tool in tools.items():
            with self.subTest(tool=name), self.assertRaises(ToolError) as raised:
                await server.call_tool(name,tool_arguments(tool))
            self.assertIn('MCP authorization denied',str(raised.exception))
            self.assertNotIn('private auth detail',str(raised.exception))
        self.assertEqual(set(guarded),set(TOOL_SCOPES)); self.assertEqual(provided,[])
        self.assertEqual(desktop_access,[])
        self.assertEqual(self.backend.requests,[])

    async def test_real_stdio_vm_management_lifecycle_and_browser_terminal_handoff(self):
        self.backend.instance_exists = False
        self.backend.ssh_enabled = False
        params = StdioServerParameters(command=sys.executable,args=[str(ROOT/'portal_mcp.py'),
            '--portal',self.backend.origin,'--token-file',str(self.token_file),'--allow-loopback-http'])
        with tempfile.TemporaryFile(mode='w+') as errors:
            async with stdio_client(params,errlog=errors) as (read,write):
                async with ClientSession(read,write) as session:
                    await session.initialize()
                    async def call(name, arguments, *, error=False):
                        result = await session.call_tool(name, arguments)
                        self.assertEqual(result.isError, error, (name, result))
                        for unsafe in (TOKEN, 'private-node', 'claimToken'):
                            self.assertNotIn(unsafe, result.model_dump_json())
                        return result

                    created = await call('instance_create', {'name': 'sdk-lifecycle', 'vcpu': 2,
                        'ram_mib': 2048, 'root_disk_gib': 20, 'access_rules': ['base', 'web']})
                    self.assertEqual(created.structuredContent, {'id': CREATE_OPERATION, 'status': 'accepted'})
                    completed = await call('operation_poll', {'operation_id': CREATE_OPERATION})
                    self.assertEqual(completed.structuredContent['status'], 'succeeded')
                    detail = await call('instance_detail', {'instance_id': OWNER})
                    self.assertEqual(detail.structuredContent['name'], 'sdk-lifecycle')
                    self.assertEqual(detail.structuredContent['status'], 'ACTIVE')
                    self.assertEqual(detail.structuredContent['securityGroups'], ['base-access', 'web-access'])
                    self.assertEqual(detail.structuredContent['accessRules'], ['base', 'web'])
                    inventory = await call('instances_list', {})
                    self.assertEqual([row['id'] for row in inventory.structuredContent['instances']], [OWNER])

                    # Browser SSH is a human URL; disabled local grants do not block that handoff.
                    await call('ssh_local_instructions', {'instance_id': OWNER}, error=True)
                    browser = await call('instance_browser_terminal', {'instance_id': OWNER})
                    self.assertEqual(browser.structuredContent, {'url': self.backend.origin + '/instances/' + OWNER + '/ssh'})
                    await call('instance_browser_terminal', {'instance_id': OTHER}, error=True)

                    await call('instance_delete', {'instance_id': OWNER, 'confirm_name': 'wrong'}, error=True)
                    await call('instance_delete', {'instance_id': OTHER, 'confirm_name': 'sdk-lifecycle'}, error=True)
                    self.assertTrue(self.backend.instance_exists)
                    self.assertNotIn(DELETE_OPERATION, self.backend.operations)
                    deleted = await call('instance_delete', {'instance_id': OWNER, 'confirm_name': 'sdk-lifecycle'})
                    self.assertEqual(deleted.structuredContent, {'id': DELETE_OPERATION, 'status': 'accepted'})
                    completed = await call('operation_poll', {'operation_id': DELETE_OPERATION})
                    self.assertEqual(completed.structuredContent['status'], 'succeeded')
                    self.assertEqual((await call('instances_list', {})).structuredContent, {'instances': []})
                    await call('instance_detail', {'instance_id': OWNER}, error=True)
            errors.seek(0)
            logs = errors.read()
            for unsafe in (TOKEN, 'private-node'):
                self.assertNotIn(unsafe, logs)

        creates = [request for request in self.backend.requests if request[:2] == ('POST', '/api/instances')]
        self.assertEqual(len(creates), 1)
        self.assertIsNone(creates[0][3])
        self.assertEqual(creates[0][4], {'name': 'sdk-lifecycle', 'vcpu': 2, 'ramMiB': 2048,
            'rootDiskGiB': 20, 'accessRules': ['base', 'web']})
        deletes = [request for request in self.backend.requests if request[0] == 'DELETE']
        self.assertEqual(len(deletes), 3)
        self.assertEqual([parse_qs(urlsplit(request[1]).query)['confirmName'][0] for request in deletes],
                         ['wrong', 'sdk-lifecycle', 'sdk-lifecycle'])
        self.assertEqual(urlsplit(deletes[-1][1]).path, '/api/instances/' + OWNER)
        self.assertTrue(all(request[3] is None and request[4] is None for request in deletes))
        self.assertFalse(any('/ssh-grants' in request[1] or request[1].endswith('/ssh') for request in self.backend.requests))

    async def test_local_ssh_requires_running_owned_instance_and_enabled_discovery(self):
        server=build_server(lambda:self.portal())
        guide = await server.call_tool('ssh_local_instructions', {})
        self.assertEqual(self.backend.requests, [])
        for instruction in ('ssh-keygen -t mldsa44-ed25519', 'ssh-keygen -t ed25519',
                            'authorized_keys', 'ssh-add', '--ssh-identity', 'portal_vm_mldsa44',
                            "-N ''", 'never overwrites', 'already loaded', 'ensure-agent.sh',
                            'dedicated agent', 'native desktop approval', 'without terminal or GUI passphrase prompts',
                            'Do not ask for a passphrase during unattended setup',
                            'replace an existing registered identity'):
            self.assertIn(instruction, str(guide))
        self.assertNotIn('can prompt', str(guide))
        result=await server.call_tool('ssh_local_instructions',{'instance_id':OWNER})
        self.assertIn('/downloads/portal_ssh.py',str(result))
        self.assertIn('guest_key_setup',str(result))
        with self.assertRaises(ToolError):
            await server.call_tool('ssh_local_instructions',{'instance_id':OTHER})
        self.backend.ssh_enabled=False
        with self.assertRaises(ToolError):
            await server.call_tool('ssh_local_instructions',{'instance_id':OWNER})
        self.backend.ssh_enabled=True
        self.backend.instance_status='SHUTOFF'
        with self.assertRaises(ToolError):
            await server.call_tool('ssh_local_instructions',{'instance_id':OWNER})
        self.assertFalse(any('/ssh-grants' in item[1] for item in self.backend.requests))

    def test_token_permissions_symlink_and_origin_are_fail_closed(self):
        self.token_file.chmod(0o644)
        with self.assertRaises(ToolError): self.portal().instances()
        self.token_file.chmod(0o600)
        link=Path(self.temp.name)/'link'; link.symlink_to(self.token_file)
        with self.assertRaises(ToolError): Portal(self.backend.origin,link,allow_loopback_http=True).instances()
        for origin in ['http://example.test','https://user:secret@example.test','https://example.test/api','https://example.test?token=secret']:
            with self.assertRaises(ValueError): Portal(origin,self.token_file)
        self.assertEqual(self.backend.requests,[])

    def test_same_token_account_binding_survives_rotation_without_cross_account_call(self):
        portal=self.portal(expected_user_id=OWNER)
        self.backend.profile_callback=lambda: self.token_file.write_text(READ_TOKEN)
        portal.instances()
        self.assertEqual([r[2] for r in self.backend.requests],[TOKEN,TOKEN])
        self.backend.profile_callback=None
        with self.assertRaises(ToolError): portal.instances()
        self.assertEqual(self.backend.requests[-1][1],'/api/profile')
        self.assertEqual(sum(r[1]=='/api/instances' for r in self.backend.requests),1)
        self.token_file.write_text(TOKEN)
        self.assertEqual(portal.get_profile(),{'id':OWNER,'username':'user'})

    def test_redirect_is_not_followed_and_readonly_does_not_create_bucket(self):
        self.backend.redirect=True
        with self.assertRaises(ToolError): self.portal().instances()
        self.assertEqual([r[1] for r in self.backend.requests],['/api/instances'])
        self.token_file.write_text(READ_TOKEN)
        with self.assertRaises(ToolError): self.portal().create_bucket('assets',None,None)
        self.assertEqual(sum(r[0]=='POST' for r in self.backend.requests),1)

if __name__=='__main__': unittest.main()
