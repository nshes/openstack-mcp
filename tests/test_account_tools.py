"""Owner-bound account and legacy-compute contracts; all changes use a fake portal."""
import json
from pathlib import Path
import sys
import unittest

from mcp.server.fastmcp.exceptions import ToolError

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from portal_mcp import Portal, TOOL_SCOPES, build_server
import portal_mcp_account as account
import portal_mcp_compute as compute

OWNER = '11111111-1111-4111-8111-111111111111'
OTHER = '22222222-2222-4222-8222-222222222222'
SECRET = 'private-secret-value'
ARGS = {
    'audit_query': {'sql': 'SELECT action, COUNT(*) AS count FROM events GROUP BY action LIMIT 50'},
    'notification_delete': {'notification_id': OWNER},
    'legacy_function_delete': {'name': 'old-function'},
    'legacy_function_invocation_get': {'invocation_id': OWNER},
    'legacy_function_invocation_cancel': {'invocation_id': OWNER},
    'legacy_gpu_job_get': {'job_id': OWNER},
    'legacy_gpu_job_cancel': {'job_id': OWNER},
    'legacy_fargate_service_get': {'service_id': OWNER},
    'legacy_fargate_service_stop': {'service_id': OWNER},
    'legacy_fargate_service_delete': {'service_id': OWNER},
}


class FakePortal:
    base_url = 'https://portal.example.test'

    def __init__(self):
        self.calls = []

    def _request(self, method, path, body=None, **kwargs):
        self.calls.append((method, path, body))
        private = {'secret': SECRET, 'workerId': SECRET, 'claimToken': SECRET}
        if path == '/api':
            return dict(private, name='Portal', basePath='/api',
                        capabilities={'instances': True, 'functions': True, 'fargateExecution': True, 'gpuJobs': True},
                        flavors=[dict(private, name='small', ramMb=512)],
                        accessRules=[dict(private, key='ssh', detail='SSH', required=True)],
                        tokenScopes=[dict(private, value='audit:read', label='Audit')])
        if path == '/api/profile':
            return dict(private, id=OWNER, username='owner', email='owner@example.test', project='tenant',
                        cpuJobsEnabled=True, gpuJobsEnabled=True,
                        tokens=[dict(private, id=OWNER, name='personal', token=SECRET, tokenHint=SECRET,
                                     scopes=['instances:read'], accessLevel='READ')])
        if path.startswith('/api/activity?'):
            return dict(private, number=1, size=20, totalItems=1, totalPages=1,
                        items=[dict(private, action='Create Instance', result='Succeeded', message=SECRET, targetId=OWNER)])
        if path.startswith('/api/activity/audit'):
            return dict(private, columns=['action', 'count'], rows=[['create', 1]])
        if path == '/api/notifications' and method == 'GET':
            notification = dict(private, id=OWNER, title='Instance created', message=SECRET,
                                link='https://private.example.test/' + SECRET, unread=True)
            return dict(private, unreadCount=1, attentionCount=0, notifications=[notification],
                        attentionNotifications=[], activeOperations=[dict(private, id=OWNER, status='Running')])
        if path.startswith('/api/notifications'):
            return None
        if path == '/api/functions':
            return [dict(private, id=OWNER, name='old-function', latestVersion=1, runtime='python')]
        if path.startswith('/api/functions/invocations'):
            result = dict(private, id=OWNER, status='canceled' if method == 'DELETE' else 'succeeded',
                          contentType='application/json', bodyBase64=SECRET, error=SECRET, log=SECRET)
            return [result] if path == '/api/functions/invocations' else result
        if path.startswith('/api/functions/'):
            return None
        if path.startswith('/api/gpu-functions/jobs'):
            result = dict(private, id=OWNER, kind='whisper', status='CANCELED' if method == 'DELETE' else 'SUCCEEDED',
                          result={'token': SECRET}, errorCode=None, attemptCount=1)
            return [result] if path == '/api/gpu-functions/jobs' else result
        if path.startswith('/api/fargate/services'):
            result = dict(private, id=OWNER, name='old-service', status='STOPPED', revision=2,
                          image='ghcr.io/example/legacy@sha256:' + 'a' * 64,
                          command=[SECRET], error=SECRET, privateUrl='http://worker/' + SECRET)
            return [result] if path == '/api/fargate/services' else result
        raise AssertionError((method, path, body))


class AccountToolTests(unittest.IsolatedAsyncioTestCase):
    async def test_every_tool_uses_shared_scope_guard_before_account_provider(self):
        provided, guarded = [], []

        def deny(name):
            guarded.append(name)
            raise PermissionError(SECRET)

        server = build_server(lambda: provided.append(True), authorize_tool=deny)
        for name in account.SCOPES | compute.SCOPES:
            with self.subTest(name=name), self.assertRaisesRegex(ToolError, 'MCP authorization denied'):
                await server.call_tool(name, ARGS.get(name, {}))
        self.assertEqual(set(guarded), set(account.SCOPES | compute.SCOPES))
        self.assertEqual(provided, [])

    async def test_all_calls_project_safe_fields_and_use_fixed_owner_routes(self):
        portal = FakePortal()
        server = build_server(lambda: portal)
        tools = {tool.name: tool for tool in await server.list_tools()}
        for name, scopes in (account.SCOPES | compute.SCOPES).items():
            with self.subTest(name=name):
                result = await server.call_tool(name, ARGS.get(name, {}))
                serialized = json.dumps(result[1])
                self.assertNotIn(SECRET, serialized)
                self.assertNotIn('workerId', serialized)
                self.assertNotIn('claimToken', serialized)
                self.assertEqual(TOOL_SCOPES[name], scopes)
                self.assertEqual(tools[name].meta['requiredPortalScopes'], list(scopes))
                self.assertEqual(tools[name].annotations.readOnlyHint,
                                 all(scope.endswith(':read') for scope in scopes))
        self.assertIn(('POST', '/api/notifications/read', None), portal.calls)
        self.assertIn(('DELETE', '/api/notifications/' + OWNER, None), portal.calls)
        self.assertIn(('DELETE', '/api/notifications', None), portal.calls)
        self.assertIn(('DELETE', '/api/functions/old-function', None), portal.calls)
        self.assertIn(('DELETE', '/api/functions/invocations/' + OWNER, None), portal.calls)
        self.assertIn(('DELETE', '/api/gpu-functions/jobs/' + OWNER, None), portal.calls)
        self.assertIn(('POST', '/api/fargate/services/' + OWNER + '/actions/stop', None), portal.calls)
        self.assertFalse(any('/tokens' in path or '/actions/start' in path for _, path, _ in portal.calls))
        self.assertFalse(any(method == 'POST' and path in ('/api/functions', '/api/gpu-functions/jobs',
                                                         '/api/fargate/services')
                             for method, path, _ in portal.calls))

    async def test_account_binding_prevents_every_new_call_for_another_owner(self):
        portal = Portal('https://portal.example.test', '/unused-token', expected_user_id=OWNER)
        portal._token = lambda: 'a' * 64
        requests = []

        def wrong_owner(method, path, token, *args, **kwargs):
            requests.append((method, path))
            self.assertEqual(path, '/api/profile')
            return {'id': OTHER}

        portal._send = wrong_owner
        server = build_server(lambda: portal)
        for name in account.SCOPES | compute.SCOPES:
            with self.subTest(name=name), self.assertRaisesRegex(ToolError, 'account binding denied'):
                await server.call_tool(name, ARGS.get(name, {}))
        self.assertEqual(len(requests), len(account.SCOPES | compute.SCOPES))

    async def test_discovery_cannot_reenable_retired_execution(self):
        server = build_server(lambda: FakePortal())
        result = (await server.call_tool('api_discover', {}))[1]
        self.assertNotIn('functions', result['capabilities'])
        self.assertNotIn('gpuJobs', result['capabilities'])
        self.assertNotIn('fargateExecution', result['capabilities'])
        self.assertFalse(result['legacyCompute']['functions']['newInvocations'])
        self.assertFalse(result['legacyCompute']['gpuJobs']['newSubmissions'])
        self.assertFalse(result['legacyCompute']['fargate']['execution'])
        handoff = (await server.call_tool('credential_management_instructions', {}))[1]
        self.assertEqual(handoff['url'], 'https://portal.example.test/profile')

    async def test_parameters_fail_before_any_request(self):
        portal = FakePortal()
        server = build_server(lambda: portal)
        invalid = [
            ('activity_list', {'page': 0}), ('activity_list', {'size': 101}),
            ('audit_query', {'sql': ''}), ('audit_query', {'sql': 'a' * 4097}),
            ('notification_delete', {'notification_id': '../../profile/tokens'}),
            ('legacy_function_delete', {'name': '../tokens'}),
            ('legacy_function_invocation_get', {'invocation_id': '../tokens'}),
            ('legacy_gpu_job_cancel', {'job_id': '../tokens'}),
            ('legacy_fargate_service_stop', {'service_id': '../tokens'}),
        ]
        for name, args in invalid:
            with self.subTest(name=name), self.assertRaises(ToolError):
                await server.call_tool(name, args)
        self.assertEqual(portal.calls, [])

    def test_audit_dynamic_columns_and_nested_values_fail_closed(self):
        for result in [{'columns': ['token'], 'rows': [[SECRET]]},
                       {'columns': ['action'], 'rows': [[{'secret': SECRET}]]},
                       {'columns': ['action'], 'rows': [[float('nan')]]},
                       {'columns': ['action', 'action'], 'rows': [['a', 'b']]},
                       {'columns': ['action'], 'rows': [['a', 'extra']]},
                       {'columns': ['action'], 'rows': [['a']] * 201}]:
            with self.subTest(result=result), self.assertRaises(ToolError):
                account.audit_view(result)
        self.assertEqual(account.audit_view({'columns': ['status'], 'rows': [[None], [200]]}),
                         {'columns': ['status'], 'rows': [[None], [200]]})


if __name__ == '__main__':
    unittest.main()
