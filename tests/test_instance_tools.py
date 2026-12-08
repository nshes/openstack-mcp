from itertools import product
from pathlib import Path
import sys
import unittest
from urllib.parse import parse_qs, urlsplit

from mcp.server.fastmcp import FastMCP
from mcp.server.fastmcp.exceptions import ToolError
from mcp.types import ToolAnnotations

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from portal_mcp_instances import SCOPES, register


INSTANCE = '11111111-1111-4111-8111-111111111111'
BACKUP = '22222222-2222-4222-8222-222222222222'
OPERATION = '33333333-3333-4333-8333-333333333333'
OTHER = '44444444-4444-4444-8444-444444444444'
OP_RESULT = {'id': OPERATION, 'status': 'accepted'}

VALID_ARGS = {
    'instance_options': {},
    'instance_create': {'name': 'example-vm', 'vcpu': 0.5, 'ram_mib': 512, 'root_disk_gib': 10},
    'instance_start': {'instance_id': INSTANCE},
    'instance_stop': {'instance_id': INSTANCE},
    'instance_rename': {'instance_id': INSTANCE, 'name': 'renamed-vm'},
    'instance_delete': {'instance_id': INSTANCE, 'confirm_name': 'example-vm'},
    'instance_access_rules_add': {'instance_id': INSTANCE, 'access_rules': ['web']},
    'instance_security_group_remove': {'instance_id': INSTANCE, 'security_group': 'web-access'},
    'instance_snapshot_create': {'instance_id': INSTANCE, 'name': 'snapshot-one'},
    'backups_list': {},
    'backup_create': {'instance_id': INSTANCE, 'name': 'backup-one'},
    'backup_policy_set': {'instance_id': INSTANCE, 'cadence': 'daily'},
    'backup_delete': {'reference': BACKUP, 'instance_id': INSTANCE, 'confirm_name': 'nightly / copy?'},
}


class FakePortal:
    def __init__(self):
        self.requests = []
        self.response = None
        self.override_response = False

    def _request(self, method, path, body=None):
        self.requests.append((method, path, body))
        if self.override_response:
            return self.response
        parsed = urlsplit(path)
        query = parse_qs(parsed.query)
        if OTHER in parsed.path or OTHER in query.get('instanceId', []):
            raise ToolError('Owned resource not found. HTTP 404.')
        if method == 'DELETE' and parsed.path == '/api/instances/' + INSTANCE:
            if query.get('confirmName') != ['example-vm']:
                raise ToolError('Portal rejected the request parameters. HTTP 400.')
        if method == 'DELETE' and parsed.path == '/api/backups/' + BACKUP:
            if query.get('confirmName') != ['nightly / copy?']:
                raise ToolError('Portal rejected the request parameters. HTTP 400.')
        if method == 'PUT' and parsed.path.endswith('/backup-policy'):
            return None
        if method == 'GET' and parsed.path == '/api/backups':
            return {'instances': [], 'backups': []}
        if method == 'GET' and parsed.path == '/api':
            return {'flavors': [], 'accessRules': [], 'instanceSizing': {'vcpu': [0.5, 1, 2, 4]}}
        return dict(OP_RESULT, href='https://private-node/credential-trap', claimToken='secret',
                    worker={'node': 'private-node'})


class InstanceToolsTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.portal = FakePortal()
        self.guarded = []
        self.provided = []
        self.denied = False
        self.server = FastMCP('instance-tools-test')

        def tool(name, *, destructive=False, idempotent=True):
            return self.server.tool(name=name, structured_output=True,
                annotations=ToolAnnotations(readOnlyHint=all(s.endswith(':read') for s in SCOPES[name]),
                    destructiveHint=destructive, idempotentHint=idempotent, openWorldHint=False),
                meta={'requiredPortalScopes': list(SCOPES[name])})

        async def run(name, operation):
            self.guarded.append(name)
            if self.denied:
                raise ToolError('MCP authorization denied.')
            self.provided.append(name)
            return operation(self.portal)

        register(tool, run)

    async def call(self, name, arguments=None):
        result = await self.server.call_tool(name, VALID_ARGS[name] if arguments is None else arguments)
        return result[1]

    async def test_all_registered_schemas_scopes_annotations_and_happy_paths(self):
        tools = {tool.name: tool for tool in await self.server.list_tools()}
        self.assertEqual(set(tools), set(SCOPES))
        self.assertEqual(set(VALID_ARGS), set(SCOPES))
        for name, tool in tools.items():
            with self.subTest(name=name):
                self.assertEqual(tool.meta['requiredPortalScopes'], list(SCOPES[name]))
                self.assertEqual(tool.annotations.readOnlyHint, name in ('instance_options', 'backups_list'))
                self.assertEqual(tool.annotations.idempotentHint,
                                 name in ('instance_options', 'backups_list', 'backup_policy_set'))
                self.assertEqual(tool.annotations.destructiveHint, name in ('instance_stop', 'instance_delete',
                    'instance_security_group_remove', 'instance_snapshot_create', 'backup_delete'))
                result = await self.call(name)
                self.assertIsInstance(result, dict)
                serialized = str(result)
                for unsafe in ('secret', 'private-node', 'claimToken', 'worker', 'href'):
                    self.assertNotIn(unsafe, serialized)
        self.assertEqual(self.guarded, self.provided)
        self.assertEqual(len(self.portal.requests), len(SCOPES))
        self.assertFalse(any('restores' in path for _, path, _ in self.portal.requests))

    async def test_all_48_custom_sizes_and_three_presets_use_exact_api_fields(self):
        for cpu, ram, disk in product((0.5, 1, 2, 4), (512, 1024, 2048, 4096), (10, 20, 40)):
            result = await self.call('instance_create', {'name': 'custom-vm', 'vcpu': cpu,
                'ram_mib': ram, 'root_disk_gib': disk, 'access_rules': ['web', 'postgres']})
            self.assertEqual(result, OP_RESULT)
            self.assertEqual(self.portal.requests[-1], ('POST', '/api/instances', {'name': 'custom-vm',
                'vcpu': cpu, 'ramMiB': ram, 'rootDiskGiB': disk, 'accessRules': ['web', 'postgres']}))
        for flavor in ('nano', 'micro', 'small'):
            await self.call('instance_create', {'flavor': flavor})
            self.assertEqual(self.portal.requests[-1][2], {'name': 'my-first-instance',
                'flavor': flavor, 'accessRules': ['base']})

    async def test_invalid_create_shapes_and_access_rules_never_reach_api(self):
        invalid = [dict(VALID_ARGS['instance_create'], flavor='nano'),
                   {'name': 'example-vm'},
                   dict(VALID_ARGS['instance_create'], vcpu=0.25),
                   dict(VALID_ARGS['instance_create'], vcpu=8),
                   dict(VALID_ARGS['instance_create'], ram_mib=8192),
                   dict(VALID_ARGS['instance_create'], root_disk_gib=80),
                   dict(VALID_ARGS['instance_create'], name='../../profile'),
                   dict(VALID_ARGS['instance_create'], access_rules=['admin'])]
        for arguments in invalid:
            with self.subTest(arguments=arguments), self.assertRaises(ToolError):
                await self.call('instance_create', arguments)
        self.assertEqual(self.portal.requests, [])
        await self.call('instance_create', dict(VALID_ARGS['instance_create'], access_rules=[]))
        self.assertEqual(self.portal.requests[-1][2]['accessRules'], ['base'])

    async def test_authorization_precedes_provider_and_input_validation_for_every_tool(self):
        self.denied = True
        for name in SCOPES:
            with self.subTest(name=name), self.assertRaisesRegex(ToolError, 'MCP authorization denied'):
                await self.call(name)
        self.assertEqual(set(self.guarded), set(SCOPES))
        self.assertEqual(self.provided, [])
        self.assertEqual(self.portal.requests, [])
        with self.assertRaisesRegex(ToolError, 'MCP authorization denied'):
            await self.call('instance_delete', {'instance_id': '../../profile', 'confirm_name': ''})

    async def test_delete_requires_name_and_backend_exact_confirmation_and_ownership(self):
        for tool in ('instance_delete', 'backup_delete'):
            with self.subTest(tool=tool):
                before = len(self.portal.requests)
                with self.assertRaises(ToolError):
                    await self.call(tool, dict(VALID_ARGS[tool], confirm_name=' '))
                self.assertEqual(len(self.portal.requests), before)
                with self.assertRaisesRegex(ToolError, 'HTTP 400'):
                    await self.call(tool, dict(VALID_ARGS[tool], confirm_name='wrong-name'))
                with self.assertRaisesRegex(ToolError, 'HTTP 404'):
                    await self.call(tool, dict(VALID_ARGS[tool], instance_id=OTHER))
                self.assertEqual(await self.call(tool), OP_RESULT)
        method, path, body = self.portal.requests[-1]
        self.assertEqual(method, 'DELETE')
        self.assertEqual(urlsplit(path).path, '/api/backups/' + BACKUP)
        self.assertEqual(parse_qs(urlsplit(path).query),
                         {'instanceId': [INSTANCE], 'confirmName': ['nightly / copy?']})
        self.assertIsNone(body)
        for tool in ('instance_delete', 'backup_delete'):
            required = next(item for item in await self.server.list_tools() if item.name == tool).inputSchema['required']
            self.assertIn('confirm_name', required)

    async def test_settings_security_groups_and_no_content_results(self):
        self.assertEqual(await self.call('backup_policy_set'), {'status': 'updated'})
        self.assertEqual(self.portal.requests[-1], ('PUT', '/api/instances/' + INSTANCE + '/backup-policy', {'cadence': 'daily'}))
        for cadence in ('weekly', 'monthly'):
            await self.call('backup_policy_set', {'instance_id': INSTANCE, 'cadence': cadence})
            self.assertEqual(self.portal.requests[-1][2], {'cadence': cadence})
        self.portal.override_response = True
        self.assertEqual(await self.call('instance_access_rules_add'), {'status': 'unchanged'})
        self.assertEqual(self.portal.requests[-1], ('PUT', '/api/instances/' + INSTANCE + '/security-groups', {'accessRules': ['web']}))
        count = len(self.portal.requests)
        for group in ('base-access', '../profile', '..', 'web%2fprofile', 'web\\access'):
            with self.assertRaises(ToolError):
                await self.call('instance_security_group_remove', {'instance_id': INSTANCE, 'security_group': group})
        for rules in ([], ['all-ports']):
            with self.assertRaises(ToolError):
                await self.call('instance_access_rules_add', {'instance_id': INSTANCE, 'access_rules': rules})
        for cadence in ('manual', 'disabled'):
            with self.assertRaises(ToolError):
                await self.call('backup_policy_set', {'instance_id': INSTANCE, 'cadence': cadence})
        self.assertEqual(len(self.portal.requests), count)

    async def test_route_methods_uuid_validation_and_names(self):
        expected = {
            'instance_start': ('POST', '/api/instances/' + INSTANCE + '/actions/start', None),
            'instance_stop': ('POST', '/api/instances/' + INSTANCE + '/actions/stop', None),
            'instance_rename': ('PATCH', '/api/instances/' + INSTANCE, {'name': 'renamed-vm'}),
            'instance_snapshot_create': ('POST', '/api/instances/' + INSTANCE + '/snapshots', {'name': 'snapshot-one'}),
            'backup_create': ('POST', '/api/instances/' + INSTANCE + '/backups', {'name': 'backup-one'}),
            'instance_security_group_remove': ('DELETE', '/api/instances/' + INSTANCE + '/security-groups/web-access', None),
        }
        for tool, request in expected.items():
            self.assertEqual(await self.call(tool), OP_RESULT)
            self.assertEqual(self.portal.requests[-1], request)
        count = len(self.portal.requests)
        for tool in SCOPES:
            if 'instance_id' in VALID_ARGS[tool]:
                with self.subTest(tool=tool), self.assertRaises(ToolError):
                    await self.call(tool, dict(VALID_ARGS[tool], instance_id='../../profile'))
        for tool in ('instance_snapshot_create', 'backup_create'):
            for value in ('', 'x' * 161, 'unsafe\nname'):
                with self.assertRaises(ToolError):
                    await self.call(tool, dict(VALID_ARGS[tool], name=value))
        self.assertEqual(len(self.portal.requests), count)

    async def test_backup_inventory_safely_projects_quick_snapshots_and_policy(self):
        self.portal.override_response = True
        self.portal.response = {
            'instances': [{'id': INSTANCE, 'dailyBackupEnabled': True,
                'quickSnapshots': [{'snapshotId': BACKUP, 'snapshotName': 'quick', 'sizeGb': 10,
                                    'createdAt': '2026-12-07T00:00:00Z', 'host': 'private-node'}], 'token': 'secret'}],
            'backups': [{'reference': BACKUP, 'backupName': 'nightly', 'instanceId': INSTANCE,
                         'deletable': True, 'orphanedSource': False, 'reviewNeeded': True,
                         'reviewDetail': 'private-node secret', 'reviewReason': 'private-node',
                         'restoreAccessRules': [{'token': 'secret'}], 'credentials': {'token': 'secret'}}],
            'workerToken': 'secret'}
        result = await self.call('backups_list')
        self.assertEqual(result, {'instances': [{'id': INSTANCE, 'dailyBackupEnabled': True,
            'quickSnapshots': [{'snapshotId': BACKUP, 'snapshotName': 'quick', 'sizeGb': 10,
                               'createdAt': '2026-12-07T00:00:00Z'}]}],
            'backups': [{'reference': BACKUP, 'backupName': 'nightly', 'instanceId': INSTANCE,
                         'deletable': True, 'orphanedSource': False, 'reviewNeeded': True}]})
        self.assertNotIn('secret', str(result))
        self.assertNotIn('private-node', str(result))

    async def test_catalog_projects_only_documented_fields_and_numeric_sizes(self):
        self.portal.override_response = True
        self.portal.response = {'flavors': [{'name': 'nano', 'vcpus': 1, 'computeUnitsMilli': 500,
            'ramMb': 512, 'rootDiskGb': 10, 'token': 'secret'}],
            'accessRules': [{'key': 'base', 'securityGroups': 'base-access', 'required': True, 'token': 'secret'}],
            'instanceSizing': {'vcpu': [0.5, 1, 2, 4], 'ramMiB': [512, 1024, 2048, 4096],
                               'rootDiskGiB': [10, 20, 40], 'worker': {'token': 'secret'}},
            'capabilities': {'instances': True, 'instanceCreate': True, 'backups': True, 'worker': 'private-node'},
            'tokenScopes': [{'value': 'secret'}], 'localSsh': {'grant': 'secret'}}
        result = await self.call('instance_options')
        self.assertEqual(set(result), {'flavors', 'accessRules', 'instanceSizing', 'capabilities'})
        self.assertEqual(result['instanceSizing']['vcpu'], [0.5, 1, 2, 4])
        self.assertNotIn('secret', str(result))
        self.assertNotIn('private-node', str(result))
        for values in ([{'secret': 'secret'}], [float('nan')], [True], '512'):
            self.portal.response['instanceSizing']['ramMiB'] = values
            with self.assertRaises(ToolError):
                await self.call('instance_options')

    async def test_malformed_inventory_is_rejected_without_leaking_nested_fields(self):
        self.portal.override_response = True
        for value in (None, [], {'instances': {}}, {'instances': [None]},
                      {'backups': [None]}, {'backups': [{}] * 1001}):
            self.portal.response = value
            with self.assertRaises(ToolError):
                await self.call('backups_list')
        self.portal.response = {'instances': [{'quickSnapshots': [{'snapshotName': {'secret': 'secret'}}]}], 'backups': []}
        result = await self.call('backups_list')
        self.assertNotIn('secret', str(result))


if __name__ == '__main__':
    unittest.main()
