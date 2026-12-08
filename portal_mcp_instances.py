"""Tenant VM and backup tools backed only by supported Portal API routes."""
import math
import re
from typing import Any, Literal
from urllib.parse import quote, urlencode

from mcp.server.fastmcp.exceptions import ToolError


SCOPES = {
    'instance_options': ('instances:read',),
    'instance_create': ('instances:write',),
    'instance_start': ('instances:write',),
    'instance_stop': ('instances:write',),
    'instance_rename': ('instances:write',),
    'instance_delete': ('instances:write',),
    'instance_access_rules_add': ('instances:write',),
    'instance_security_group_remove': ('instances:write',),
    'instance_snapshot_create': ('instances:write',),
    'backups_list': ('backups:read',),
    'backup_create': ('backups:write',),
    'backup_policy_set': ('backups:write',),
    'backup_delete': ('backups:write',),
}


def register(tool, run):
    # Imported after portal_mcp initializes its shared validation helpers.
    from portal_mcp import fields, ident, rows

    def checked_name(value, maximum=None):
        if not isinstance(value, str) or not value.strip():
            raise ToolError('A nonblank name is required.')
        if maximum is not None and len(value) > maximum:
            raise ToolError(f'Names require at most {maximum} characters.')
        if any(ord(char) < 32 or 127 <= ord(char) <= 159 for char in value):
            raise ToolError('Names cannot contain control characters.')
        return value.strip()

    def server_name(value):
        value = checked_name(value, 63)
        if not re.fullmatch(r'[a-z][a-z0-9-]{1,61}[a-z0-9]', value):
            raise ToolError('Use 3–63 lowercase letters, digits or hyphens; start with a letter and end with a letter or digit.')
        return value

    def checked_access_rules(value):
        if not isinstance(value, list) or not value or len(value) > 1000:
            raise ToolError('Choose one or more of base, web, mysql or postgres.')
        if any(rule not in ('base', 'web', 'mysql', 'postgres') for rule in value):
            raise ToolError('Access rule is not allowed.')
        return value

    def create_payload(value, flavor, vcpu, ram_mib, root_disk_gib, rules):
        body = {'name': server_name(value), 'accessRules': checked_access_rules(['base'] if rules in (None, []) else rules)}
        if flavor is not None:
            if flavor not in ('nano', 'micro', 'small') or any(size is not None for size in (vcpu, ram_mib, root_disk_gib)):
                raise ToolError('Choose a preset flavor or CPU, RAM and root disk sizes, without combining them.')
            body['flavor'] = flavor
        else:
            if (type(vcpu) not in (int, float) or vcpu not in (0.5, 1, 2, 4)
                    or type(ram_mib) is not int or ram_mib not in (512, 1024, 2048, 4096)
                    or type(root_disk_gib) is not int or root_disk_gib not in (10, 20, 40)):
                raise ToolError('Choose 0.5/1/2/4 vCPUs, 512/1024/2048/4096 MiB RAM and a 10/20/40 GiB root disk.')
            body.update(vcpu=vcpu, ramMiB=ram_mib, rootDiskGiB=root_disk_gib)
        return body

    def operation(value, empty_status=None):
        if value is None and empty_status is not None:
            return {'status': empty_status}
        # The fixed operation_poll tool constructs its own path; never follow href.
        return fields(value, ['id', 'status'])

    def options(value):
        result = fields(value, [])
        if 'flavors' in value:
            result['flavors'] = rows(value['flavors'], ['name', 'vcpus', 'computeUnitsMilli', 'ramMb', 'rootDiskGb'])
        if 'accessRules' in value:
            result['accessRules'] = rows(value['accessRules'], ['key', 'label', 'detail', 'securityGroups', 'required'])
        if 'instanceSizing' in value:
            sizes = value['instanceSizing']
            result['instanceSizing'] = fields(sizes, [])
            for key in ('vcpu', 'ramMiB', 'rootDiskGiB'):
                if key in sizes:
                    values = sizes[key]
                    if (not isinstance(values, list) or len(values) > 1000
                            or any(not (type(item) is int or type(item) is float and math.isfinite(item)) for item in values)):
                        raise ToolError('Portal returned invalid instance sizing options.')
                    result['instanceSizing'][key] = values
        if 'capabilities' in value:
            result['capabilities'] = fields(value['capabilities'], ['instances', 'instanceCreate', 'backups'])
        return result

    def backups(value):
        result = fields(value, [])
        if 'instances' in value:
            if not isinstance(value['instances'], list) or len(value['instances']) > 1000:
                raise ToolError('Portal returned an invalid backup inventory.')
            result['instances'] = []
            for instance in value['instances']:
                row = fields(instance, ['id', 'name', 'status', 'flavor', 'image', 'privateIp', 'internalDns',
                                        'defaultBackupName', 'dailyBackupEnabled', 'weeklyBackupEnabled',
                                        'monthlyBackupEnabled', 'canRequestBackup'])
                if 'quickSnapshots' in instance:
                    row['quickSnapshots'] = rows(instance['quickSnapshots'], ['snapshotId', 'snapshotName', 'sizeGb', 'createdAt'])
                result['instances'].append(row)
        if 'backups' in value:
            # Review details may include upstream infrastructure errors.
            result['backups'] = rows(value['backups'], ['instanceId', 'instanceName', 'sourceFlavor', 'reference',
                'backupName', 'cadence', 'createdAt', 'reviewNeeded', 'sizeGb', 'deletable', 'orphanedSource'])
        return result

    def security_group_segment(value):
        value = checked_name(value, 255)
        if value in ('.', '..') or any(char in value for char in '/\\%'):
            raise ToolError('A single security group name without path separators is required.')
        if value == 'base-access':
            raise ToolError('Base access cannot be removed.')
        return quote(value, safe='')

    def policy_payload(cadence):
        if cadence not in ('daily', 'weekly', 'monthly'):
            raise ToolError('Backup cadence must be daily, weekly or monthly.')
        return {'cadence': cadence}

    @tool('instance_options', destructive=False, idempotent=True)
    async def instance_options() -> dict[str, Any]:
        """Read VM preset flavors, allowed CPU/RAM/disk sizes and tenant access rule options."""
        return options(await run('instance_options', lambda p: p._request('GET', '/api')))

    @tool('instance_create', destructive=False, idempotent=False)
    async def instance_create(name: str = 'my-first-instance', flavor: Literal['nano', 'micro', 'small'] | None = None,
                              vcpu: float | None = None, ram_mib: int | None = None, root_disk_gib: int | None = None,
                              access_rules: list[str] | None = None) -> dict[str, Any]:
        """Create an Ubuntu 24.04 VM with a preset OR all three sizes (instances:write).

        CPU: 0.5, 1, 2 or 4 vCPUs; RAM: 512, 1024, 2048 or 4096 MiB; root: 10, 20 or 40 GiB.
        Allowed access rules are base, web, mysql and postgres; base access is always kept.
        Poll the returned id with operation_poll (operations:read). Creation has no idempotency key;
        after an ambiguous result, inspect instances_list before retrying. Portal enforces quota and ownership.
        """
        return operation(await run('instance_create', lambda p: p._request('POST', '/api/instances',
            create_payload(name, flavor, vcpu, ram_mib, root_disk_gib, access_rules))))

    @tool('instance_start', destructive=False, idempotent=False)
    async def instance_start(instance_id: str) -> dict[str, Any]:
        """Queue start for an owned SHUTOFF VM. Poll the returned operation id; inspect before retrying."""
        return operation(await run('instance_start', lambda p: p._request('POST', '/api/instances/' + ident(instance_id) + '/actions/start')))

    @tool('instance_stop', destructive=True, idempotent=False)
    async def instance_stop(instance_id: str) -> dict[str, Any]:
        """Queue stop for an owned ACTIVE VM, interrupting its services. Poll the returned operation id."""
        return operation(await run('instance_stop', lambda p: p._request('POST', '/api/instances/' + ident(instance_id) + '/actions/stop')))

    @tool('instance_rename', destructive=False, idempotent=False)
    async def instance_rename(instance_id: str, name: str) -> dict[str, Any]:
        """Queue an owned VM rename using a 3–63 character lowercase hostname. Poll the operation id."""
        return operation(await run('instance_rename', lambda p: p._request('PATCH', '/api/instances/' + ident(instance_id),
            {'name': server_name(name)})))

    @tool('instance_delete', destructive=True, idempotent=False)
    async def instance_delete(instance_id: str, confirm_name: str) -> dict[str, Any]:
        """Permanently delete an owned ACTIVE, SHUTOFF or ERROR VM. Supply its exact current name to confirm.

        Portal verifies ownership and the confirmation name before queuing deletion. Poll the operation id.
        """
        return operation(await run('instance_delete', lambda p: p._request('DELETE', '/api/instances/' + ident(instance_id)
            + '?' + urlencode({'confirmName': checked_name(confirm_name)}))))

    @tool('instance_access_rules_add', destructive=False, idempotent=False)
    async def instance_access_rules_add(instance_id: str, access_rules: list[str]) -> dict[str, Any]:
        """Add base/web/mysql/postgres access rules to an owned VM; this does not replace existing rules.

        An unchanged VM returns status unchanged; otherwise poll the returned operation id.
        """
        return operation(await run('instance_access_rules_add', lambda p: p._request('PUT', '/api/instances/' + ident(instance_id)
            + '/security-groups', {'accessRules': checked_access_rules(access_rules)})), 'unchanged')

    @tool('instance_security_group_remove', destructive=True, idempotent=False)
    async def instance_security_group_remove(instance_id: str, security_group: str) -> dict[str, Any]:
        """Remove a currently applied security group from an owned VM; base-access is protected.

        Use a group name returned by instance_detail. Removing access may interrupt clients; poll the operation id.
        """
        return operation(await run('instance_security_group_remove', lambda p: p._request('DELETE', '/api/instances/' + ident(instance_id)
            + '/security-groups/' + security_group_segment(security_group))))

    @tool('instance_snapshot_create', destructive=True, idempotent=False)
    async def instance_snapshot_create(instance_id: str, name: str) -> dict[str, Any]:
        """Create a named root-volume snapshot for an owned ACTIVE or SHUTOFF VM.

        The Portal keeps three quick snapshots and may prune the oldest. Poll the operation id;
        backups_list shows existing snapshots. Snapshot restore is retired and has no MCP tool.
        """
        return operation(await run('instance_snapshot_create', lambda p: p._request('POST', '/api/instances/' + ident(instance_id)
            + '/snapshots', {'name': checked_name(name, 160)})))

    @tool('backups_list', destructive=False, idempotent=True)
    async def backups_list() -> dict[str, Any]:
        """List owned backup references/names, quick snapshots and daily/weekly/monthly policy settings."""
        return backups(await run('backups_list', lambda p: p._request('GET', '/api/backups')))

    @tool('backup_create', destructive=False, idempotent=False)
    async def backup_create(instance_id: str, name: str) -> dict[str, Any]:
        """Queue a named manual backup for an owned ACTIVE or SHUTOFF VM (backups:write).

        Poll the operation id. After an ambiguous result, inspect backups_list before retrying.
        """
        return operation(await run('backup_create', lambda p: p._request('POST', '/api/instances/' + ident(instance_id)
            + '/backups', {'name': checked_name(name, 160)})))

    @tool('backup_policy_set', destructive=False, idempotent=True)
    async def backup_policy_set(instance_id: str, cadence: Literal['daily', 'weekly', 'monthly']) -> dict[str, Any]:
        """Set an owned VM's scheduled backup cadence. The API supports daily, weekly or monthly; no disable setting."""
        return operation(await run('backup_policy_set', lambda p: p._request('PUT', '/api/instances/' + ident(instance_id)
            + '/backup-policy', policy_payload(cadence))), 'updated')

    @tool('backup_delete', destructive=True, idempotent=False)
    async def backup_delete(reference: str, instance_id: str, confirm_name: str) -> dict[str, Any]:
        """Permanently delete one owned backup UUID. Supply its source instance UUID and exact backup name to confirm.

        Use values from backups_list. Portal verifies the owned inventory and name; poll the operation id.
        Backup restore is retired and has no MCP tool.
        """
        return operation(await run('backup_delete', lambda p: p._request('DELETE', '/api/backups/' + ident(reference)
            + '?' + urlencode({'instanceId': ident(instance_id), 'confirmName': checked_name(confirm_name)}))))
