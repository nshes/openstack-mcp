"""Account metadata, owner activity and notification tools."""
import re
import urllib.parse
from typing import Any, Literal

from mcp.server.fastmcp.exceptions import ToolError

SCOPES = {
    'api_discover': (),
    'profile_get': ('profile:read',),
    'credential_management_instructions': ('profile:read',),
    'activity_list': ('activity:read',),
    'audit_recent': ('audit:read',),
    'audit_query': ('audit:read',),
    'notifications_list': ('notifications:read',),
    'notifications_read_all': ('notifications:write',),
    'notification_delete': ('notifications:write',),
    'notifications_delete_all': ('notifications:write',),
}
AUDIT_COLUMNS = 'id event_time actor source action method status resource_id count'.split()
NOTIFICATION_FIELDS = 'id category severity title requiresAttention dismissible unread createdAt'.split()


def profile_view(value):
    from portal_mcp import fields, rows
    result = fields(value, ['id', 'username', 'email', 'project', 'cpuJobsEnabled', 'gpuJobsEnabled'])
    if 'tokens' in value:
        result['tokens'] = rows(value['tokens'],
                                'id name accessLevel expiresAt lastUsedAt revokedAt createdAt'.split())
        for token, source in zip(result['tokens'], value['tokens']):
            scopes = source.get('scopes', [])
            if (not isinstance(scopes, list) or len(scopes) > 64
                    or any(not isinstance(scope, str) or not re.fullmatch(r'[a-z-]+:(read|write|invoke|connect)', scope)
                           for scope in scopes)):
                raise ToolError('Portal returned invalid token metadata.')
            token['scopes'] = scopes
    return result


def discovery_view(value):
    from portal_mcp import fields, rows
    result = fields(value, ['name', 'basePath'])
    for name, allowed in [('flavors', 'name vcpus computeUnitsMilli ramMb rootDiskGb'.split()),
                          ('accessRules', ['key', 'label', 'detail', 'required']),
                          ('tokenScopes', ['value', 'label'])]:
        if name in value:
            result[name] = rows(value[name], allowed)
    if 'capabilities' in value:
        result['capabilities'] = fields(value['capabilities'],
            ['instances', 'instanceCreate', 'backups', 'activity', 'notifications', 'profile'])
    v2 = value.get('v2', {})
    if isinstance(v2, dict) and isinstance(v2.get('localSsh'), dict):
        result['localSsh'] = fields(v2['localSsh'], ['enabled', 'scope'])
    # The API's historical capability flags still describe retired compute entrypoints.
    result['legacyCompute'] = {
        'functions': {'newDeployments': False, 'newInvocations': False},
        'gpuJobs': {'newSubmissions': False},
        'fargate': {'newDeployments': False, 'execution': False},
        'replacement': 'Use Apps V2 for containers and the portal /v2/whisper page for transcription.',
    }
    return result


def activity_page(portal, category, page, size):
    from portal_mcp import fields, rows
    if category not in ('instances', 'backups') or type(page) is not int or not 1 <= page <= 2147483647:
        raise ToolError('Activity requires instances/backups and a positive page number.')
    if type(size) is not int or not 1 <= size <= 100:
        raise ToolError('Activity page size must be between 1 and 100.')
    query = urllib.parse.urlencode({'category': category, 'page': page, 'size': size})
    value = portal._request('GET', '/api/activity?' + query)
    result = fields(value, ['number', 'size', 'totalItems', 'totalPages'])
    result['items'] = rows(value.get('items'),
                           'createdAt categoryKey category action result targetType targetId'.split())
    return result


def audit_view(value):
    from portal_mcp import fields
    fields(value, [])
    columns, data = value.get('columns'), value.get('rows')
    if (not isinstance(columns, list) or not columns or len(columns) > len(AUDIT_COLUMNS)
            or any(not isinstance(column, str) or column not in AUDIT_COLUMNS for column in columns)
            or len(set(columns)) != len(columns) or not isinstance(data, list) or len(data) > 200):
        raise ToolError('Portal returned an invalid audit result.')
    result = []
    for row in data:
        if not isinstance(row, list) or len(row) != len(columns):
            raise ToolError('Portal returned an invalid audit row.')
        projected = fields(dict(zip(columns, row)), columns)
        if len(projected) != len(columns):
            raise ToolError('Portal returned a nonscalar audit value.')
        result.append([projected[column] for column in columns])
    return {'columns': columns, 'rows': result}


def audit_query(portal, sql):
    if not isinstance(sql, str) or not sql.strip() or len(sql) > 4096 or '\x00' in sql:
        raise ToolError('Audit SQL must contain 1–4096 characters.')
    return audit_view(portal._request('POST', '/api/activity/audit/query', {'sql': sql}))


def notification_view(value):
    from portal_mcp import fields, rows
    result = fields(value, ['unreadCount', 'attentionCount'])
    for name, allowed in [('notifications', NOTIFICATION_FIELDS),
                          ('attentionNotifications', NOTIFICATION_FIELDS),
                          ('activeOperations', ['id', 'category', 'title', 'status', 'createdAt'])]:
        if name in value:
            result[name] = rows(value[name], allowed)
    return result


def notification_action(portal, method, path):
    portal._request(method, path)
    return {'completed': True}


def credential_instructions(portal):
    from portal_mcp import fields
    profile = fields(portal._request('GET', '/api/profile'), ['id', 'username'])
    return {'account': profile, 'url': portal.base_url + '/profile',
            'instructions': 'Open this page yourself to issue, revoke or configure credentials. '
                            'Keep token values, private keys and storage credentials out of chat. '
                            'MCP keys cannot issue or manage API tokens.'}


def register(tool, run):
    from portal_mcp import ident
    @tool('api_discover')
    async def api_discover() -> dict[str, Any]:
        """Read safe API catalogs and current retired compute boundaries; requires an authenticated account."""
        return await run('api_discover', lambda p: discovery_view(p._request('GET', '/api')))

    @tool('profile_get')
    async def profile_get() -> dict[str, Any]:
        """Read the acting account and API token metadata. Token values and token hints are omitted."""
        return await run('profile_get', lambda p: profile_view(p._request('GET', '/api/profile')))

    @tool('credential_management_instructions')
    async def credential_management_instructions() -> dict[str, Any]:
        """Return the account's public profile page for human credential setup; never issues credentials."""
        return await run('credential_management_instructions', credential_instructions)

    @tool('activity_list')
    async def activity_list(category: Literal['instances', 'backups'] = 'instances',
                            page: int = 1, size: int = 20) -> dict[str, Any]:
        """Read paginated owner activity for instances or backups (activity:read)."""
        return await run('activity_list', lambda p: activity_page(p, category, page, size))

    @tool('audit_recent')
    async def audit_recent() -> dict[str, Any]:
        """Read the latest 50 audit events in the bound project (audit:read)."""
        return await run('audit_recent', lambda p: audit_view(p._request('GET', '/api/activity/audit')))

    @tool('audit_query')
    async def audit_query_tool(sql: str) -> dict[str, Any]:
        """Query project audit with the portal's restricted SELECT grammar (audit:read).

        FROM events supports id, event_time, actor, source, action, method, status, resource_id,
        COUNT(*), AND comparisons, GROUP BY, ORDER BY and LIMIT 1–200. The portal binds the project
        and restricts history to 90 days. Example: SELECT action, COUNT(*) AS count FROM events
        GROUP BY action ORDER BY count DESC LIMIT 50. No arbitrary database access is exposed.
        """
        return await run('audit_query', lambda p: audit_query(p, sql))

    @tool('notifications_list')
    async def notifications_list() -> dict[str, Any]:
        """Read notification titles, counts and active operations (notifications:read); raw messages and links are omitted."""
        return await run('notifications_list', lambda p: notification_view(p._request('GET', '/api/notifications')))

    @tool('notifications_read_all')
    async def notifications_read_all() -> dict[str, Any]:
        """Mark all of this account's notifications read (notifications:write)."""
        return await run('notifications_read_all', lambda p: notification_action(p, 'POST', '/api/notifications/read'))

    @tool('notification_delete', destructive=True)
    async def notification_delete(notification_id: str) -> dict[str, Any]:
        """Dismiss one owned, dismissible notification UUID (notifications:write)."""
        return await run('notification_delete', lambda p: notification_action(p, 'DELETE', '/api/notifications/' + ident(notification_id)))

    @tool('notifications_delete_all', destructive=True)
    async def notifications_delete_all() -> dict[str, Any]:
        """Dismiss all dismissible notifications for this account (notifications:write)."""
        return await run('notifications_delete_all', lambda p: notification_action(p, 'DELETE', '/api/notifications'))
