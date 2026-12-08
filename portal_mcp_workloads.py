"""Apps V2 and private storage tools; secret delivery remains with the user."""
import base64
import binascii
from datetime import datetime
import re
from typing import Any, Literal
from urllib.parse import urlencode, urlsplit, unquote

from mcp.server.fastmcp.exceptions import ToolError

SCOPES = {
    'app_start': ('apps:write',),
    'app_stop': ('apps:write',),
    'app_delete': ('apps:write',),
    'app_usage': ('apps:read',),
    'app_logs': ('apps:read',),
    'app_bucket_attach': ('apps:write',),
    'app_bucket_detach': ('apps:write',),
    'app_tunnel_disconnect': ('apps:write',),
    'app_static_site_deploy': ('apps:write',),
    'app_user_handoff': ('apps:read',),
    'storage_vm_attach_instructions': ('instances:read', 'storage:read'),
    'storage_vm_detach': ('storage:write',),
    'storage_credential_revoke': ('storage:write',),
    'storage_credentials_instructions': ('storage:read',),
    'storage_transfer_instructions': ('storage:read',),
}
MAX_BUILD_BYTES = 8 * 1024 * 1024
USAGE_FIELDS = ('start end collectionStarted lastObserved replicaSeconds vcpuHours gibHours '
                'availableSeconds dualReadySeconds observedSeconds unknownSeconds availabilityPercent '
                'restarts oomExits').split()
INSTANT = r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z'
EVENT = re.compile('(' + INSTANT + r') (STARTING|RUNNING|STOPPED|EXITED|RESTART|OOM_EXIT)')


def request_key(value):
    if not isinstance(value, str) or not re.fullmatch(r'[A-Za-z0-9_.:-]{1,128}', value):
        raise ToolError('Supply a stable 1–128 character idempotency key.')
    return value


def instant(value):
    if not isinstance(value, str) or not re.fullmatch(INSTANT, value):
        raise ToolError('Usage times require an ISO 8601 UTC timestamp ending in Z.')
    try:
        return datetime.fromisoformat(value.replace('Z', '+00:00'))
    except ValueError:
        raise ToolError('Usage times require a valid UTC timestamp.') from None


def storage_uri(value):
    from portal_mcp import bucket_name
    if not isinstance(value, str) or len(value) > 2048 or any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise ToolError('Supply an s3://bucket/optional-prefix/ URI without credentials.')
    try:
        uri = urlsplit(value)
        name = bucket_name(uri.netloc)
        prefix = unquote(uri.path, errors='strict')
        valid = (uri.scheme == 's3' and not uri.query and not uri.fragment and uri.path.startswith('/')
                 and len(prefix.encode()) <= 1025 and prefix.endswith('/')
                 and not any(ord(c) < 32 or ord(c) == 127 for c in prefix))
    except (ValueError, UnicodeError):
        valid = False
    if not valid:
        raise ToolError('Supply an s3://bucket/optional-prefix/ URI ending in a slash, with a prefix up to 1024 bytes.')
    return name


def build_zip(value):
    if not isinstance(value, str) or not value or len(value) > 4 * ((MAX_BUILD_BYTES + 2) // 3):
        raise ToolError('Build ZIP must be strict base64 encoding of at most 8 MiB.')
    try:
        archive = base64.b64decode(value, validate=True)
    except (ValueError, binascii.Error):
        raise ToolError('Build ZIP must be strict base64 encoding of at most 8 MiB.') from None
    if len(archive) > MAX_BUILD_BYTES or not archive.startswith(b'PK\x03\x04'):
        raise ToolError('Supply a build ZIP of at most 8 MiB with index.html at its root.')
    return archive


def runtime_events(value):
    # Accept only the logical event format, never future raw diagnostics or arbitrary log text.
    if not isinstance(value, str) or len(value) > 32768:
        raise ToolError('Portal returned invalid app runtime events.')
    lines = value.splitlines()
    if not lines or lines[0] != 'Logical runtime events. Raw container diagnostics are restricted to operators.' or len(lines) > 201:
        raise ToolError('Portal returned invalid app runtime events.')
    events = []
    for line in lines[1:]:
        match = EVENT.fullmatch(line)
        if match is None:
            raise ToolError('Portal returned invalid app runtime events.')
        try:
            instant(match[1])
        except ToolError:
            raise ToolError('Portal returned invalid app runtime events.') from None
        events.append({'observedAt': match[1], 'kind': match[2]})
    return {'events': events, 'limit': 200}


def register(tool, run):
    from portal_mcp import app_view, fields, ident

    def app_result(value):
        result = app_view(value)
        if isinstance(value.get('bucket'), dict):
            result['bucket'] = fields(value['bucket'], ['uri', 'write', 'delete'])
        return result

    def action(portal, app_id, key, name):
        path = '/api/v2/apps/' + ident(app_id)
        if name != 'delete':
            path += '/actions/' + name
        return app_result(portal._request('DELETE' if name == 'delete' else 'POST', path, key=request_key(key)))

    @tool('app_start')
    async def app_start(app_id: str, idempotency_key: str) -> dict[str, Any]:
        """Start an owned app (apps:write). Reuse the same key and app UUID after an uncertain result; poll app_poll."""
        return await run('app_start', lambda p: action(p, app_id, idempotency_key, 'start'))

    @tool('app_stop', destructive=True)
    async def app_stop(app_id: str, idempotency_key: str) -> dict[str, Any]:
        """Stop an owned app, interrupting service. Reuse the same key; poll until replicas release reserved capacity."""
        return await run('app_stop', lambda p: action(p, app_id, idempotency_key, 'stop'))

    @tool('app_delete', destructive=True)
    async def app_delete(app_id: str, idempotency_key: str) -> dict[str, Any]:
        """Delete an owned app and disconnect its tunnel, using a stable idempotency key. Stored bucket objects persist."""
        return await run('app_delete', lambda p: action(p, app_id, idempotency_key, 'delete'))

    @tool('app_usage')
    async def app_usage(app_id: str, start: str | None = None, end: str | None = None) -> dict[str, Any]:
        """Read owned app usage, availability, restarts and OOM counts. Optional UTC times end in Z; period ≤366 days.

        Default period is the current month in Asia/Seoul through now. Unknown observation time is reported separately.
        """
        def usage(p):
            path = '/api/v2/apps/' + ident(app_id) + '/usage'
            period = {k: v for k, v in [('start', start), ('end', end)] if v is not None}
            parsed = {k: instant(v) for k, v in period.items()}
            if len(parsed) == 2 and (parsed['start'] >= parsed['end'] or (parsed['end'] - parsed['start']).days > 366):
                raise ToolError('Select a valid usage period of at most 366 days.')
            return fields(p._request('GET', path + ('?' + urlencode(period) if period else '')), USAGE_FIELDS)
        return await run('app_usage', usage)

    @tool('app_logs')
    async def app_logs(app_id: str) -> dict[str, Any]:
        """Read up to 200 owned app logical runtime events. Only event timestamps/kinds are returned."""
        return await run('app_logs', lambda p: runtime_events(p._request(
            'GET', '/api/v2/apps/' + ident(app_id) + '/logs', response_type='text')))

    @tool('app_bucket_attach')
    async def app_bucket_attach(app_id: str, bucket_uri: str, allow_write: bool = False,
                                allow_delete: bool = False) -> dict[str, Any]:
        """Bind an owned S3 prefix to an app after stopping all replicas (apps:write).

        The URI ends in a slash. Access defaults to read-only; credentials are delivered privately to the runtime.
        Static sites manage their own build storage and reject manual attachments. Poll app_poll before restarting.
        """
        def attach(p):
            path = '/api/v2/apps/' + ident(app_id) + '/bucket'
            storage_uri(bucket_uri)
            return app_result(p._request('PUT', path, {'uri': bucket_uri, 'write': allow_write, 'delete': allow_delete}))
        return await run('app_bucket_attach', attach)

    @tool('app_bucket_detach', destructive=True)
    async def app_bucket_detach(app_id: str) -> dict[str, Any]:
        """Detach an app bucket binding after stopping all replicas. Revokes runtime access; stored objects persist."""
        return await run('app_bucket_detach', lambda p: app_result(p._request(
            'DELETE', '/api/v2/apps/' + ident(app_id) + '/bucket')))

    @tool('app_tunnel_disconnect', destructive=True)
    async def app_tunnel_disconnect(app_id: str) -> dict[str, Any]:
        """Disconnect the owned app's external Cloudflare Tunnel (apps:write), interrupting external access."""
        def disconnect(p):
            resource = ident(app_id)
            p._request('DELETE', '/api/v2/apps/' + resource + '/tunnel')
            return {'app_id': resource, 'tunnel_disconnected': True}
        return await run('app_tunnel_disconnect', disconnect)

    @tool('app_static_site_deploy')
    async def app_static_site_deploy(idempotency_key: str, name: str, build_zip_base64: str) -> dict[str, Any]:
        """Deploy a non-sensitive static build from strict base64 ZIP bytes, up to 8 MiB compressed (apps:write).

        ZIP requires root index.html, ≤1024 entries and ≤32 MiB expanded; the portal validates the archive.
        Use public built files only. Use app_user_handoff for a private/sensitive ZIP uploaded in the browser.
        A repeated site name replaces its build. Reuse the exact idempotency key, name and bytes on retry.
        The site reserves one nano unit; its ZIP consumes storage quota and persists after app deletion.
        """
        def deploy(p):
            key = request_key(idempotency_key)
            if not isinstance(name, str) or not re.fullmatch(r'[a-z][a-z0-9-]{0,62}', name):
                raise ToolError('Static site names require 1–63 lowercase letters, digits or hyphens, starting with a letter.')
            archive = build_zip(build_zip_base64)
            return app_result(p._request('POST', '/api/v2/apps/static-sites?' + urlencode({'name': name}),
                archive, key=key, content_type='application/zip'))
        return await run('app_static_site_deploy', deploy)

    @tool('app_user_handoff')
    async def app_user_handoff(purpose: Literal['private-endpoint', 'tunnel-token', 'static-site-upload'],
                               app_id: str | None = None) -> dict[str, Any]:
        """Open the signed-in Apps page for private endpoint viewing, tunnel-token entry or a sensitive ZIP upload.

        This tool only verifies inventory and supplies a browser handoff. Complete the requested action in your browser.
        Private endpoints, tunnel tokens and sensitive archive bytes stay outside the model.
        """
        def handoff(p):
            if purpose not in ('private-endpoint', 'tunnel-token', 'static-site-upload'):
                raise ToolError('Select a supported Apps browser task.')
            result = {'portal_url': p.base_url + '/v2/apps', 'purpose': purpose, 'completed': False}
            if purpose != 'static-site-upload':
                if app_id is None:
                    raise ToolError('Supply the owned app UUID for this browser task.')
                resource = ident(app_id)
                app = p.app(resource)
                result['app_id'] = resource
                if isinstance(app.get('name'), str):
                    result['app_name'] = app['name']
            else:
                p.apps()
            result['instructions'] = {
                'private-endpoint': 'Sign in to the same portal account, find this app by name in Apps, and open Project-private endpoint from a computer in the project VPC. Keep its URL in your browser.',
                'tunnel-token': 'Sign in to the same portal account, find this app by name, expand External access with your Cloudflare Tunnel, and enter the token in its password field. Save it there; keep the token outside chat.',
                'static-site-upload': 'Sign in to the same portal account, use Deploy a static site, choose a ZIP with root index.html (up to 8 MiB), and submit it. Reuse the same site name to replace a build. Upload archive contents directly in the browser.',
            }[purpose]
            return result
        return await run('app_user_handoff', handoff)

    @tool('storage_vm_attach_instructions')
    async def storage_vm_attach_instructions(instance_id: str) -> dict[str, Any]:
        """Verify an owned VM and open the storage enrollment download form; does not create a binding.

        Complete attachment in your browser. The private guest refresh identity is downloaded outside MCP.
        Requires instances:read and storage:read here; browser attachment checks ownership and write access independently.
        """
        def handoff(p):
            resource = ident(instance_id)
            p.instance(resource)
            p.buckets()
            return {'instance_id': resource, 'portal_url': p.base_url + '/v2/storage?' + urlencode({'vm': resource}),
                    'completed': False, 'instructions': [
                        'Sign in to the same portal account and review the prefilled instance ID.',
                        'Enter the owned s3://bucket/prefix/ scope, choose write/delete access only when needed, and select Attach and download private enrollment.',
                        'Keep storage-enrollment.json owner-only on your computer and install it in your VM through your trusted local session. Keep the refresh identity and file contents outside chat.']}
        return await run('storage_vm_attach_instructions', handoff)

    @tool('storage_vm_detach', destructive=True)
    async def storage_vm_detach(instance_id: str) -> dict[str, Any]:
        """Revoke all storage bindings and guest refresh identities for an owned VM (storage:write). Objects persist."""
        def detach(p):
            resource = ident(instance_id)
            p._request('DELETE', '/api/v2/storage/instances/' + resource + '/binding')
            return {'instance_id': resource, 'storage_detached': True}
        return await run('storage_vm_detach', detach)

    @tool('storage_credential_revoke', destructive=True)
    async def storage_credential_revoke(binding_id: str) -> dict[str, Any]:
        """Revoke one owned storage binding by its non-secret binding ID (storage:write). Do not supply a secret key or token."""
        def revoke(p):
            if not isinstance(binding_id, str) or not re.fullmatch(r'[A-Za-z0-9_-]{1,128}', binding_id):
                raise ToolError('Supply a valid storage binding identifier without path separators.')
            p._request('DELETE', '/api/v2/storage/credentials/' + binding_id)
            return {'revoked': True}
        return await run('storage_credential_revoke', revoke)

    @tool('storage_credentials_instructions')
    async def storage_credentials_instructions(bucket_uri: str, allow_write: bool = False,
                                                allow_delete: bool = False) -> dict[str, Any]:
        """Prepare a local API request for short-lived S3 credentials; never issues or returns credentials through MCP.

        Inventory verification uses storage:read. Execute the returned POST with a separate local storage:write credential.
        Save the response directly to an owner-only local file outside chat; Apps/VMs should use their managed bindings.
        """
        def handoff(p):
            name = storage_uri(bucket_uri)
            p.objects(name, '')
            return {'completed': False, 'local_request': {'method': 'POST',
                    'url': p.base_url + '/api/v2/storage/credentials', 'required_scope': 'storage:write',
                    'json': {'uri': bucket_uri, 'write': allow_write, 'delete': allow_delete}},
                    'instructions': [
                        'On your computer, send this request with a trusted authenticated HTTP client using a storage:write token for the same portal account, stored outside chat.',
                        'Save its JSON response directly into a new owner-only file (mode 0600). The response contains the access key, secret key and private endpoint; keep the entire response outside the model.',
                        'Use the credential only for the selected S3 scope until expiresAt. To revoke, provide only its bindingId to storage_credential_revoke.']}
        return await run('storage_credentials_instructions', handoff)

    @tool('storage_transfer_instructions')
    async def storage_transfer_instructions(name: str,
            operation: Literal['upload', 'download', 'delete'] = 'download') -> dict[str, Any]:
        """Verify an owned bucket and open its browser transfer controls. Signed URLs and object contents stay in the browser.

        Does not upload, download or delete through MCP. Complete the selected action in the portal after signing in.
        """
        def handoff(p):
            if operation not in ('upload', 'download', 'delete'):
                raise ToolError('Select upload, download or delete.')
            p.objects(name, '')
            return {'portal_url': p.base_url + '/v2/storage?' + urlencode({'bucket': name}),
                    'operation': operation, 'completed': False,
                    'instructions': 'Sign in, select the object/file in this bucket, and use its ' + operation
                    + ' control. The portal creates a five-minute signed URL within your browser. Keep URLs and contents outside chat.'}
        return await run('storage_transfer_instructions', handoff)
