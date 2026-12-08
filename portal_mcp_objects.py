"""Transfer objects through the portal's same-origin S3 data route."""
import base64
import binascii
import http.client
import os
import stat
import urllib.error
import urllib.parse
import urllib.request
import uuid
from typing import Any

from mcp.server.fastmcp.exceptions import ToolError


# Presigning any method is a storage:write operation on the portal.
SCOPES = {name: ('storage:write',) for name in
          ('bucket_object_upload', 'bucket_object_download', 'bucket_object_delete')}
MAX_INLINE_BYTES = 1024 * 1024
MAX_OBJECT_BYTES = 64 * 1024 * 1024


def transfer(portal, bucket, key, method, data=None, output=None):
    from portal_mcp import bucket_name
    bucket = bucket_name(bucket)
    try:
        valid_key = (bool(key) and len(key.encode()) <= 1024
                     and not any(ord(c) < 32 or ord(c) == 127 for c in key)
                     and not any(part in ('.', '..') for part in key.split('/')))
    except UnicodeError:
        valid_key = False
    if not valid_key:
        raise ToolError('Supply an object key of up to 1024 bytes without control characters or dot segments.')
    signed = portal._request('POST', f'/api/v2/storage/buckets/{bucket}/presign',
                             {'key': key, 'operation': method})
    expected = portal.base_url + '/s3-data/' + bucket + '/' + urllib.parse.quote(key, safe='/')
    if not isinstance(signed, dict) or signed.get('method') != method or not isinstance(signed.get('url'), str):
        raise ToolError('Portal returned an invalid object transfer.')
    url = signed['url']
    resource, sep, query = url.partition('?')
    if (resource != expected or not sep or len(query) > 8192 or not query.isascii()
            or any(ord(c) <= 32 or ord(c) == 127 or c == '#' for c in query)
            or 'X-Amz-Signature' not in urllib.parse.parse_qs(query)):
        raise ToolError('The signed object must be served by the configured portal at /s3-data/.')
    # The data endpoint receives just the short-lived S3 signature, never a portal bearer.
    try:
        request = urllib.request.Request(url, data=data, method=method, headers={'User-Agent':'openstack-portal-mcp/0.5.2'})
        with portal.opener.open(request, timeout=30) as response:
            if method == 'GET':
                declared = response.headers.get('Content-Length')
                expected_size = None if declared is None else int(declared)
                if expected_size is not None and expected_size > MAX_OBJECT_BYTES:
                    raise ToolError('Object exceeds the 64 MiB download limit.')
                size = 0
                while chunk := response.read(65536):
                    size += len(chunk)
                    if size > MAX_OBJECT_BYTES:
                        raise ToolError('Object exceeds the 64 MiB download limit.')
                    output.write(chunk)
                if expected_size is not None and size != expected_size:
                    raise ToolError('Object download interrupted before the declared size was received.')
                return size
            return len(data) if data is not None else 0
    except urllib.error.HTTPError as error:
        error.close()
        raise ToolError(f'Object transfer failed (HTTP {error.code}).') from None
    except (OSError, ValueError, http.client.HTTPException):
        raise ToolError('Object transfer interrupted. Check the object before repeating a write.') from None


def download(portal, bucket, key):
    directory = portal.download_dir
    if directory is None:
        raise ToolError('Configure --download-dir on the desktop MCP server or use storage_transfer_instructions in the browser.')
    filename = 'object-' + uuid.uuid4().hex
    try:
        fd = os.open(directory, os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            info = os.fstat(fd)
            if info.st_uid != os.geteuid() or info.st_mode & 0o077:
                raise ToolError('The local download directory must be owned by this user with mode 0700.')
            out = os.open(filename, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600, dir_fd=fd)
            try:
                with os.fdopen(out, 'wb') as stream:
                    size = transfer(portal, bucket, key, 'GET', output=stream)
                    stream.flush()
                    os.fsync(stream.fileno())
            except BaseException:
                os.unlink(filename, dir_fd=fd)
                raise
        finally:
            os.close(fd)
    except OSError:
        raise ToolError('Could not save object in the configured private download directory.') from None
    return {'bucket': bucket, 'key': key, 'bytes': size, 'local_file': str(directory / filename)}


def register(tool, run):
    @tool('bucket_object_upload', destructive=True, idempotent=False)
    async def bucket_object_upload(name: str, key: str, content_base64: str) -> dict[str, Any]:
        """Upload or overwrite a small object using caller-supplied base64 (max 1 MiB decoded)."""
        def upload(portal):
            if len(content_base64) > 4 * ((MAX_INLINE_BYTES + 2) // 3):
                raise ToolError('Use browser transfer for uploads larger than 1 MiB.')
            try:
                data = base64.b64decode(content_base64, validate=True)
            except (ValueError, binascii.Error):
                raise ToolError('Invalid base64 object content.') from None
            if len(data) > MAX_INLINE_BYTES:
                raise ToolError('Use browser transfer for uploads larger than 1 MiB.')
            size = transfer(portal, name, key, 'PUT', data=data)
            return {'bucket': name, 'key': key, 'bytes': size}
        return await run('bucket_object_upload', upload)

    @tool('bucket_object_download', idempotent=False)
    async def bucket_object_download(name: str, key: str) -> dict[str, Any]:
        """Save an object in a unique owner-only file in the configured desktop download directory."""
        return await run('bucket_object_download', lambda portal: download(portal, name, key))

    @tool('bucket_object_delete', destructive=True, idempotent=False)
    async def bucket_object_delete(name: str, key: str, confirm_key: str) -> dict[str, Any]:
        """Delete one object. Supply its exact key again as confirm_key."""
        def delete(portal):
            if key != confirm_key:
                raise ToolError('Confirmation must match the exact object key.')
            transfer(portal, name, key, 'DELETE')
            return {'bucket': name, 'key': key, 'status': 'deleted'}
        return await run('bucket_object_delete', delete)
