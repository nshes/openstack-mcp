"""Legacy compute inventory and cleanup. New execution belongs to Apps V2."""
import re
from typing import Any

from mcp.server.fastmcp.exceptions import ToolError

SCOPES = {
    'legacy_functions_list': ('functions:read',),
    'legacy_function_delete': ('functions:write',),
    'legacy_function_invocations_list': ('functions:read',),
    'legacy_function_invocation_get': ('functions:read',),
    'legacy_function_invocation_cancel': ('functions:invoke',),
    'legacy_gpu_jobs_list': ('gpu-functions:read',),
    'legacy_gpu_job_get': ('gpu-functions:read',),
    'legacy_gpu_job_cancel': ('gpu-functions:invoke',),
    'legacy_fargate_services_list': ('fargate:read',),
    'legacy_fargate_service_get': ('fargate:read',),
    'legacy_fargate_service_stop': ('fargate:write',),
    'legacy_fargate_service_delete': ('fargate:write',),
}
FUNCTION_FIELDS = ['id', 'name', 'description', 'latestVersion', 'runtime']
INVOCATION_FIELDS = ['id', 'status', 'contentType']
GPU_FIELDS = 'id kind status errorCode attemptCount createdAt startedAt finishedAt'.split()
FARGATE_FIELDS = 'id name image port memoryMb desiredState status revision restartCount oomKilled exitCode createdAt updatedAt'.split()


def invocation_view(value):
    from portal_mcp import fields
    result = fields(value, INVOCATION_FIELDS)
    # Historic function responses are arbitrary workload output, including possible secrets.
    result['responseBodyOmitted'] = True
    return result


def invocation_list(portal):
    from portal_mcp import rows
    value = portal._request('GET', '/api/functions/invocations')
    return {'invocations': [invocation_view(row) for row in rows(value, INVOCATION_FIELDS)]}


def function_delete(portal, name):
    if not isinstance(name, str) or not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', name):
        raise ToolError('Function name requires 1–63 lowercase letters, digits or internal hyphens.')
    portal._request('DELETE', '/api/functions/' + name)
    return {'deleted': True, 'name': name}


def register(tool, run):
    from portal_mcp import fields, ident, rows
    @tool('legacy_functions_list')
    async def legacy_functions_list() -> dict[str, Any]:
        """List retained CPU function versions (functions:read). New deployment/invocation is retired; use Apps V2."""
        return await run('legacy_functions_list', lambda p: {'functions': rows(p._request('GET', '/api/functions'), FUNCTION_FIELDS)})

    @tool('legacy_function_delete', destructive=True)
    async def legacy_function_delete(name: str) -> dict[str, Any]:
        """Delete an owned legacy CPU function by name (functions:write)."""
        return await run('legacy_function_delete', lambda p: function_delete(p, name))

    @tool('legacy_function_invocations_list')
    async def legacy_function_invocations_list() -> dict[str, Any]:
        """List legacy invocation status (functions:read). Historical response bodies and logs are omitted."""
        return await run('legacy_function_invocations_list', invocation_list)

    @tool('legacy_function_invocation_get')
    async def legacy_function_invocation_get(invocation_id: str) -> dict[str, Any]:
        """Read an owned legacy invocation status by UUID (functions:read); no response bodies or logs."""
        return await run('legacy_function_invocation_get', lambda p: invocation_view(p._request('GET', '/api/functions/invocations/' + ident(invocation_id))))

    @tool('legacy_function_invocation_cancel', destructive=True)
    async def legacy_function_invocation_cancel(invocation_id: str) -> dict[str, Any]:
        """Cancel an owned queued legacy invocation (functions:invoke). Running/completed work cannot be canceled."""
        return await run('legacy_function_invocation_cancel', lambda p: invocation_view(p._request('DELETE', '/api/functions/invocations/' + ident(invocation_id))))

    @tool('legacy_gpu_jobs_list')
    async def legacy_gpu_jobs_list() -> dict[str, Any]:
        """List retained GPU job status (gpu-functions:read). New submissions are retired (HTTP 410)."""
        return await run('legacy_gpu_jobs_list', lambda p: {'jobs': rows(p._request('GET', '/api/gpu-functions/jobs'), GPU_FIELDS)})

    @tool('legacy_gpu_job_get')
    async def legacy_gpu_job_get(job_id: str) -> dict[str, Any]:
        """Read an owned legacy GPU job UUID (gpu-functions:read), omitting arbitrary result content."""
        return await run('legacy_gpu_job_get', lambda p: fields(p._request('GET', '/api/gpu-functions/jobs/' + ident(job_id)), GPU_FIELDS))

    @tool('legacy_gpu_job_cancel', destructive=True)
    async def legacy_gpu_job_cancel(job_id: str) -> dict[str, Any]:
        """Cancel an owned queued legacy GPU job (gpu-functions:invoke). Other job states are rejected."""
        return await run('legacy_gpu_job_cancel', lambda p: fields(p._request('DELETE', '/api/gpu-functions/jobs/' + ident(job_id)), GPU_FIELDS))

    @tool('legacy_fargate_services_list')
    async def legacy_fargate_services_list() -> dict[str, Any]:
        """List legacy Fargate service status (fargate:read). New deployment/start is closed; use Apps V2."""
        return await run('legacy_fargate_services_list', lambda p: {'services': rows(p._request('GET', '/api/fargate/services'), FARGATE_FIELDS)})

    @tool('legacy_fargate_service_get')
    async def legacy_fargate_service_get(service_id: str) -> dict[str, Any]:
        """Read an owned legacy Fargate UUID (fargate:read), excluding commands, worker placement and logs."""
        return await run('legacy_fargate_service_get', lambda p: fields(p._request('GET', '/api/fargate/services/' + ident(service_id)), FARGATE_FIELDS))

    @tool('legacy_fargate_service_stop', destructive=True)
    async def legacy_fargate_service_stop(service_id: str) -> dict[str, Any]:
        """Stop an owned legacy Fargate service (fargate:write). Does not start or deploy workloads."""
        return await run('legacy_fargate_service_stop', lambda p: fields(p._request('POST', '/api/fargate/services/' + ident(service_id) + '/actions/stop'), FARGATE_FIELDS))

    @tool('legacy_fargate_service_delete', destructive=True)
    async def legacy_fargate_service_delete(service_id: str) -> dict[str, Any]:
        """Delete an owned legacy Fargate service (fargate:write)."""
        return await run('legacy_fargate_service_delete', lambda p: fields(p._request('DELETE', '/api/fargate/services/' + ident(service_id)), FARGATE_FIELDS))
