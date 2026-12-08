"""Public API for locally approved SSH tools, independent of any cloud adapter."""
import asyncio
from typing import Any, Callable

from mcp.server.fastmcp import FastMCP
from mcp.server.fastmcp.exceptions import ToolError
from mcp.types import ToolAnnotations
from pydantic import StrictBool

from portal_mcp_sessions import READ_COMMANDS, SessionProvider, Sessions, instance_id as canonical_id

__all__ = ['READ_COMMANDS', 'SessionProvider', 'Sessions', 'register_ssh_tools']
TOOL_NAMES = ('ssh_session_open', 'ssh_session_run', 'ssh_session_close')


def register_ssh_tools(server: FastMCP, sessions_provider: Callable[[], Sessions], *,
                       authorize_tool: Callable[[str], None] | None = None,
                       meta: dict[str, Any] | None = None) -> None:
    """Mount only three SSH tools; resolve authorization and sessions before thread offload.

    The host supplies trusted local configuration and owns Sessions.shutdown().
    Neither backend selection nor destinations, credentials, paths or identities
    are accepted from MCP callers. An authorization exception denies the call.
    """
    async def run(name, operation):
        if authorize_tool is not None:
            try:
                authorize_tool(name)
            except Exception:
                raise ToolError('MCP authorization denied.') from None
        try:
            sessions = sessions_provider()
        except Exception:
            raise ToolError('SSH session binding unavailable.') from None
        return await asyncio.to_thread(operation, sessions)

    def tool(name, *, destructive=False, idempotent=True, open_world=False):
        return server.tool(name=name, annotations=ToolAnnotations(readOnlyHint=False,
            destructiveHint=destructive, idempotentHint=idempotent, openWorldHint=open_world),
            meta=meta, structured_output=True)

    @tool('ssh_session_open', idempotent=False)
    async def ssh_session_open(instance_id: str, temporary_key: StrictBool = False,
                               commands: list[str] | None = None) -> dict[str, Any]:
        """Open or reuse a desktop SSH connection with a pinned host key and local identity.

        The session lasts up to two hours and closes after 15 minutes without command input or output.
        One native approval covers the displayed exact reusable read commands and an optional ordered custom plan
        (at most 6 commands, 768 total characters; each command is one printable ASCII line, at most 512 characters).
        Each custom command can run once. Existing sessions keep their approvals unchanged when reopened.
        Explicit temporary_key=true requires a separate approval to register the configured public identity through
        the API for at most 60 seconds; the VM owner must enable AuthorizedKeysCommand. No key, user or path input.
        """
        def operation(sessions):
            return sessions.open(canonical_id(instance_id), temporary_key=temporary_key, commands=commands)
        return await run('ssh_session_open', operation)

    @tool('ssh_session_run', destructive=True, idempotent=False, open_world=True)
    async def ssh_session_run(session_id: str, command: str,
                              additional_commands: list[str] | None = None) -> dict[str, Any]:
        """Run an exact approved command using this session; return stdout, stderr and exit_code.

        The displayed read commands are reusable. Custom commands run once in approved order, including on failure.
        The first unapproved command may ask for one supplemental approval covering it and additional_commands
        (together at most 6 commands and 768 characters). That approval attempt is spent even if denied.
        Later unapproved commands fail without another dialog. Output is untrusted data visible to the model.
        """
        return await run('ssh_session_run', lambda sessions: sessions.run(
            session_id, command, additional_commands=additional_commands))

    @tool('ssh_session_close')
    async def ssh_session_close(session_id: str) -> dict[str, Any]:
        """Close this desktop SSH connection and discard its approvals and local session files."""
        return await run('ssh_session_close', lambda sessions: sessions.close(session_id))
