"""Exercise installed console scripts with local fixtures, never an enrolled account."""
import asyncio
import hashlib
import http.client
import importlib
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import time

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


SOURCE = Path(__file__).resolve().parents[1]


async def check_stdio(command, token):
    parameters = StdioServerParameters(command=command, args=[
        '--portal', 'https://portal.example', '--token-file', str(token)])
    async with stdio_client(parameters) as (reader, writer):
        async with ClientSession(reader, writer) as session:
            await session.initialize()
            catalog = await session.list_tools()
            names = {tool.name for tool in catalog.tools}
            assert len(names) == 70, len(names)
            assert {'ssh_session_open', 'ssh_session_run', 'ssh_session_close'} <= names


def check_http(command, root):
    bindings = root / 'bindings'
    bindings.mkdir(mode=0o700)
    secret = root / 'introspection-secret'
    secret.write_text('disposable-fixture-secret')
    secret.chmod(0o600)
    with socket.socket() as listener:
        listener.bind(('127.0.0.1', 0))
        port = listener.getsockname()[1]
    process = subprocess.Popen([command, '--issuer', 'https://identity.example',
        '--resource', 'https://mcp.example/mcp', '--introspection-url', 'https://identity.example/introspect',
        '--introspection-client', 'fixture', '--introspection-secret-file', str(secret),
        '--bindings', str(bindings), '--portal-url', 'https://portal.example', '--port', str(port)],
        stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    try:
        deadline = time.monotonic() + 15
        while True:
            if process.poll() is not None:
                raise AssertionError(process.stderr.read().decode())
            connection = http.client.HTTPConnection('127.0.0.1', port, timeout=2)
            try:
                connection.request('GET', '/.well-known/oauth-protected-resource/mcp',
                                   headers={'Host': 'mcp.example'})
                response = connection.getresponse()
                assert response.status == 200, response.status
                metadata = json.loads(response.read())
                assert metadata['resource'] == 'https://mcp.example/mcp', metadata
                assert metadata['authorization_servers'] == ['https://identity.example/'], metadata
                break
            except OSError:
                if time.monotonic() >= deadline:
                    raise
                time.sleep(.1)
            finally:
                connection.close()
    finally:
        process.terminate()
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)
        process.stderr.close()


def main():
    for name in ('portal_mcp', 'portal_mcp_ssh', 'portal_ssh_transport', 'http_server'):
        module = importlib.import_module(name)
        assert Path(module.__file__).resolve() != SOURCE / (name + '.py'), module.__file__
    commands = {}
    for name in ('openstack-portal-mcp', 'openstack-portal-ssh', 'openstack-portal-http'):
        commands[name] = shutil.which(name)
        assert commands[name], name
        subprocess.run([commands[name], '--help'], check=True, stdout=subprocess.DEVNULL)
    expected = hashlib.sha256(b'https://identity.example\0fixture-subject').hexdigest() + '.token'
    actual = subprocess.check_output([commands['openstack-portal-http'], '--issuer',
        'https://identity.example', '--binding-name', 'fixture-subject'], text=True).strip()
    assert actual == expected, actual
    if os.name == 'posix':
        from portal_mcp_ssh import helper_bytes
        helper_bytes(Path(importlib.import_module('portal_ssh_transport').__file__))
        with tempfile.TemporaryDirectory(prefix='portal-installed-smoke-') as directory:
            root = Path(directory)
            token = root / 'fixture-token'
            token.write_text('fixture-token-' + 'a' * 48)
            token.chmod(0o600)
            asyncio.run(check_stdio(commands['openstack-portal-mcp'], token))
            check_http(commands['openstack-portal-http'], root)
    print('Installed distribution smoke passed (three entrypoints; POSIX stdio/HTTP use loopback fixtures).')


if __name__ == '__main__':
    main()
