import asyncio
import base64
import io
import json
from pathlib import Path
import socket
import sys
import tempfile
import threading
import time
import unittest
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

import httpx
import uvicorn
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from http_server import IntrospectionVerifier, binding_name, make_app
from portal_mcp import DESKTOP_SSH_SCOPES, TOOL_SCOPES

USER = "9df34924-b2c3-414c-8950-70b526e6a953"
OTHER = "093c6f08-1848-4240-96bd-e2340630382b"
AS_SECRET = "test-introspection-only"
DOWNSTREAM = "mgy_" + "d" * 48


class RemoteTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.files = tempfile.TemporaryDirectory()
        self.directory = Path(self.files.name)
        self.calls = []
        self.static_build = None
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        self.resource = "http://127.0.0.1:" + str(sock.getsockname()[1]) + "/mcp"
        outer = self

        class Services(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def reply(self, code, value):
                data = json.dumps(value).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_POST(self):
                if self.path == "/introspect":
                    auth = base64.b64encode(("mcp-test:" + AS_SECRET).encode()).decode()
                    if self.headers.get("Authorization") != "Basic " + auth:
                        return self.reply(401, {})
                    token = parse_qs(self.rfile.read(int(self.headers["Content-Length"])).decode())[
                        "token"
                    ][0]
                    claims = dict(
                        active=True,
                        iss=outer.issuer,
                        aud=outer.resource,
                        sub="alice-idp",
                        client_id="test-client",
                        exp=int(time.time()) + 60,
                        scope="mcp:read",
                        portal_user_id=USER,
                    )
                    if token == "wrong-resource":
                        claims["aud"] = outer.origin
                    elif token == "expired":
                        claims["exp"] = int(time.time()) - 1
                    elif token == "different-account":
                        claims["portal_user_id"] = OTHER
                    elif token == "writer":
                        claims["scope"] += " mcp:write"
                    elif token != "reader":
                        claims["active"] = False
                    return self.reply(200, claims)
                self.record_portal()

            def do_GET(self):
                self.record_portal()

            def record_portal(self):
                if self.headers.get("Authorization") != "Bearer " + DOWNSTREAM:
                    return self.reply(401, {})
                outer.calls.append((self.command, self.path))
                if self.path == "/api/profile":
                    return self.reply(200, {"id": USER, "username": "alice"})
                if self.path == "/api/instances":
                    return self.reply(200, [{"id": OTHER, "name": "demo", "status": "ACTIVE"}])
                if self.path == "/api/v2/storage/buckets":
                    return self.reply(200, {"buckets": []})
                if self.path == "/api/v2/apps" and self.command == "POST":
                    if self.headers.get("Idempotency-Key") != "remote-app-1":
                        return self.reply(400, {})
                    app = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                    if (app["bucketUri"], app["bucketWrite"], app["bucketDelete"]) != ("s3://assets/media/", True, False):
                        return self.reply(400, {})
                    return self.reply(202, {"id": OTHER, "name": app["name"], "mode": app["mode"]})
                if self.path == "/api/v2/apps/static-sites?name=large-site" and self.command == "POST":
                    archive = self.rfile.read(int(self.headers["Content-Length"]))
                    if (self.headers.get("Idempotency-Key") != "remote-site-1"
                            or self.headers.get("Content-Type") != "application/zip"
                            or archive != outer.static_build):
                        return self.reply(400, {})
                    return self.reply(202, {"id": OTHER, "name": "large-site", "staticSite": True,
                                            "desiredState": "RUNNING"})
                self.reply(404, {})

        self.backend = ThreadingHTTPServer(("127.0.0.1", 0), Services)
        self.origin = "http://127.0.0.1:" + str(self.backend.server_port)
        self.issuer = self.origin + "/issuer"
        self.thread = threading.Thread(target=self.backend.serve_forever, daemon=True)
        self.thread.start()
        for name, value in (("secret", AS_SECRET), (binding_name(self.issuer, "alice-idp"), DOWNSTREAM)):
            path = self.directory / name
            path.write_text(value)
            path.chmod(0o600)
        self.verifier = IntrospectionVerifier(
            self.issuer,
            self.resource,
            self.origin + "/introspect",
            "mcp-test",
            self.directory / "secret",
            allow_loopback=True,
        )
        app = make_app(self.verifier, self.origin, self.directory, allow_loopback=True)
        self.server = uvicorn.Server(
            uvicorn.Config(app, log_level="error", access_log=False, proxy_headers=False)
        )
        self.task = asyncio.create_task(self.server.serve(sockets=[sock]))
        for _ in range(200):
            if self.server.started:
                return
            if self.task.done():
                await self.task
            await asyncio.sleep(0.02)
        self.fail("HTTP fixture did not start")

    async def asyncTearDown(self):
        self.server.should_exit = True
        await asyncio.wait_for(self.task, 5)
        await asyncio.to_thread(self.backend.shutdown)
        self.backend.server_close()
        self.thread.join(2)
        self.files.cleanup()

    async def call(self, token, tool, args=None):
        async with httpx.AsyncClient(
            headers={"Authorization": "Bearer " + token}, trust_env=False
        ) as client:
            async with streamable_http_client(self.resource, http_client=client) as (reader, writer, _):
                async with ClientSession(reader, writer) as session:
                    await session.initialize()
                    self.assertIn(tool, [t.name for t in (await session.list_tools()).tools])
                    return await session.call_tool(tool, args or {})

    async def test_hosted_server_never_advertises_or_runs_desktop_ssh_tools(self):
        arguments = {
            "ssh_session_open": {"instance_id": OTHER},
            "ssh_session_run": {"session_id": "desktop-session-fixture", "command": "printf guard"},
            "ssh_session_close": {"session_id": "desktop-session-fixture"},
        }
        for token in ("reader", "writer"):
            async with httpx.AsyncClient(
                headers={"Authorization": "Bearer " + token}, trust_env=False
            ) as client:
                async with streamable_http_client(self.resource, http_client=client) as (reader, writer, _):
                    async with ClientSession(reader, writer) as session:
                        await session.initialize()
                        names = {tool.name for tool in (await session.list_tools()).tools}
                        self.assertEqual(names, set(TOOL_SCOPES) - set(DESKTOP_SSH_SCOPES))
                        self.assertEqual(self.calls, [])
                        for name, inputs in arguments.items():
                            with self.subTest(token=token, tool=name):
                                result = await session.call_tool(name, inputs)
                                self.assertTrue(result.isError)
                                self.assertIn("Unknown tool", result.model_dump_json())
                                self.assertEqual(self.calls, [])
                                for secret in (DOWNSTREAM, AS_SECRET):
                                    self.assertNotIn(secret, result.model_dump_json())

    async def test_challenge_metadata_and_invalid_audience(self):
        async with httpx.AsyncClient(trust_env=False) as client:
            response = await client.get(self.resource)
            self.assertEqual(response.status_code, 401)
            self.assertIn("resource_metadata", response.headers["WWW-Authenticate"])
            metadata = (
                await client.get(
                    self.resource.replace("/mcp", "/.well-known/oauth-protected-resource/mcp")
                )
            ).json()
            self.assertEqual(metadata["resource"], self.resource)
            self.assertEqual(metadata["authorization_servers"], [self.issuer])
            self.assertEqual(set(metadata["scopes_supported"]), {"mcp:read", "mcp:write"})
            for token in ("wrong-resource", "expired", "invalid", DOWNSTREAM):
                response = await client.post(
                    self.resource, headers={"Authorization": "Bearer " + token}, json={}
                )
                self.assertEqual(response.status_code, 401)
        self.assertFalse(self.calls)

    async def test_remote_scope_subject_binding_and_real_client(self):
        reply = await self.call("reader", "instances_list")
        self.assertFalse(reply.isError, str(reply.content))
        self.assertIn("demo", str(reply.content))
        self.assertEqual(self.calls, [("GET", "/api/profile"), ("GET", "/api/instances")])
        self.calls.clear()
        reply = await self.call("reader", "bucket_create", {"name": "example"})
        self.assertTrue(reply.isError)
        self.assertEqual(self.calls, [])
        reply = await self.call("different-account", "instances_list")
        self.assertTrue(reply.isError)
        self.assertEqual(self.calls, [("GET", "/api/profile")])
        self.calls.clear()
        reply = await self.call("writer", "bucket_create", {"name": "example"})
        self.assertFalse(reply.isError, str(reply.content))
        self.assertEqual(self.calls, [("GET", "/api/profile"), ("POST", "/api/v2/storage/buckets")])

    async def test_remote_app_deploy_requires_oauth_write_and_passes_idempotency_key(self):
        request = {
            "idempotency_key": "remote-app-1",
            "name": "demo",
            "image": "ghcr.io/example/demo@sha256:" + "a" * 64,
            "port": 8080,
            "mode": "dual",
            "bucket_uri": "s3://assets/media/",
            "bucket_write": True,
        }
        with self.assertLogs("portal_mcp.authorization", level="WARNING") as log:
            denied = await self.call("reader", "app_deploy", request)
        self.assertEqual(log.records[0].getMessage(), f"MCP scope denied account={USER} tool=app_deploy")
        self.assertTrue(denied.isError)
        self.assertFalse(self.calls)
        result = await self.call("writer", "app_deploy", request)
        self.assertFalse(result.isError, str(result.content))
        self.assertEqual(result.structuredContent["id"], OTHER)
        self.assertEqual(result.structuredContent["mode"], "dual")
        self.assertEqual(self.calls, [("GET", "/api/profile"), ("POST", "/api/v2/apps")])

    async def test_oauth_read_cannot_create_delete_vms_or_cancel_legacy_invocations(self):
        cases = [
            ('instance_create', {'name': 'reader-vm', 'vcpu': 0.5, 'ram_mib': 512, 'root_disk_gib': 10}),
            ('instance_delete', {'instance_id': OTHER, 'confirm_name': 'demo'}),
            ('legacy_function_invocation_cancel', {'invocation_id': OTHER}),
            ('legacy_gpu_job_cancel', {'job_id': OTHER}),
        ]
        for tool, arguments in cases:
            with self.subTest(tool=tool):
                with self.assertLogs('portal_mcp.authorization', level='WARNING') as log:
                    result = await self.call('reader', tool, arguments)
                self.assertTrue(result.isError)
                self.assertIn('MCP authorization denied', result.model_dump_json())
                self.assertEqual(log.records[0].getMessage(), f'MCP scope denied account={USER} tool={tool}')
                self.assertEqual(self.calls, [])
                for secret in (DOWNSTREAM, AS_SECRET):
                    self.assertNotIn(secret, result.model_dump_json())

    async def test_remote_static_build_above_256_kib_reaches_scope_guard_and_backend(self):
        output = io.BytesIO()
        with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_STORED) as archive:
            archive.writestr("index.html", "<html>" + "public build " * 24000 + "</html>")
        self.static_build = output.getvalue()
        request = {"idempotency_key": "remote-site-1", "name": "large-site",
                   "build_zip_base64": base64.b64encode(self.static_build).decode()}
        self.assertGreater(len(json.dumps(request)), 256 * 1024)
        with self.assertLogs("portal_mcp.authorization", level="WARNING"):
            denied = await self.call("reader", "app_static_site_deploy", request)
        self.assertTrue(denied.isError)
        self.assertIn("MCP authorization denied", denied.model_dump_json())
        self.assertEqual(self.calls, [])

        result = await self.call("writer", "app_static_site_deploy", request)
        self.assertFalse(result.isError, str(result.content))
        self.assertEqual(result.structuredContent["id"], OTHER)
        self.assertTrue(result.structuredContent["staticSite"])
        self.assertEqual(self.calls, [("GET", "/api/profile"),
                                     ("POST", "/api/v2/apps/static-sites?name=large-site")])
