"""Exercise the public CLI through MCP, Keystone and Nova over loopback."""

import json
import sys
import tempfile
import threading
import unittest
from contextlib import asynccontextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import urlsplit

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

VM = {"id": "12345678-1234-1234-1234-123456789abc", "name": "web", "tenant_id": "project"}
SECRET = "fixture-app-secret"
TOKEN = "fixture-keystone-token"


class OpenStack(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, status, data=None):
        self.send_response(status)
        if status == 201:
            self.send_header("X-Subject-Token", TOKEN)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        if data:
            self.wfile.write(json.dumps(data).encode())

    def do_POST(self):
        if self.path != "/v3/auth/tokens":
            return self.reply(404)
        self.server.auth = json.loads(self.rfile.read(int(self.headers["Content-Length"])))["auth"]
        endpoint = {"interface": "public", "region": "RegionOne", "url": self.server.url + "/v2.1"}
        self.reply(
            201,
            {
                "token": {
                    "expires_at": "2099-01-01T00:00:00Z",
                    "user": {"id": "user", "name": "test"},
                    "project": {"id": "project", "name": "demo"},
                    "roles": [{"name": "member"}],
                    "catalog": [{"type": "compute", "name": "nova", "endpoints": [endpoint]}],
                }
            },
        )

    def do_GET(self):
        path = urlsplit(self.path).path.rstrip("/")
        if path == "/v2.1":
            return self.reply(
                200,
                {
                    "version": {
                        "id": "v2.1",
                        "status": "CURRENT",
                        "min_version": "2.1",
                        "version": "2.90",
                        "links": [{"rel": "self", "href": self.server.url + "/v2.1/"}],
                    }
                },
            )
        if self.headers.get("X-Auth-Token") != TOKEN:
            return self.reply(403)
        if path == "/v2.1/servers/detail":
            return self.reply(200, {"servers": [{**VM, "metadata": {"private": SECRET}}]})
        if path == "/v2.1/servers/" + VM["id"]:
            return self.reply(200, {"server": {**VM, "tenant_id": self.server.owner}})
        self.reply(404, {"message": SECRET})

    def do_DELETE(self):
        self.server.deletes.append((self.path, self.headers.get("X-Auth-Token")))
        self.reply(204)


class StdioTest(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.cloud = HTTPServer(("127.0.0.1", 0), OpenStack)
        self.cloud.url = f"http://127.0.0.1:{self.cloud.server_port}"
        self.cloud.deletes = []
        self.cloud.owner = VM["tenant_id"]
        self.addCleanup(self.cloud.server_close)
        threading.Thread(target=self.cloud.serve_forever, daemon=True).start()
        self.addCleanup(self.cloud.shutdown)
        home = self.enterContext(tempfile.TemporaryDirectory())
        config = Path(home, "clouds.yaml")
        config.write_text(
            json.dumps(
                {
                    "clouds": {
                        "local": {
                            "auth_type": "v3applicationcredential",
                            "auth": {
                                "auth_url": self.cloud.url + "/v3",
                                "application_credential_id": "app",
                                "application_credential_secret": SECRET,
                            },
                        }
                    }
                }
            )
        )
        self.env = {"HOME": home, "OS_CLIENT_CONFIG_FILE": str(config), "OS_CLOUD": "local"}

    @asynccontextmanager
    async def client(self, *flags):
        params = StdioServerParameters(
            command=sys.executable, args=["-m", "openstack_mcp.cli", *flags], env=self.env
        )
        async with stdio_client(params) as streams, ClientSession(*streams) as session:
            await session.initialize()
            yield session

    async def test_read_only(self):
        async with self.client() as session:
            listing = await session.list_tools()
            names = {tool.name for tool in listing.tools}
            self.assertIn("instance_list", names)
            self.assertNotIn("image_list", names)
            self.assertNotIn("instance_delete", names)
            self.assertTrue(all(tool.annotations.readOnlyHint for tool in listing.tools))
            identity = await session.call_tool("identity_get")
            self.assertEqual(identity.structuredContent["project_id"], "project")
            self.assertEqual(
                self.cloud.auth,
                {
                    "identity": {
                        "methods": ["application_credential"],
                        "application_credential": {"id": "app", "secret": SECRET},
                    }
                },
            )
            inventory = await session.call_tool("instance_list")
            self.assertFalse(inventory.isError, inventory.content)
            self.assertEqual(inventory.structuredContent["items"][0]["id"], VM["id"])
            missing = await session.call_tool(
                "instance_detail", {"instance_id": "0" + VM["id"][1:]}
            )
            self.assertTrue(missing.isError)
            for output in (listing, identity, inventory, missing):
                self.assertNotIn(SECRET, output.model_dump_json())
                self.assertNotIn(TOKEN, output.model_dump_json())

    async def test_confirm_delete(self):
        async with self.client("--allow-write", "--allow-delete") as session:
            args = {"instance_id": VM["id"], "confirm_name": "stale"}
            self.assertTrue((await session.call_tool("instance_delete", args)).isError)
            self.assertEqual(self.cloud.deletes, [])
            args["confirm_name"] = VM["name"]
            self.cloud.owner = "other"
            self.assertTrue((await session.call_tool("instance_delete", args)).isError)
            self.assertEqual(self.cloud.deletes, [])
            self.cloud.owner = VM["tenant_id"]
            result = await session.call_tool("instance_delete", args)
            self.assertFalse(result.isError, result.content)
            self.assertEqual(self.cloud.deletes, [("/v2.1/servers/" + VM["id"], TOKEN)])
