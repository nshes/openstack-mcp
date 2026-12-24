import asyncio
import unittest
from unittest.mock import Mock

from mcp.server.fastmcp.exceptions import ToolError
from openstack.compute.v2.limits import Limits
from openstack.image.v2.image import Image

from openstack_mcp.common import UserError
from openstack_mcp.server import SERVICES, build_server, discover


class PolicyTests(unittest.IsolatedAsyncioTestCase):
    async def test_registration_is_the_permission_boundary(self):
        provider = Mock()
        with self.assertRaises(ValueError):
            build_server(provider, SERVICES, allow_delete=True)
        for writable, deletable in [(False, False), (True, False), (True, True)]:
            server = build_server(provider, SERVICES, allow_write=writable, allow_delete=deletable)
            catalog = {tool.name: tool for tool in await server.list_tools()}
            self.assertEqual("instance_create" in catalog, writable)
            self.assertEqual("instance_delete" in catalog, deletable)
            for tool in catalog.values():
                self.assertEqual(tool.annotations.readOnlyHint, tool.meta["access"] == "read")
                self.assertFalse(
                    {"project_id", "auth_url", "password", "token", "cloud"}
                    & tool.inputSchema["properties"].keys()
                )
            if not deletable:
                with self.assertRaises(ToolError):
                    await server.call_tool("instance_delete", {})
        provider.assert_not_called()

    async def test_unscoped_and_absent_services(self):
        conn = Mock(current_project_id=None)
        with self.assertRaises(UserError):
            discover(conn)
        conn.current_project_id = "project"
        conn.has_service.side_effect = lambda name: name == "image"
        server = build_server(lambda: conn, discover(conn))
        self.assertEqual(
            {t.name for t in await server.list_tools()},
            {"identity_get", "cloud_overview", "image_list", "image_detail"},
        )

    async def test_concurrent_project_isolation(self):
        connections = [Mock(current_project_id=str(i)) for i in range(8)]
        for conn in connections:
            conn.compute.get_limits.return_value = Limits.existing(
                absolute={"maxTotalCores": int(conn.current_project_id)}
            )
        server = build_server(
            iter(connections).__next__, {"compute"}, allowed_tools={"cloud_overview"}
        )
        results = await asyncio.gather(
            *(server.call_tool("cloud_overview", {}) for _ in connections)
        )
        self.assertEqual({data["project_id"] for _, data in results}, {str(i) for i in range(8)})
        for _, data in results:
            self.assertEqual(data["quotas"]["compute"]["vcpus"]["limit"], int(data["project_id"]))

    async def test_quota_estimate(self):
        conn = Mock(current_project_id="project")
        server = build_server(lambda: conn, {"compute"})
        for maximum, expected in [(8, 3), (1, 0), (-1, None)]:
            conn.compute.get_limits.return_value = Limits.existing(
                absolute={
                    "maxTotalCores": maximum,
                    "totalCoresUsed": 1,
                    "maxTotalRAMSize": -1,
                    "maxTotalInstances": -1,
                }
            )
            _, result = await server.call_tool(
                "quota_check", {"vcpus": 2, "ram_mib": 512, "count": 3}
            )
            self.assertEqual(result["max_instances"], expected)
            self.assertEqual(result["fits_quota"], expected != 0)
        conn.compute.get_limits.return_value = Limits.existing(absolute={})
        with self.assertRaises(ToolError):
            await server.call_tool("quota_check", {"vcpus": 2, "ram_mib": 512})

    async def test_image_ownership_protection_and_confirmation(self):
        conn = Mock(current_project_id="project")
        server = build_server(lambda: conn, {"image"}, allow_write=True, allow_delete=True)
        key = "42000000-0000-4000-8000-000000000001"
        for owner, visibility, protected, confirm in [
            ("other", "private", False, "base"),
            ("project", "public", False, "base"),
            ("project", "private", True, "base"),
            ("project", "private", False, "wrong"),
        ]:
            conn.image.get_image.return_value = Image.existing(
                id=key, name="base", owner=owner, visibility=visibility, protected=protected
            )
            with self.assertRaises(ToolError):
                await server.call_tool("image_delete", {"image_id": key, "confirm_name": confirm})
        conn.image.delete_image.assert_not_called()
        image = conn.image.get_image.return_value
        conn.image.update_image.return_value = image
        await server.call_tool("image_rename", {"image_id": key, "name": "after"})
        conn.image.update_image.assert_called_once_with(image, name="after")
        await server.call_tool("image_delete", {"image_id": key, "confirm_name": "base"})
        conn.image.delete_image.assert_called_once_with(image, ignore_missing=False)

    async def test_provider_errors_do_not_include_credentials(self):
        server = build_server(Mock(side_effect=RuntimeError("secret=private-value")), set())
        with self.assertRaises(ToolError) as error:
            await server.call_tool("cloud_overview", {})
        self.assertNotIn("private-value", str(error.exception))
