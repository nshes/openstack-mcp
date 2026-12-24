import unittest
from unittest.mock import Mock, patch

from mcp.server.fastmcp.exceptions import ToolError
from openstack.block_storage.v3.volume import Volume
from openstack.compute.v2._proxy import Proxy as Compute
from openstack.compute.v2.flavor import Flavor
from openstack.compute.v2.keypair import Keypair
from openstack.compute.v2.limits import Limits
from openstack.compute.v2.server import Server
from openstack.exceptions import NotFoundException
from openstack.image.v2.image import Image
from openstack.network.v2.network import Network
from openstack.network.v2.port import Port

from openstack_mcp.server import build_server

VM, IMAGE, NET, VOL = (f"00000000-0000-4000-8000-{n:012}" for n in range(4))
PLAN = {"image_id": IMAGE, "flavor_id": "42", "network_id": NET}
PUBLIC_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGZe4Xyl3IxpL/oWWCgaWrrgloMdrcRRWvf9VLX+0/5y"


class ComputeTests(unittest.IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls):
        cls.mcp = build_server(
            lambda: cls.conn,
            {"compute", "image", "network", "block-storage"},
            allow_write=True,
            allow_delete=True,
        )

    def setUp(self):
        self.nova = Mock(spec=Compute)
        type(self).conn = Mock(current_project_id="project", compute=self.nova)
        self.server = Server.existing(
            id=VM,
            tenant_id="project",
            name="demo",
            status="ACTIVE",
            image={"id": IMAGE},
            flavor={"original_name": "tiny"},
            security_groups=[{"name": "default"}],
            adminPass="secret",
            addresses={
                "test": [{"addr": "10.0.0.4", "OS-EXT-IPS:type": "fixed", "other": "secret"}]
            },
            **{"os-extended-volumes:volumes_attached": [{"id": VOL}]},
        )
        self.nova.get_server.return_value = self.server
        self.image = Image.existing(
            id=IMAGE, status="active", min_disk=8, min_ram=1024, direct_url="secret"
        )
        self.conn.image.get_image.return_value = self.image
        self.nova.get_flavor.return_value = Flavor.existing(id="42", ram=1024, disk=8, vcpus=1)
        self.conn.network.get_network.return_value = Network.existing(
            id=NET, status="ACTIVE", project_id="another", is_shared=True
        )
        self.limits = {
            "maxTotalInstances": 1,
            "totalInstancesUsed": 0,
            "maxTotalCores": -1,
            "totalCoresUsed": 100,
            "maxTotalRAMSize": 2048,
            "totalRAMUsed": 1024,
        }
        self.nova.get_limits.side_effect = lambda: Limits.existing(absolute=self.limits)

    async def call(self, tool, **kwargs):
        _, result = await self.mcp.call_tool(tool, kwargs)
        self.assertNotIn("secret", str(result))
        return result

    async def test_instance_and_image_views(self):
        self.nova.servers.return_value = iter([self.server, self.server])
        result = await self.call("instance_list", limit=1)
        self.assertTrue(result["truncated"])
        self.assertEqual(result["items"][0]["id"], VM)
        self.nova.servers.assert_called_once_with(details=True, all_projects=False)
        detail = await self.call("instance_detail", instance_id=VM)
        self.assertEqual(detail["addresses"][0]["ip"], "10.0.0.4")
        self.assertEqual(detail["flavor_name"], "tiny")
        self.assertIsNone(detail["flavor_id"])
        self.assertEqual(detail["image_id"], IMAGE)
        self.assertEqual((await self.call("image_detail", image_id=IMAGE))["min_disk"], 8)
        self.conn.image.images.return_value = [self.image]
        self.nova.flavors.return_value = [self.nova.get_flavor.return_value]
        self.assertEqual((await self.call("image_list"))["items"][0]["id"], IMAGE)
        self.assertEqual((await self.call("flavor_list"))["items"][0]["id"], "42")

    async def test_project_scope_before_any_action(self):
        with self.assertRaises(ToolError):
            await self.call("instance_start", instance_id="demo")
        self.nova.get_server.assert_not_called()
        self.server.project_id = "another"
        self.nova.servers.return_value = [self.server]
        with self.assertRaises(ToolError):
            await self.call("instance_list")
        with self.assertRaises(ToolError):
            await self.call("instance_delete", instance_id=VM, confirm_name="demo")
        self.nova.delete_server.assert_not_called()

    async def test_plan_and_create(self):
        plan = await self.call("instance_create_plan", **PLAN)
        self.assertTrue(plan["ready"])
        self.assertEqual(plan["quota"]["vcpus"]["limit"], -1)
        self.nova.get_keypair.assert_not_called()
        self.nova.create_server.assert_not_called()
        self.nova.create_server.return_value = Server.existing(id=VM, adminPass="secret")
        created = await self.call("instance_create", name="demo", key_name="login", **PLAN)
        self.assertEqual(created["instance_id"], VM)
        self.nova.get_keypair.assert_called_once_with("login")
        self.nova.create_server.assert_called_once_with(
            name="demo", image_id=IMAGE, flavor_id="42", networks=[{"uuid": NET}], key_name="login"
        )

    async def test_plan_respects_keypair_policy(self):
        reader = build_server(
            lambda: self.conn,
            {"compute", "network", "image"},
            allowed_tools={"instance_create_plan"},
        )
        with self.assertRaisesRegex(ToolError, "Keypair lookup is disabled"):
            await reader.call_tool("instance_create_plan", {**PLAN, "key_name": "login"})
        self.nova.get_keypair.assert_not_called()

    async def test_blocked_plan_prevents_writes(self):
        self.limits["totalInstancesUsed"] = 1
        self.image.min_ram = 2048
        self.image.virtual_size = 9 * 2**30
        self.conn.network.get_network.return_value.status = "DOWN"
        plan = await self.call("instance_create_plan", **PLAN)
        self.assertFalse(plan["ready"])
        self.assertCountEqual(
            plan["blockers"],
            [
                "instances_quota_exceeded",
                "insufficient_ram",
                "insufficient_disk",
                "network_not_active",
            ],
        )
        with self.assertRaises(ToolError):
            await self.call("instance_create", name="demo", **PLAN)
        self.conn.network.get_network.return_value.is_shared = False
        with self.assertRaises(ToolError):
            await self.call("instance_create", name="demo", **PLAN)
        self.nova.create_server.assert_not_called()

    async def test_keypair_validation_import_and_delete(self):
        for value in (
            "-----BEGIN PRIVATE KEY-----",
            "ssh-ed25519 invalid",
            PUBLIC_KEY + "\n" + PUBLIC_KEY,
        ):
            with self.assertRaises(ToolError):
                await self.call("keypair_import", name="login", public_key=value)
        self.nova.create_keypair.assert_not_called()
        key = Keypair.existing(
            name="login", fingerprint="hash", public_key="secret", private_key="secret"
        )
        self.nova.create_keypair.return_value = key
        self.nova.keypairs.return_value = [key]
        imported = await self.call(
            "keypair_import", name="login", public_key=PUBLIC_KEY + " comment"
        )
        self.nova.create_keypair.assert_called_once_with(name="login", public_key=PUBLIC_KEY)
        self.assertEqual((await self.call("keypair_list"))["items"], [imported])
        for invalid in ("../other", ".", "a?user_id=b", "%2F"):
            with self.assertRaises(ToolError):
                await self.call("keypair_delete", name=invalid, confirm_name=invalid)
        self.nova.delete_keypair.assert_not_called()
        await self.call("keypair_delete", name="login", confirm_name="login")
        self.nova.delete_keypair.assert_called_once_with("login", ignore_missing=False)

    async def test_lifecycle_and_snapshot(self):
        for tool, method, params, args in (
            ("start", "start_server", {}, ()),
            ("stop", "stop_server", {}, ()),
            ("reboot", "reboot_server", {}, ("SOFT",)),
            ("resize", "resize_server", {"flavor_id": "large.2"}, ("large.2",)),
            ("resize_confirm", "confirm_server_resize", {}, ()),
            ("resize_revert", "revert_server_resize", {}, ()),
        ):
            await self.call("instance_" + tool, instance_id=VM, **params)
            getattr(self.nova, method).assert_called_once_with(self.server, *args)
        self.nova.update_server.return_value = Server.existing(id=VM, name="new")
        result = await self.call("instance_rename", instance_id=VM, name="new")
        self.assertEqual(result["name"], "new")
        self.nova.update_server.assert_called_once_with(self.server, name="new")
        with patch.object(Server, "create_image", return_value=IMAGE) as create:
            snapshot = await self.call("instance_snapshot_create", instance_id=VM, name="snap")
            self.assertEqual(snapshot["image_id"], IMAGE)
            create.assert_called_once_with(self.nova, "snap")
        with self.assertRaises(ToolError):
            await self.call("instance_delete", instance_id=VM, confirm_name="Demo")
        self.nova.delete_server.assert_not_called()
        await self.call("instance_delete", instance_id=VM, confirm_name="demo")
        self.nova.delete_server.assert_called_once_with(self.server, ignore_missing=False)

    async def test_diagnose_project_resources_only(self):
        self.server.status = "ERROR"
        self.server.fault = {"code": 500, "message": "secret"}
        self.conn.network.ports.return_value = [
            Port.existing(project_id="project", device_id=VM, status="DOWN", security_groups=["sg"])
        ]
        volume = Volume.existing(
            id=VOL, project_id="project", status="in-use", metadata={"key": "secret"}
        )
        self.conn.block_storage.volumes.return_value = [volume]
        result = await self.call("instance_diagnose", instance_id=VM)
        self.assertEqual(result["issues"], ["instance_error", "inactive_port"])
        self.assertEqual(result["ports"]["items"][0]["security_group_ids"], ["sg"])
        self.assertEqual(result["instance"]["security_groups"], ["default"])
        self.assertEqual(result["volumes"]["items"][0]["id"], VOL)
        self.conn.network.ports.assert_called_once_with(project_id="project", device_id=VM)
        self.conn.block_storage.volumes.assert_called_once_with()
        volume.project_id = "another"
        result = await self.call("instance_diagnose", instance_id=VM)
        self.assertIn("volume_not_visible", result["issues"])
        self.assertFalse(result["volumes"]["items"])

    async def test_wait_checks_each_poll(self):
        foreign = Server.existing(id=VM, status="SHUTOFF", tenant_id="another")
        self.nova.get_server.side_effect = [self.server, foreign]
        with (
            patch("openstack_mcp.compute.time.sleep"),
            self.assertRaisesRegex(ToolError, "project"),
        ):
            await self.call("operation_wait", instance_id=VM, target_status="SHUTOFF")

    async def test_wait_is_bounded(self):
        with self.assertRaises(ToolError):
            await self.call(
                "operation_wait", instance_id=VM, target_status="ACTIVE", timeout_seconds=121
            )
        self.nova.get_server.assert_not_called()
        with patch("openstack_mcp.compute.time") as clock:
            clock.monotonic.side_effect = [0, 0, 1]
            result = await self.call(
                "operation_wait", instance_id=VM, target_status="SHUTOFF", timeout_seconds=1
            )
            self.assertTrue(result["timed_out"])
            clock.sleep.assert_called_once_with(1)
            self.nova.get_server.assert_called_once_with(VM)
        self.nova.get_server.side_effect = NotFoundException()
        result = await self.call("operation_wait", instance_id=VM, target_status="DELETED")
        self.assertTrue(result["reached"])
