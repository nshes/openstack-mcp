import json
import unittest
from unittest.mock import Mock

from mcp.server.fastmcp.exceptions import ToolError
from openstack.block_storage.v3.volume import Volume
from openstack.compute.v2.server import Server
from openstack.network.v2.floating_ip import FloatingIP
from openstack.network.v2.port import Port

from openstack_mcp.server import build_server

VM, VOL = (f"00000000-0000-4000-8000-{n:012}" for n in range(2))
SERVICES = {"compute", "network", "block-storage"}


class PlacementTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.conn = Mock(current_project_id="project")
        self.vm = Server.existing(
            id=VM,
            project_id="project",
            status="ERROR",
            availability_zone="hidden-zone",
            fault={"code": "hidden-fault"},
            attached_volumes=[{"id": VOL}],
        )
        self.conn.compute.servers.return_value = [self.vm]
        self.conn.compute.get_server.return_value = self.vm
        self.conn.block_storage.volumes.return_value = [
            Volume.existing(
                id=VOL,
                status="in-use",
                volume_type="hidden-backend",
                attachments=[{"server_id": VM, "device": "/dev/vda", "host_name": "hidden-host"}],
            ),
            Volume.existing(id="spare", status="available", volume_type="hidden-backend"),
        ]
        net = self.conn.network
        net.ports.return_value = [
            Port.existing(id="hidden-port", project_id="project", device_owner="network:dhcp"),
            Port.existing(
                id="nic", project_id="project", device_id=VM, device_owner="compute:hidden-zone"
            ),
        ]
        net.ips.return_value = [
            FloatingIP.existing(id="hidden-ip", project_id="project", port_id="hidden-port"),
            FloatingIP.existing(id="bound", project_id="project", port_id="nic"),
            FloatingIP.existing(id="free", project_id="project"),
        ]
        net.security_group_rules.return_value = []

    async def call(self, tool, **args):
        content, result = await self.server.call_tool(tool, args)
        self.assertEqual(json.loads(content[0].text), result)
        self.assertNotIn("hidden-", content[0].text, tool)
        return result

    async def test_hidden_placement_in_inventory_and_diagnostics(self):
        self.server = build_server(lambda: self.conn, SERVICES, hide_placement=True)
        instances = await self.call("instance_list")
        self.assertEqual(instances["items"][0]["id"], VM)
        detail = await self.call("instance_detail", instance_id=VM)
        self.assertEqual(detail["volume_ids"], [VOL])
        diagnosis = await self.call("instance_diagnose", instance_id=VM)
        self.assertIsNone(diagnosis["fault_code"])
        self.assertEqual([p["id"] for p in diagnosis["ports"]["items"]], ["nic"])
        self.vm.fault = {"code": 503, "message": "hidden-host"}
        diagnosis = await self.call("instance_diagnose", instance_id=VM)
        self.assertEqual(diagnosis["fault_code"], 503)

        ports = await self.call("port_list", limit=1)
        self.assertFalse(ports["truncated"])
        self.assertEqual(ports["items"][0]["device_owner"], "compute")
        network = await self.call("network_diagnose", instance_id=VM)
        self.assertEqual(network["ports"]["items"], ports["items"])
        self.assertEqual(network["floating_ips"]["items"][0]["id"], "bound")
        ips = await self.call("floating_ip_list", limit=2)
        self.assertFalse(ips["truncated"])
        self.assertEqual([ip["id"] for ip in ips["items"]], ["bound", "free"])

        volumes = await self.call("volume_list")
        volume = await self.call("volume_detail", volume_id=VOL)
        self.assertEqual(volumes["items"][0], volume)
        self.assertEqual(volume["attachments"], [{"server_id": VM, "device": "/dev/vda"}])
        unused = await self.call("unused_resources_list")
        self.assertEqual([v["id"] for v in unused["volumes"]["items"]], ["spare"])
        self.assertEqual([ip["id"] for ip in unused["floating_ips"]["items"]], ["free"])

    async def test_foreign_compute_port_fails_ownership_checks(self):
        self.conn.network.ports.return_value = [
            Port.existing(id="foreign", project_id="other", device_owner="compute:zone")
        ]
        for enabled in (False, True):
            server = build_server(lambda: self.conn, SERVICES, hide_placement=enabled)
            with self.assertRaises(ToolError):
                await server.call_tool("instance_diagnose", {"instance_id": VM})

    async def test_service_port_is_not_an_association_target(self):
        net = self.conn.network
        net.get_ip.return_value = FloatingIP.existing(id=VOL, project_id="project")
        net.get_port.return_value = Port.existing(
            id=VM, project_id="project", device_owner="network:dhcp"
        )
        server = build_server(lambda: self.conn, SERVICES, allow_write=True, hide_placement=True)
        with self.assertRaises(ToolError):
            await server.call_tool("floating_ip_associate", {"floating_ip_id": VOL, "port_id": VM})
        net.update_ip.assert_not_called()

    async def test_default_preserves_placement(self):
        server = build_server(lambda: self.conn, SERVICES)
        _, vm = await server.call_tool("instance_diagnose", {"instance_id": VM})
        self.assertEqual(vm["instance"]["availability_zone"], "hidden-zone")
        self.assertEqual(vm["fault_code"], "hidden-fault")
        _, ports = await server.call_tool("port_list", {})
        self.assertEqual(ports["items"][0]["id"], "hidden-port")
        self.assertEqual(ports["items"][1]["device_owner"], "compute:hidden-zone")
        _, ips = await server.call_tool("floating_ip_list", {})
        self.assertEqual(ips["items"][0]["port_id"], "hidden-port")
        _, volume = await server.call_tool("volume_detail", {"volume_id": VOL})
        self.assertEqual(volume["volume_type"], "hidden-backend")
