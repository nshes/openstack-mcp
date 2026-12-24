import unittest
from unittest.mock import Mock
from uuid import uuid4

from mcp.server.fastmcp.exceptions import ToolError
from openstack.compute.v2.server import Server
from openstack.network.v2._proxy import Proxy
from openstack.network.v2.floating_ip import FloatingIP
from openstack.network.v2.network import Network
from openstack.network.v2.port import Port
from openstack.network.v2.router import Router
from openstack.network.v2.security_group import SecurityGroup
from openstack.network.v2.security_group_rule import SecurityGroupRule
from openstack.network.v2.subnet import Subnet

from openstack_mcp.server import build_server

PROJECT, NET, SUBNET, ROUTER, PORT, IP, VM, GROUP = (str(uuid4()) for _ in range(8))


class NetworkTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.net = Mock(spec=Proxy)
        self.conn = Mock(current_project_id=PROJECT, network=self.net)
        self.server = build_server(
            lambda: self.conn, {"network", "compute"}, allow_write=True, allow_delete=True
        )

    async def call(self, tool, **args):
        _, data = await self.server.call_tool(tool, args)
        return data

    async def test_network_inventory_includes_external_and_shared_once_without_owner_data(self):
        self.net.networks.return_value = [
            Network.existing(id=NET, project_id=PROJECT, provider_physical_network="secret"),
            Network.existing(id="hidden", project_id="other"),
            Network.existing(id="shared", project_id="other", is_shared=True),
            Network.existing(id="external", project_id="other", is_router_external=True),
        ]
        result = await self.call("network_list")
        self.assertEqual([n["id"] for n in result["items"]], [NET, "shared", "external"])
        self.assertNotIn("secret", str(result))
        self.assertNotIn("project_id", result["items"][1])
        self.net.networks.assert_any_call(project_id=PROJECT)

    async def test_network_changes_require_project_and_exact_confirmation(self):
        self.net.get_network.return_value = Network.existing(
            id=NET, project_id="other", is_shared=True
        )
        with self.assertRaises(ToolError):
            await self.call("network_delete", network_id=NET, confirm_id=NET)
        with self.assertRaises(ToolError):
            await self.call("port_create", network_id=NET, name="private")
        self.net.create_port.assert_not_called()
        self.net.get_network.return_value = Network.existing(id=NET, project_id=PROJECT)
        with self.assertRaises(ToolError):
            await self.call("network_delete", network_id=NET, confirm_id=PROJECT)
        self.net.delete_network.assert_not_called()
        await self.call("network_delete", network_id=NET, confirm_id=NET)
        self.net.delete_network.assert_called_once_with(NET, ignore_missing=False)

    async def test_subnet_cidr_and_router_interface_ownership(self):
        self.net.get_network.return_value = Network.existing(id=NET, project_id=PROJECT)
        self.net.create_subnet.return_value = Subnet.existing(id=SUBNET, project_id=PROJECT)
        with self.assertRaises(ToolError):
            await self.call("subnet_create", name="lan", network_id=NET, cidr="10.0.0.1/24")
        await self.call("subnet_create", name="lan", network_id=NET, cidr="10.0.0.0/24")
        self.net.create_subnet.assert_called_once_with(
            network_id=NET, name="lan", ip_version=4, cidr="10.0.0.0/24"
        )
        self.net.get_router.return_value = Router.existing(id=ROUTER, project_id=PROJECT)
        self.net.get_subnet.return_value = Subnet.existing(id=SUBNET, project_id="other")
        with self.assertRaises(ToolError):
            await self.call("router_add_interface", router_id=ROUTER, subnet_id=SUBNET)
        self.net.get_subnet.return_value = self.net.create_subnet.return_value
        await self.call("router_add_interface", router_id=ROUTER, subnet_id=SUBNET)
        self.net.add_interface_to_router.assert_called_once_with(ROUTER, subnet=SUBNET)

    async def test_floating_ip_does_not_steal_a_port_or_release_a_bound_address(self):
        self.net.get_ip.return_value = FloatingIP.existing(id=IP, project_id=PROJECT, port_id=PORT)
        self.net.get_port.return_value = Port.existing(id=PORT, project_id=PROJECT, device_id=VM)
        with self.assertRaises(ToolError):
            await self.call("port_delete", port_id=PORT, confirm_id=PORT)
        with self.assertRaises(ToolError):
            await self.call("floating_ip_release", floating_ip_id=IP, confirm_id=IP)
        with self.assertRaises(ToolError):
            await self.call("floating_ip_associate", floating_ip_id=IP, port_id=PORT)
        self.net.delete_ip.assert_not_called()
        self.net.delete_port.assert_not_called()
        self.net.update_ip.assert_not_called()
        self.net.get_ip.return_value = FloatingIP.existing(id=IP, project_id=PROJECT)
        self.net.get_port.return_value = Port.existing(id=PORT, project_id="other")
        with self.assertRaises(ToolError):
            await self.call("floating_ip_associate", floating_ip_id=IP, port_id=PORT)
        self.net.get_port.return_value = Port.existing(id=PORT, project_id=PROJECT)
        self.net.update_ip.return_value = FloatingIP.existing(id=IP, port_id=PORT)
        await self.call("floating_ip_associate", floating_ip_id=IP, port_id=PORT)
        self.net.update_ip.assert_called_once_with(IP, port_id=PORT)

    async def test_security_rule_limits_and_sdk_field_names(self):
        args = {
            "security_group_id": GROUP,
            "direction": "ingress",
            "protocol": "tcp",
            "remote_cidr": "192.0.2.0/24",
        }
        for ports in ({}, {"port_min": 0}, {"port_min": 65536}, {"port_min": 22, "port_max": 21}):
            with self.assertRaises(ToolError):
                await self.call("security_group_rule_create", **args, **ports)
        self.net.get_security_group.return_value = SecurityGroup.existing(
            id=GROUP, project_id=PROJECT
        )
        self.net.create_security_group_rule.side_effect = SecurityGroupRule.existing
        result = await self.call("security_group_rule_create", **args, port_min=443)
        self.assertEqual(result["port_range_max"], 443)
        self.net.create_security_group_rule.assert_called_once_with(
            security_group_id=GROUP,
            direction="ingress",
            protocol="tcp",
            ether_type="IPv4",
            remote_ip_prefix="192.0.2.0/24",
            port_range_min=443,
            port_range_max=443,
        )

    async def test_diagnosis_correlates_server_ports_ips_and_rules_without_raw_fields(self):
        self.conn.compute.get_server.return_value = Server.existing(
            id=VM, project_id=PROJECT, status="ACTIVE"
        )
        self.net.ports.return_value = [
            Port.existing(
                id=PORT,
                project_id=PROJECT,
                device_id=VM,
                status="DOWN",
                security_group_ids=[GROUP],
                fixed_ips=[{"ip_address": "10.0.0.4", "extra": "secret"}],
            ),
            Port.existing(id="secret", project_id="other"),
        ]
        self.net.ips.return_value = [
            FloatingIP.existing(id=IP, project_id=PROJECT, port_id=PORT),
            FloatingIP.existing(id="secret", project_id=PROJECT),
        ]
        self.net.security_group_rules.return_value = [
            SecurityGroupRule.existing(project_id=PROJECT, security_group_id=GROUP),
            SecurityGroupRule.existing(project_id=PROJECT, security_group_id="secret"),
        ]
        result = await self.call("network_diagnose", instance_id=VM)
        self.net.ports.assert_called_once_with(project_id=PROJECT, device_id=VM)
        self.assertEqual(result["floating_ips"]["items"][0]["id"], IP)
        self.assertEqual(result["security_group_rules"]["items"][0]["security_group_id"], GROUP)
        self.assertIn(PORT, result["findings"][0])
        self.assertNotIn("secret", str(result))
