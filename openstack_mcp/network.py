"""Project-scoped Neutron inventory, diagnostics and changes."""

from ipaddress import ip_network
from typing import Literal

from .common import UserError, confirm, fields, owned, rows, uid
from .common import name as valid_name


def _network(item):
    return fields(item, "id", "name", "status", "is_shared", "is_router_external", "subnet_ids")


def _subnet(item):
    return fields(item, "id", "name", "network_id", "cidr", "gateway_ip", "is_dhcp_enabled")


def _tenant_owner(port):
    owner = port.device_owner or ""
    if owner == "compute" or owner.startswith("compute:"):
        return "compute"
    if owner in (
        "network:router_interface",
        "network:router_interface_distributed",
        "network:ha_router_replicated_interface",
    ):
        return "network:router_interface"
    if not owner and not port.device_id:
        return ""
    return None


def visible_ports(ports, hide_placement):
    # Filter before pagination and before diagnostics interpolate port IDs into findings.
    if not hide_placement:
        return ports
    return (port for port in ports if _tenant_owner(port) is not None)


def _port(item, hide_placement):
    result = fields(
        item,
        "id",
        "name",
        "network_id",
        "status",
        "is_admin_state_up",
        "device_id",
        "device_owner",
        "mac_address",
        "security_group_ids",
    )
    if hide_placement:
        result["device_owner"] = _tenant_owner(item)
    result["fixed_ips"] = [
        {"ip_address": ip.get("ip_address"), "subnet_id": ip.get("subnet_id")}
        for ip in item.fixed_ips or []
    ]
    return result


def _router(item):
    result = fields(item, "id", "name", "status", "is_admin_state_up")
    result["external_network_id"] = (item.external_gateway_info or {}).get("network_id")
    return result


def floating_ip_view(item):
    return fields(
        item,
        "id",
        "floating_ip_address",
        "floating_network_id",
        "port_id",
        "fixed_ip_address",
        "router_id",
        "status",
    )


def _group(item):
    return fields(item, "id", "name", "stateful")


def _rule(item):
    return fields(
        item,
        "id",
        "security_group_id",
        "direction",
        "ether_type",
        "protocol",
        "remote_ip_prefix",
        "remote_group_id",
        "remote_address_group_id",
        "port_range_min",
        "port_range_max",
    )


def _cidr(value):
    try:
        return ip_network(value)
    except ValueError:
        raise UserError("Use a valid CIDR with no host bits set.") from None


def register(tools):
    def port_view(item):
        return _port(item, tools.hide_placement)

    def project_items(fetch, **query):
        project = tools.project_id
        return (item for item in fetch(project_id=project, **query) if item.project_id == project)

    def project_ports(**query):
        ports = project_items(tools.conn.network.ports, **query)
        return visible_ports(ports, tools.hide_placement)

    def get(fetch, resource_id):
        return owned(fetch(uid(resource_id)), tools.project_id)

    def remove(item, confirm_id, delete):
        confirm(item.id, confirm_id)
        delete(item.id, ignore_missing=False)
        return {"deleted": item.id}

    def external_id(network_id):
        network = tools.conn.network.get_network(uid(network_id))
        if not network.is_router_external:
            raise UserError("An external network is required.")
        return network.id

    @tools.read("network")
    def network_list(limit: int = 50) -> dict:
        """List project networks and accessible shared and external networks."""

        def visible():
            seen = set()
            for query in (
                {"project_id": tools.project_id},
                {"is_shared": True},
                {"is_router_external": True},
            ):
                for item in tools.conn.network.networks(**query):
                    if item.id in seen:
                        continue
                    if (
                        item.project_id == tools.project_id
                        or item.is_shared
                        or item.is_router_external
                    ):
                        seen.add(item.id)
                        yield item

        return rows(visible(), limit, _network)

    @tools.write("network")
    def network_create(name: str) -> dict:
        """Create a private project network."""
        return _network(tools.conn.network.create_network(name=valid_name(name)))

    @tools.delete("network")
    def network_delete(network_id: str, confirm_id: str) -> dict:
        """Delete a project network. Repeat network_id as confirm_id."""
        net = tools.conn.network
        return remove(get(net.get_network, network_id), confirm_id, net.delete_network)

    @tools.read("network")
    def subnet_list(network_id: str | None = None, limit: int = 50) -> dict:
        """List project subnets, optionally for one network."""
        query = {} if network_id is None else {"network_id": uid(network_id)}
        return rows(project_items(tools.conn.network.subnets, **query), limit, _subnet)

    @tools.write("network")
    def subnet_create(network_id: str, name: str, cidr: str) -> dict:
        """Create a subnet on a project network using Neutron gateway and DHCP defaults."""
        net = tools.conn.network
        prefix = _cidr(cidr)
        network = get(net.get_network, network_id)
        return _subnet(
            net.create_subnet(
                network_id=network.id,
                name=valid_name(name),
                cidr=str(prefix),
                ip_version=prefix.version,
            )
        )

    @tools.delete("network")
    def subnet_delete(subnet_id: str, confirm_id: str) -> dict:
        """Delete a subnet. Repeat subnet_id as confirm_id."""
        net = tools.conn.network
        return remove(get(net.get_subnet, subnet_id), confirm_id, net.delete_subnet)

    @tools.read("network")
    def port_list(instance_id: str | None = None, limit: int = 50) -> dict:
        """List project ports, optionally for one server."""
        query = {} if instance_id is None else {"device_id": uid(instance_id)}
        return rows(project_ports(**query), limit, port_view)

    @tools.write("network")
    def port_create(network_id: str, name: str) -> dict:
        """Reserve an unbound port on a project network with default security groups."""
        net = tools.conn.network
        network = get(net.get_network, network_id)
        return port_view(net.create_port(network_id=network.id, name=valid_name(name)))

    @tools.delete("network")
    def port_delete(port_id: str, confirm_id: str) -> dict:
        """Delete an unbound port. Repeat port_id as confirm_id."""
        net = tools.conn.network
        port = get(net.get_port, port_id)
        if port.device_id or port.device_owner:
            raise UserError("Cannot delete a port assigned to a device.")
        return remove(port, confirm_id, net.delete_port)

    @tools.read("network")
    def router_list(limit: int = 50) -> dict:
        """List project routers and external network IDs."""
        return rows(project_items(tools.conn.network.routers), limit, _router)

    @tools.write("network")
    def router_create(name: str, external_network_id: str | None = None) -> dict:
        """Create a project router, optionally with an external gateway."""
        attrs = {}
        if external_network_id is not None:
            attrs["external_gateway_info"] = {"network_id": external_id(external_network_id)}
        return _router(tools.conn.network.create_router(name=valid_name(name), **attrs))

    @tools.write("network")
    def router_add_interface(router_id: str, subnet_id: str) -> dict:
        """Connect a project subnet to a project router."""
        net = tools.conn.network
        router = get(net.get_router, router_id)
        subnet = get(net.get_subnet, subnet_id)
        net.add_interface_to_router(router.id, subnet=subnet.id)
        return {"router_id": router.id, "subnet_id": subnet.id, "connected": True}

    @tools.delete("network")
    def router_remove_interface(router_id: str, subnet_id: str, confirm_id: str) -> dict:
        """Disconnect a subnet from a router. Repeat subnet_id as confirm_id."""
        net = tools.conn.network
        router = get(net.get_router, router_id)
        subnet = get(net.get_subnet, subnet_id)
        confirm(subnet.id, confirm_id)
        net.remove_interface_from_router(router.id, subnet=subnet.id)
        return {"router_id": router.id, "subnet_id": subnet.id, "connected": False}

    @tools.delete("network")
    def router_delete(router_id: str, confirm_id: str) -> dict:
        """Delete a router. Repeat router_id as confirm_id."""
        net = tools.conn.network
        return remove(get(net.get_router, router_id), confirm_id, net.delete_router)

    @tools.read("network")
    def floating_ip_list(limit: int = 50) -> dict:
        """List project floating IPs and their port associations."""

        def visible():
            port_ids = None
            for ip in project_items(tools.conn.network.ips):
                if tools.hide_placement and ip.port_id:
                    if port_ids is None:
                        port_ids = {p.id for p in project_ports()}
                    if ip.port_id not in port_ids:
                        continue
                yield ip

        return rows(visible(), limit, floating_ip_view)

    @tools.write("network")
    def floating_ip_allocate(external_network_id: str) -> dict:
        """Allocate an unassociated floating IP from an external network."""
        return floating_ip_view(
            tools.conn.network.create_ip(
                floating_network_id=external_id(external_network_id),
            )
        )

    @tools.write("network")
    def floating_ip_associate(floating_ip_id: str, port_id: str) -> dict:
        """Associate an unused project floating IP with a project port."""
        net = tools.conn.network
        ip = get(net.get_ip, floating_ip_id)
        if ip.port_id:
            raise UserError("Disassociate this floating IP before reassigning it.")
        port = get(net.get_port, port_id)
        if tools.hide_placement and _tenant_owner(port) is None:
            raise UserError("Resource not found in the authenticated project.")
        return floating_ip_view(net.update_ip(ip.id, port_id=port.id))

    @tools.write("network")
    def floating_ip_disassociate(floating_ip_id: str) -> dict:
        """Remove the port association while retaining the floating IP."""
        net = tools.conn.network
        ip = get(net.get_ip, floating_ip_id)
        return floating_ip_view(net.update_ip(ip.id, port_id=None))

    @tools.delete("network")
    def floating_ip_release(floating_ip_id: str, confirm_id: str) -> dict:
        """Release an unassociated floating IP. Repeat floating_ip_id as confirm_id."""
        net = tools.conn.network
        ip = get(net.get_ip, floating_ip_id)
        if ip.port_id:
            raise UserError("Disassociate this floating IP before releasing it.")
        return remove(ip, confirm_id, net.delete_ip)

    @tools.read("network")
    def security_group_list(limit: int = 50) -> dict:
        """List project security groups. Use security_group_rule_list for rules."""
        return rows(project_items(tools.conn.network.security_groups), limit, _group)

    @tools.write("network")
    def security_group_create(name: str) -> dict:
        """Create a security group with the cloud's default rules."""
        return _group(tools.conn.network.create_security_group(name=valid_name(name)))

    @tools.delete("network")
    def security_group_delete(security_group_id: str, confirm_id: str) -> dict:
        """Delete a security group and its rules. Repeat security_group_id as confirm_id."""
        net = tools.conn.network
        return remove(
            get(net.get_security_group, security_group_id),
            confirm_id,
            net.delete_security_group,
        )

    @tools.read("network")
    def security_group_rule_list(security_group_id: str | None = None, limit: int = 50) -> dict:
        """List project security group rules, optionally for one security group."""
        query = {} if security_group_id is None else {"security_group_id": uid(security_group_id)}
        return rows(
            project_items(tools.conn.network.security_group_rules, **query),
            limit,
            _rule,
        )

    @tools.write("network")
    def security_group_rule_create(
        security_group_id: str,
        direction: Literal["ingress", "egress"],
        protocol: Literal["tcp", "udp", "icmp"],
        remote_cidr: str,
        port_min: int | None = None,
        port_max: int | None = None,
    ) -> dict:
        """Allow traffic for an explicit CIDR. TCP/UDP require port_min, plus optional port_max. ICMP takes no ports."""
        prefix = _cidr(remote_cidr)
        attrs = {}
        if protocol == "icmp":
            if port_min is not None or port_max is not None:
                raise UserError("ICMP does not take ports.")
            if prefix.version == 6:
                protocol = "ipv6-icmp"
        else:
            if port_max is None:
                port_max = port_min
            if port_min is None or not 1 <= port_min <= port_max <= 65535:
                raise UserError("Use a TCP or UDP port or ordered range from 1 to 65535.")
            attrs.update(port_range_min=port_min, port_range_max=port_max)
        net = tools.conn.network
        group = get(net.get_security_group, security_group_id)
        return _rule(
            net.create_security_group_rule(
                security_group_id=group.id,
                direction=direction,
                protocol=protocol,
                remote_ip_prefix=str(prefix),
                ether_type=f"IPv{prefix.version}",
                **attrs,
            )
        )

    @tools.delete("network")
    def security_group_rule_delete(rule_id: str, confirm_id: str) -> dict:
        """Delete a security group rule. Repeat rule_id as confirm_id."""
        net = tools.conn.network
        return remove(
            get(net.get_security_group_rule, rule_id),
            confirm_id,
            net.delete_security_group_rule,
        )

    @tools.read("compute", "network")
    def network_diagnose(instance_id: str, limit: int = 50) -> dict:
        """Inspect server ports, associated floating IPs and security rules. No active probes. Limit applies per section."""
        server = get(tools.conn.compute.get_server, instance_id)
        net = tools.conn.network
        ports = rows(project_ports(device_id=server.id), limit, port_view)
        findings = []
        if server.status != "ACTIVE":
            findings.append("The server is not ACTIVE.")
        if not ports["items"]:
            findings.append("No project ports were found for this server.")
        port_ids = set()
        group_ids = set()
        for port in ports["items"]:
            port_ids.add(port["id"])
            group_ids.update(port["security_group_ids"] or [])
            if port["is_admin_state_up"] is False:
                findings.append(f"Port {port['id']} is administratively down.")
            elif port["status"] != "ACTIVE":
                findings.append(f"Port {port['id']} is not ACTIVE.")
            if not port["fixed_ips"]:
                findings.append(f"Port {port['id']} has no fixed IP.")
        ips = (ip for ip in project_items(net.ips) if ip.port_id in port_ids)
        rules = (
            rule
            for rule in project_items(net.security_group_rules)
            if rule.security_group_id in group_ids
        )
        return {
            "server": fields(server, "id", "status"),
            "ports": ports,
            "floating_ips": rows(ips, limit, floating_ip_view),
            "security_group_rules": rows(rules, limit, _rule),
            "findings": findings,
        }
