"""Project instances, Nova keypairs and flavors, and visible Glance images."""

import re
import time
from typing import Literal

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, load_ssh_public_key
from openstack.exceptions import NotFoundException

from .common import UserError, confirm, fields, owned, rows, uid
from .common import name as valid_name
from .network import visible_ports
from .overview import compute_usage
from .storage import scoped_items


def _identifier(value: str) -> str:
    # Nova flavor IDs and key names can be non-UUID URL path segments.
    if value in (".", "..") or not re.fullmatch(r"[A-Za-z0-9_. -]{1,255}", value):
        raise UserError("Invalid flavor ID or keypair name.")
    return valid_name(value)


def _image(image):
    return fields(
        image,
        "id",
        "name",
        "status",
        "visibility",
        "disk_format",
        "size",
        "virtual_size",
        "min_disk",
        "min_ram",
        "created_at",
    )


def _flavor(flavor):
    return fields(flavor, "id", "name", "vcpus", "ram", "disk", "ephemeral", "is_disabled")


def _key(key):
    return fields(key, "name", "type", "fingerprint")


def _instance(server, hide_placement):
    result = fields(server, "id", "name", "status", "availability_zone", "created_at")
    if hide_placement:
        result["availability_zone"] = None
    return result


def _detail(server, hide_placement):
    flavor = server.flavor or {}
    return {
        **_instance(server, hide_placement),
        **fields(server, "updated_at", "task_state", "power_state", "is_locked", "key_name"),
        "image_id": (server.image or {}).get("id"),
        # Newer Nova responses replace the flavor ID with original_name.
        "flavor_id": None if flavor.get("original_name") else flavor.get("id"),
        "flavor_name": flavor.get("original_name") or flavor.get("name"),
        "addresses": [
            {"network": network, "ip": ip.get("addr"), "type": ip.get("OS-EXT-IPS:type")}
            for network, addresses in (server.addresses or {}).items()
            for ip in addresses
        ],
        "security_groups": [g.get("name") for g in server.security_groups or []],
        "volume_ids": [v.get("id") for v in server.attached_volumes or []],
    }


def register(tools):
    def server_for(instance_id):
        return owned(tools.conn.compute.get_server(uid(instance_id)), tools.project_id)

    @tools.read("compute")
    def instance_list(limit: int = 50) -> dict:
        """List instances in the authenticated project."""
        servers = tools.conn.compute.servers(details=True, all_projects=False)
        return rows(
            servers, limit, lambda s: _instance(owned(s, tools.project_id), tools.hide_placement)
        )

    @tools.read("compute")
    def instance_detail(instance_id: str) -> dict:
        """Show a project instance by UUID, including addresses, groups and volume IDs."""
        return _detail(server_for(instance_id), tools.hide_placement)

    @tools.read("compute")
    def flavor_list(limit: int = 50) -> dict:
        """List visible Nova flavors with RAM in MiB and disks in GiB."""
        return rows(tools.conn.compute.flavors(), limit, _flavor)

    @tools.read("image")
    def image_list(limit: int = 50) -> dict:
        """List Glance images visible to the caller across visibility levels."""
        return rows(tools.conn.image.images(), limit, _image)

    @tools.read("image")
    def image_detail(image_id: str) -> dict:
        """Show a visible Glance image by UUID, including boot requirements."""
        image = tools.conn.image.get_image(uid(image_id))
        return {**_image(image), **fields(image, "architecture", "os_distro", "os_version")}

    def private_image(image_id):
        image = tools.conn.image.get_image(uid(image_id))
        if image.owner != tools.project_id or image.visibility != "private" or image.is_protected:
            raise UserError("Select an unprotected private image owned by this project.")
        return image

    @tools.write("image")
    def image_rename(image_id: str, name: str) -> dict:
        """Rename a private Glance image owned by this project."""
        image = private_image(image_id)
        return _image(tools.conn.image.update_image(image, name=valid_name(name)))

    @tools.delete("image")
    def image_delete(image_id: str, confirm_name: str) -> dict:
        """Delete a private image after checking its current name. Future rebuilds may fail."""
        image = private_image(image_id)
        confirm(image.name, confirm_name)
        tools.conn.image.delete_image(image, ignore_missing=False)
        return {"image_id": image.id, "deletion_requested": True}

    @tools.read("compute")
    def keypair_list(limit: int = 50) -> dict:
        """List the authenticated Nova user's keypair names, types and fingerprints."""
        return rows(tools.conn.compute.keypairs(), limit, _key)

    @tools.write("compute")
    def keypair_import(name: str, public_key: str) -> dict:
        """Import one OpenSSH public key for the authenticated user. Never supply private keys."""
        if len(public_key) > 16384 or len(public_key.splitlines()) != 1:
            raise UserError("Expected one OpenSSH public key.")
        try:
            key = load_ssh_public_key(public_key.encode())
        except (ValueError, UnsupportedAlgorithm):
            raise UserError("Invalid or unsupported OpenSSH public key.") from None
        canonical = key.public_bytes(Encoding.OpenSSH, PublicFormat.OpenSSH).decode()
        return _key(tools.conn.compute.create_keypair(name=_identifier(name), public_key=canonical))

    @tools.delete("compute")
    def keypair_delete(name: str, confirm_name: str) -> dict:
        """Delete the current user's Nova keypair by exact name and matching confirmation."""
        confirm(_identifier(name), confirm_name)
        tools.conn.compute.delete_keypair(name, ignore_missing=False)
        return {"name": name, "deleted": True}

    @tools.read("compute", "image", "network")
    def instance_create_plan(
        image_id: str, flavor_id: str, network_id: str, key_name: str | None = None
    ) -> dict:
        """Check image, flavor, network, optional user keypair and Nova quota without reserving capacity."""
        image_id, flavor_id, network_id = uid(image_id), _identifier(flavor_id), uid(network_id)
        if key_name is not None:
            if tools.allowed_tools is not None and "keypair_list" not in tools.allowed_tools:
                raise UserError("Keypair lookup is disabled.")
            key_name = _identifier(key_name)
        conn = tools.conn
        image = conn.image.get_image(image_id)
        flavor = conn.compute.get_flavor(flavor_id)
        network = conn.network.get_network(network_id)
        if not network.is_shared:
            owned(network, tools.project_id)
        if key_name is not None:
            conn.compute.get_keypair(key_name)
        blockers = []
        if image.status != "active":
            blockers.append("image_not_active")
        if flavor.is_disabled:
            blockers.append("flavor_disabled")
        if flavor.ram < (image.min_ram or 0):
            blockers.append("insufficient_ram")
        if flavor.disk and (
            flavor.disk < (image.min_disk or 0) or flavor.disk * 2**30 < (image.virtual_size or 0)
        ):
            blockers.append("insufficient_disk")
        if network.status != "ACTIVE" or network.is_admin_state_up is False:
            blockers.append("network_not_active")
        quota = compute_usage(conn, tools.project_id)
        for resource, requested in (
            ("instances", 1),
            ("vcpus", flavor.vcpus),
            ("ram_mib", flavor.ram),
        ):
            item = quota[resource]
            item["requested"] = requested
            if item["limit"] == -1:
                continue
            if item["available"] is None:
                blockers.append(f"{resource}_quota_unknown")
            elif item["available"] < requested:
                blockers.append(f"{resource}_quota_exceeded")
        return {
            "ready": not blockers,
            "blockers": blockers,
            "quota": quota,
            "image": _image(image),
            "flavor": _flavor(flavor),
            "network": fields(network, "id", "name", "status", "is_shared"),
            "key_name": key_name,
        }

    @tools.write("compute", "image", "network")
    def instance_create(
        name: str, image_id: str, flavor_id: str, network_id: str, key_name: str | None = None
    ) -> dict:
        """Recheck the plan and request one image-backed VM using default security groups."""
        name = valid_name(name)
        plan = instance_create_plan(image_id, flavor_id, network_id, key_name)
        if not plan["ready"]:
            raise UserError("Cannot create instance. Check instance_create_plan for blockers.")
        attrs = {
            "name": name,
            "image_id": image_id,
            "flavor_id": flavor_id,
            "networks": [{"uuid": network_id}],
        }
        if key_name is not None:
            attrs["key_name"] = key_name
        server = tools.conn.compute.create_server(**attrs)
        return {"instance_id": server.id, "accepted": True}

    @tools.write("compute")
    def instance_start(instance_id: str) -> dict:
        """Request startup of a stopped instance."""
        tools.conn.compute.start_server(server_for(instance_id))
        return {"instance_id": instance_id, "accepted": True}

    @tools.write("compute")
    def instance_stop(instance_id: str) -> dict:
        """Request shutdown of a project instance. This interrupts service."""
        tools.conn.compute.stop_server(server_for(instance_id))
        return {"instance_id": instance_id, "accepted": True}

    @tools.write("compute")
    def instance_reboot(instance_id: str, reboot_type: Literal["SOFT", "HARD"] = "SOFT") -> dict:
        """Request a reboot. HARD forces a reset and can lose unsaved data."""
        tools.conn.compute.reboot_server(server_for(instance_id), reboot_type)
        return {"instance_id": instance_id, "accepted": True}

    @tools.write("compute")
    def instance_rename(instance_id: str, name: str) -> dict:
        """Change a project instance's display name."""
        return _instance(
            tools.conn.compute.update_server(server_for(instance_id), name=valid_name(name)),
            tools.hide_placement,
        )

    @tools.write("compute")
    def instance_resize(instance_id: str, flavor_id: str) -> dict:
        """Request a disruptive flavor change. Check for VERIFY_RESIZE before confirming or reverting."""
        tools.conn.compute.resize_server(server_for(instance_id), _identifier(flavor_id))
        return {"instance_id": instance_id, "accepted": True}

    @tools.write("compute")
    def instance_resize_confirm(instance_id: str) -> dict:
        """Finalize a pending Nova resize and release the old resources."""
        tools.conn.compute.confirm_server_resize(server_for(instance_id))
        return {"instance_id": instance_id, "accepted": True}

    @tools.write("compute")
    def instance_resize_revert(instance_id: str) -> dict:
        """Revert a pending Nova resize to the previous flavor."""
        tools.conn.compute.revert_server_resize(server_for(instance_id))
        return {"instance_id": instance_id, "accepted": True}

    @tools.delete("compute")
    def instance_delete(instance_id: str, confirm_name: str) -> dict:
        """Delete a project VM and any delete-on-termination disks. Confirm its exact current name."""
        server = server_for(instance_id)
        confirm(server.name, confirm_name)
        tools.conn.compute.delete_server(server, ignore_missing=False)
        return {"instance_id": instance_id, "accepted": True}

    @tools.write("compute")
    def instance_snapshot_create(instance_id: str, name: str) -> dict:
        """Request a Nova server image. Follow its image_id with image_detail."""
        server = server_for(instance_id)
        image_id = server.create_image(tools.conn.compute, valid_name(name))
        return {"instance_id": instance_id, "image_id": image_id, "accepted": True}

    @tools.read("compute", "network", "block-storage")
    def instance_diagnose(instance_id: str) -> dict:
        """Check Nova state, Neutron ports and security groups, and attached Cinder volumes."""
        server = server_for(instance_id)
        detail = _detail(server, tools.hide_placement)
        project = tools.project_id
        ports = tools.conn.network.ports(project_id=project, device_id=server.id)
        port_info = rows(
            visible_ports(ports, tools.hide_placement),
            50,
            lambda p: fields(
                owned(p, project),
                "id",
                "network_id",
                "status",
                "security_group_ids",
                "is_port_security_enabled",
            ),
        )
        attached = set(detail["volume_ids"])
        volumes = scoped_items(tools.conn.block_storage.volumes, project) if attached else ()
        volume_info = rows(
            (v for v in volumes if v.id in attached),
            50,
            lambda v: fields(v, "id", "status", "size"),
        )
        issues = []
        if server.status == "ERROR":
            issues.append("instance_error")
        if not port_info["items"]:
            issues.append("no_ports")
        if any(p["status"] != "ACTIVE" for p in port_info["items"]):
            issues.append("inactive_port")
        if not volume_info["truncated"] and len(volume_info["items"]) < len(attached):
            issues.append("volume_not_visible")
        if any(v["status"] != "in-use" for v in volume_info["items"]):
            issues.append("volume_not_in_use")
        code = server.fault.get("code") if isinstance(server.fault, dict) else None
        if tools.hide_placement and not (type(code) is int and 100 <= code <= 599):
            code = None
        return {
            "instance": detail,
            "ports": port_info,
            "volumes": volume_info,
            "issues": issues,
            "fault_code": code,
        }

    @tools.read("compute")
    def operation_wait(
        instance_id: str,
        target_status: Literal["ACTIVE", "SHUTOFF", "VERIFY_RESIZE", "DELETED"],
        timeout_seconds: int = 30,
    ) -> dict:
        """Poll for a Nova state for 1–120 seconds. Stop early on ERROR. DELETED means absent."""
        if not 1 <= timeout_seconds <= 120:
            raise UserError("timeout_seconds must be between 1 and 120.")
        deadline = time.monotonic() + timeout_seconds
        while True:
            try:
                status = server_for(instance_id).status
            except NotFoundException:
                if target_status != "DELETED":
                    raise
                status = "DELETED"
            remaining = deadline - time.monotonic()
            if status in (target_status, "ERROR") or remaining <= 0:
                break
            time.sleep(min(2, remaining))
            if time.monotonic() >= deadline:
                break
        return {
            "instance_id": instance_id,
            "status": status,
            "reached": status == target_status,
            "timed_out": status not in (target_status, "ERROR"),
        }
