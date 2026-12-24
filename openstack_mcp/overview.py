"""Summaries based on the authenticated catalog and live project quotas."""

from openstack.exceptions import SDKException

from .common import UserError


def _usage(limit, used, reserved=0):
    available = None
    if limit is not None and limit >= 0 and used is not None and reserved is not None:
        available = max(0, limit - used - reserved)
    return {"limit": limit, "used": used, "reserved": reserved, "available": available}


def compute_usage(conn, project):
    limits = conn.compute.get_limits().absolute
    return {
        "instances": _usage(limits.instances, limits.instances_used),
        "vcpus": _usage(limits.total_cores, limits.total_cores_used),
        "ram_mib": _usage(limits.total_ram, limits.total_ram_used),
    }


def _storage(conn, project):
    limits = conn.block_storage.get_limits().absolute
    return {
        "volumes": _usage(limits.max_total_volumes, limits.total_volumes_used),
        "volume_gib": _usage(limits.max_total_volume_gigabytes, limits.total_gigabytes_used),
        "snapshots": _usage(limits.max_total_snapshots, limits.total_snapshots_used),
        "backups": _usage(limits.max_total_backups, limits.total_backups_used),
        "backup_gib": _usage(limits.max_total_backup_gigabytes, limits.total_backup_gigabytes_used),
    }


def _network(conn, project):
    quota = conn.network.get_quota(project, details=True)
    output = {}
    for key in (
        "networks",
        "subnets",
        "ports",
        "routers",
        "floating_ips",
        "security_groups",
        "security_group_rules",
    ):
        value = getattr(quota, key, None)
        if isinstance(value, dict):
            output[key] = _usage(value.get("limit"), value.get("used"), value.get("reserved", 0))
    if not output:
        raise UserError("Detailed network quotas are unavailable.")
    return output


def register(tools):
    @tools.read()
    def cloud_overview() -> dict:
        """Summarize this project, catalog services and resource usage. Missing quota data is explicit."""
        result = {"project_id": tools.project_id, "services": sorted(tools.services), "quotas": {}}
        for service, fetch in (
            ("compute", compute_usage),
            ("network", _network),
            ("block-storage", _storage),
        ):
            if service in tools.services:
                try:
                    result["quotas"][service] = fetch(tools.conn, tools.project_id)
                except (SDKException, UserError):
                    result["quotas"][service] = {"unavailable": True}
        return result

    @tools.read()
    def identity_get() -> dict:
        """Show the current Keystone identity, project and assigned role names without credentials."""
        session = tools.conn.session
        access = session.auth.get_access(session)
        return {
            "project_id": tools.project_id,
            "project_name": access.project_name,
            "user_id": access.user_id,
            "roles": sorted(access.role_names or []),
        }

    @tools.read("compute")
    def quota_check(vcpus: int, ram_mib: int, count: int = 1) -> dict:
        """Estimate how many VMs fit Nova quotas. Does not check placement, storage or networking."""
        if min(vcpus, ram_mib, count) <= 0:
            raise UserError("vCPUs, RAM and count must be positive.")
        usage = compute_usage(tools.conn, tools.project_id)
        capacities = {}
        for key, cost in (("instances", 1), ("vcpus", vcpus), ("ram_mib", ram_mib)):
            item = usage[key]
            if item["limit"] == -1:
                continue
            if item["available"] is None:
                raise UserError("Incomplete Nova quota information.")
            capacities[key] = item["available"] // cost
        maximum = min(capacities.values(), default=None)
        return {
            "fits_quota": maximum is None or count <= maximum,
            "max_instances": maximum,
            "unlimited": maximum is None,
            "by_resource": capacities,
            "quotas": usage,
        }
