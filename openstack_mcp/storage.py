"""Project-scoped Cinder and Swift operations."""

from base64 import b64decode, b64encode

from openstack.exceptions import NotFoundException, PreconditionFailedException
from openstack.object_store.v1.obj import Object

from .common import UserError, confirm, fields, owned, rows, uid
from .common import name as valid_name
from .network import floating_ip_view

_MAX_UPLOAD = 1024 * 1024


def _swift_segment(value):
    if value in (".", "..") or any(c in value for c in "/\\%?#:") or len(value.encode()) > 256:
        raise UserError("Use a single safe Swift path segment.")
    return valid_name(value)


def _object_path(container, object_name):
    _swift_segment(container)
    if len(object_name.encode()) > 1024:
        raise UserError("Object name exceeds 1024 bytes.")
    for part in object_name.split("/"):
        _swift_segment(part)
    return f"{container}/{object_name}"


def _upload_bytes(value):
    if len(value) > 4 * ((_MAX_UPLOAD + 2) // 3):
        raise UserError("Upload limit is 1 MiB.")
    try:
        data = b64decode(value, validate=True)
    except ValueError:
        raise UserError("Use standard Base64 without line breaks.") from None
    if len(data) > _MAX_UPLOAD or b64encode(data).decode("ascii") != value:
        raise UserError("Use canonical Base64 for at most 1 MiB of data.")
    return data


def _copy(item):
    return fields(item, "id", "name", "volume_id", "status", "size", "created_at")


def _available(item):
    return item.status == "available" and not item.attachments


def scoped_items(fetch, project, **query):
    # Cinder may hide owner IDs and reject project_id filters. Never request all_projects.
    return (item for item in fetch(**query) if getattr(item, "project_id", None) in (None, project))


def register(tools):
    def volume_view(item):
        result = fields(
            item, "id", "name", "status", "size", "volume_type", "is_bootable", "created_at"
        )
        if tools.hide_placement:
            result["volume_type"] = None
        result["attachments"] = [
            {"server_id": entry.get("server_id"), "device": entry.get("device")}
            for entry in item.attachments or []
        ]
        return result

    def find(fetch, resource_id):
        resource_id = uid(resource_id)
        for item in scoped_items(fetch, tools.project_id):
            if item.id == resource_id:
                return item
        raise UserError("Resource not found in this project.")

    def volume(volume_id):
        return find(tools.conn.block_storage.volumes, volume_id)

    def remove(item, confirm_id, delete):
        confirm(item.id, confirm_id)
        delete(item.id, ignore_missing=False)
        return {"deletion_requested": item.id}

    @tools.read("block-storage")
    def volume_list(limit: int = 50) -> dict:
        """List project volumes, sizes in GiB and server attachments."""
        return rows(
            scoped_items(tools.conn.block_storage.volumes, tools.project_id), limit, volume_view
        )

    @tools.read("block-storage")
    def volume_detail(volume_id: str) -> dict:
        """Get a project volume and its server attachments."""
        return volume_view(volume(volume_id))

    @tools.write("block-storage")
    def volume_create(
        name: str,
        size_gib: int,
        volume_type: str | None = None,
        snapshot_id: str | None = None,
    ) -> dict:
        """Request a blank volume or restore a project snapshot to a new volume."""
        if size_gib < 1:
            raise UserError("Volume size must be at least 1 GiB.")
        block = tools.conn.block_storage
        attrs = {}
        if volume_type is not None:
            attrs["volume_type"] = valid_name(volume_type)
        if snapshot_id is not None:
            snapshot = find(block.snapshots, snapshot_id)
            if snapshot.status != "available" or size_gib < snapshot.size:
                raise UserError("Use an available snapshot no larger than the new volume.")
            attrs["snapshot_id"] = snapshot.id
        return volume_view(block.create_volume(name=valid_name(name), size=size_gib, **attrs))

    @tools.write("block-storage")
    def volume_extend(volume_id: str, size_gib: int) -> dict:
        """Request a larger total size in GiB. Guest filesystems are unchanged."""
        item = volume(volume_id)
        if size_gib <= item.size:
            raise UserError("New size must exceed the current volume size.")
        tools.conn.block_storage.extend_volume(item.id, size_gib)
        return {"volume_id": item.id, "requested_size_gib": size_gib}

    @tools.write("compute", "block-storage")
    def volume_attach(volume_id: str, instance_id: str) -> dict:
        """Ask Nova to attach an available project volume to a project server."""
        nova = tools.conn.compute
        server = owned(nova.get_server(uid(instance_id)), tools.project_id)
        item = volume(volume_id)
        if not _available(item):
            raise UserError("Attach only an available, unassigned volume.")
        nova.create_volume_attachment(server.id, item.id)
        return {"instance_id": server.id, "volume_id": item.id, "accepted": True}

    @tools.write("compute", "block-storage")
    def volume_detach(volume_id: str, instance_id: str) -> dict:
        """Ask Nova to detach a data volume. Unmount it in the guest first."""
        nova = tools.conn.compute
        server = owned(nova.get_server(uid(instance_id)), tools.project_id)
        item = volume(volume_id)
        attachment = next(
            (entry for entry in item.attachments or [] if entry.get("server_id") == server.id),
            None,
        )
        if attachment is None:
            raise UserError("Volume is not attached to this server.")
        if server.root_device_name and attachment.get("device") == server.root_device_name:
            raise UserError("Cannot detach the root device.")
        nova.delete_volume_attachment(server.id, item.id, ignore_missing=False)
        return {"instance_id": server.id, "volume_id": item.id, "accepted": True}

    @tools.delete("block-storage")
    def volume_delete(volume_id: str, confirm_id: str) -> dict:
        """Request deletion of an available volume. Repeat volume_id as confirm_id."""
        item = volume(volume_id)
        if not _available(item):
            raise UserError("Delete only an available, unassigned volume.")
        return remove(item, confirm_id, tools.conn.block_storage.delete_volume)

    @tools.read("block-storage")
    def snapshot_list(volume_id: str | None = None, limit: int = 50) -> dict:
        """List project volume snapshots, optionally for one volume."""
        query = {} if volume_id is None else {"volume_id": uid(volume_id)}
        return rows(
            scoped_items(tools.conn.block_storage.snapshots, tools.project_id, **query),
            limit,
            _copy,
        )

    @tools.write("block-storage")
    def snapshot_create(volume_id: str, name: str) -> dict:
        """Request a volume snapshot without forcing an in-use volume."""
        item = volume(volume_id)
        return _copy(
            tools.conn.block_storage.create_snapshot(
                volume_id=item.id,
                name=valid_name(name),
            )
        )

    @tools.delete("block-storage")
    def snapshot_delete(snapshot_id: str, confirm_id: str) -> dict:
        """Request snapshot deletion. Repeat snapshot_id as confirm_id."""
        block = tools.conn.block_storage
        return remove(find(block.snapshots, snapshot_id), confirm_id, block.delete_snapshot)

    @tools.read("block-storage")
    def backup_list(volume_id: str | None = None, limit: int = 50) -> dict:
        """List project backups, optionally for one volume."""
        query = {} if volume_id is None else {"volume_id": uid(volume_id)}
        return rows(
            scoped_items(tools.conn.block_storage.backups, tools.project_id, **query), limit, _copy
        )

    @tools.write("block-storage")
    def backup_create(volume_id: str, name: str) -> dict:
        """Request a full volume backup without forcing an in-use volume."""
        item = volume(volume_id)
        return _copy(
            tools.conn.block_storage.create_backup(
                volume_id=item.id,
                name=valid_name(name),
            )
        )

    @tools.delete("block-storage")
    def backup_delete(backup_id: str, confirm_id: str) -> dict:
        """Request backup deletion. Repeat backup_id as confirm_id."""
        block = tools.conn.block_storage
        return remove(find(block.backups, backup_id), confirm_id, block.delete_backup)

    @tools.read("network", "block-storage")
    def unused_resources_list(limit: int = 50) -> dict:
        """List unattached floating IPs and available volumes for review. Candidates may still be important. Limit applies per section."""
        project = tools.project_id
        ips = (
            ip
            for ip in tools.conn.network.ips(project_id=project)
            if ip.project_id == project and not ip.port_id
        )
        volumes = (
            item
            for item in scoped_items(tools.conn.block_storage.volumes, project, status="available")
            if _available(item)
        )
        return {
            "floating_ips": rows(ips, limit, floating_ip_view),
            "volumes": rows(volumes, limit, volume_view),
        }

    @tools.read("object-store")
    def container_list(limit: int = 50) -> dict:
        """List Swift container names, object counts and sizes in bytes."""
        return rows(
            tools.conn.object_store.containers(),
            limit,
            lambda item: fields(item, "name", "count", "bytes"),
        )

    @tools.write("object-store")
    def container_create(container: str) -> dict:
        """Create a new Swift container with private defaults and no sharing ACLs."""
        swift = tools.conn.object_store
        _swift_segment(container)
        try:
            swift.get_container_metadata(container)
        except NotFoundException:
            swift.create_container(container, if_none_match="*")
            return {"container": container, "created": True}
        raise UserError("Container already exists.")

    @tools.delete("object-store")
    def container_delete(container: str, confirm_name: str) -> dict:
        """Delete an empty Swift container. Repeat its exact name as confirm_name."""
        confirm(_swift_segment(container), confirm_name)
        swift = tools.conn.object_store
        if swift.get_container_metadata(container).object_count != 0:
            raise UserError("Only an empty container can be deleted.")
        swift.delete_container(container, ignore_missing=False)
        return {"container": container, "deleted": True}

    @tools.read("object-store")
    def object_list(container: str, prefix: str = "", limit: int = 50) -> dict:
        """List Swift object names and metadata in a container, optionally by prefix."""
        objects = tools.conn.object_store.objects(_swift_segment(container), prefix=prefix)
        return rows(
            objects,
            limit,
            lambda item: fields(item, "name", "content_length", "content_type", "last_modified_at"),
        )

    @tools.write("object-store")
    def object_upload(container: str, object_name: str, data_base64: str) -> dict:
        """Upload at most 1 MiB as standard Base64 to a private container. Never overwrite."""
        path = _object_path(container, object_name)
        data = _upload_bytes(data_base64)
        swift = tools.conn.object_store
        info = swift.get_container_metadata(container)
        if info.read_ACL or info.write_ACL:
            raise UserError("Upload requires a container without sharing ACLs.")
        try:
            swift.create_object(container, object_name, data=data, if_none_match="*")
        except PreconditionFailedException:
            raise UserError("Object already exists. Choose a new name.") from None
        return {"path": path, "bytes": len(data)}

    @tools.delete("object-store")
    def object_delete(container: str, object_name: str, confirm_path: str) -> dict:
        """Delete one Swift object. Repeat container/object_name as confirm_path. Segments are retained."""
        path = _object_path(container, object_name)
        confirm(path, confirm_path)
        # Prevent the SDK from adding multipart-manifest=delete and deleting other objects.
        target = Object.existing(
            container=container, name=object_name, is_static_large_object=False
        )
        tools.conn.object_store.delete_object(target, ignore_missing=False)
        return {"path": path, "deleted": True}
