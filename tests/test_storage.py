import unittest
from base64 import b64encode
from types import SimpleNamespace
from unittest.mock import Mock
from uuid import uuid4

from keystoneauth1.session import Session
from mcp.server.fastmcp.exceptions import ToolError
from openstack.block_storage.v3._proxy import Proxy
from openstack.block_storage.v3.backup import Backup
from openstack.block_storage.v3.snapshot import Snapshot
from openstack.block_storage.v3.volume import Volume
from openstack.compute.v2.server import Server
from openstack.exceptions import NotFoundException
from openstack.network.v2.floating_ip import FloatingIP
from openstack.object_store.v1._proxy import Proxy as SwiftProxy
from openstack.object_store.v1.container import Container
from openstack.object_store.v1.obj import Object
from requests import Response

from openstack_mcp.server import build_server

PROJECT, VOLUME, INSTANCE, SNAPSHOT, BACKUP = (str(uuid4()) for _ in range(5))


class StorageTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.block = Mock(spec=Proxy)
        self.conn = Mock(current_project_id=PROJECT, block_storage=self.block)
        self.server = build_server(
            lambda: self.conn,
            {"compute", "block-storage", "network", "object-store"},
            allow_write=True,
            allow_delete=True,
        )
        self.block.volumes.return_value = [
            Volume.existing(id=VOLUME, size=4, status="available", attachments=[], host="secret")
        ]

    async def call(self, tool, **args):
        _, data = await self.server.call_tool(tool, args)
        return data

    async def test_owner_hidden_in_scoped_list_and_foreign_objects_excluded(self):
        self.block.volumes.return_value.extend(
            [
                SimpleNamespace(id="no-owner-field", attachments=[]),
                Volume.existing(id="secret", project_id="other"),
            ]
        )
        result = await self.call("volume_list")
        self.block.volumes.assert_called_once_with()
        self.assertEqual([item["id"] for item in result["items"]], [VOLUME, "no-owner-field"])
        self.assertNotIn("secret", str(result))
        self.block.snapshots.return_value = [Snapshot.existing(id=SNAPSHOT)]
        self.block.backups.return_value = [Backup.existing(id=BACKUP)]
        await self.call("snapshot_list")
        await self.call("backup_list")
        self.block.snapshots.assert_called_once_with()
        self.block.backups.assert_called_once_with()

    async def test_get_by_uuid_cannot_bypass_project_listing_or_confirmation(self):
        self.block.get_volume.return_value = Volume.existing(id=VOLUME, status="available")
        self.block.volumes.return_value = [Volume.existing(id=VOLUME, project_id="other")]
        with self.assertRaises(ToolError):
            await self.call("volume_delete", volume_id=VOLUME, confirm_id=VOLUME)
        self.block.volumes.return_value = []
        with self.assertRaises(ToolError):
            await self.call("volume_detail", volume_id=VOLUME)
        self.block.get_volume.assert_not_called()
        self.block.volumes.return_value = [Volume.existing(id=VOLUME, status="available")]
        with self.assertRaises(ToolError):
            await self.call("volume_delete", volume_id=VOLUME, confirm_id=INSTANCE)
        await self.call("volume_delete", volume_id=VOLUME, confirm_id=VOLUME)
        self.block.delete_volume.assert_called_once_with(VOLUME, ignore_missing=False)

    async def test_snapshot_restore_and_extension_validate_sizes(self):
        self.block.snapshots.return_value = [
            Snapshot.existing(id=SNAPSHOT, size=5, status="available")
        ]
        self.block.create_volume.return_value = Volume.existing(id=VOLUME, status="creating")
        with self.assertRaises(ToolError):
            await self.call("volume_create", name="restore", size_gib=4, snapshot_id=SNAPSHOT)
        await self.call("volume_create", name="restore", size_gib=6, snapshot_id=SNAPSHOT)
        self.block.create_volume.assert_called_once_with(
            name="restore", size=6, snapshot_id=SNAPSHOT
        )
        with self.assertRaises(ToolError):
            await self.call("volume_extend", volume_id=VOLUME, size_gib=4)
        await self.call("volume_extend", volume_id=VOLUME, size_gib=5)
        self.block.extend_volume.assert_called_once_with(VOLUME, 5)

    async def test_nova_requires_owned_server_and_matching_non_root_attachment(self):
        nova = self.conn.compute
        args = {"volume_id": VOLUME, "instance_id": INSTANCE}
        nova.get_server.return_value = Server.existing(id=INSTANCE, project_id="other")
        with self.assertRaises(ToolError):
            await self.call("volume_attach", **args)
        nova.get_server.return_value = Server.existing(
            id=INSTANCE, project_id=PROJECT, root_device_name="/dev/vda"
        )
        await self.call("volume_attach", **args)
        nova.create_volume_attachment.assert_called_once_with(INSTANCE, VOLUME)
        with self.assertRaises(ToolError):
            await self.call("volume_detach", **args)
        volume = self.block.volumes.return_value[0]
        volume.attachments = [{"server_id": INSTANCE, "device": "/dev/vda"}]
        with self.assertRaises(ToolError):
            await self.call("volume_detach", **args)
        with self.assertRaises(ToolError):
            await self.call("volume_delete", volume_id=VOLUME, confirm_id=VOLUME)
        volume.attachments = [{"server_id": INSTANCE, "device": "/dev/vdb", "host_name": "secret"}]
        self.assertNotIn("secret", str(await self.call("volume_detail", volume_id=VOLUME)))
        await self.call("volume_detach", **args)
        nova.delete_volume_attachment.assert_called_once_with(
            INSTANCE, VOLUME, ignore_missing=False
        )

    async def test_backups_and_snapshots_only_use_project_resources(self):
        for kind, cls, resource_id in (
            ("backup", Backup, BACKUP),
            ("snapshot", Snapshot, SNAPSHOT),
        ):
            create = getattr(self.block, f"create_{kind}")
            delete = getattr(self.block, f"delete_{kind}")
            fetch = getattr(self.block, f"{kind}s")
            create.return_value = cls.existing(id=resource_id, volume_id=VOLUME)
            await self.call(f"{kind}_create", volume_id=VOLUME, name="copy")
            create.assert_called_once_with(volume_id=VOLUME, name="copy")
            args = {f"{kind}_id": resource_id, "confirm_id": resource_id}
            fetch.return_value = [cls.existing(id=resource_id, project_id="other")]
            with self.assertRaises(ToolError):
                await self.call(f"{kind}_delete", **args)
            fetch.return_value = [create.return_value]
            await self.call(f"{kind}_delete", **args)
            delete.assert_called_once_with(resource_id, ignore_missing=False)

    async def test_unused_candidates_are_unattached_and_available(self):
        self.conn.network.ips.return_value = [
            FloatingIP.existing(id="free", project_id=PROJECT),
            FloatingIP.existing(id="busy", project_id=PROJECT, port_id="p"),
            FloatingIP.existing(id="other", project_id="another"),
        ]
        self.block.volumes.return_value.extend(
            [
                Volume.existing(id="creating", status="creating"),
                Volume.existing(
                    id="busy", status="available", attachments=[{"server_id": INSTANCE}]
                ),
            ]
        )
        result = await self.call("unused_resources_list")
        self.conn.network.ips.assert_called_once_with(project_id=PROJECT)
        self.block.volumes.assert_called_once_with(status="available")
        self.assertEqual([ip["id"] for ip in result["floating_ips"]["items"]], ["free"])
        self.assertEqual([v["id"] for v in result["volumes"]["items"]], [VOLUME])

    async def test_swift_excludes_secrets_and_rejects_paths(self):
        swift = self.conn.object_store
        swift.containers.return_value = [
            Container.existing(name="docs", count=1, bytes=5, sync_key="secret")
        ]
        swift.objects.return_value = [
            Object.existing(name="note.txt", bytes=5, content_type="text/plain")
        ]
        self.assertNotIn("secret", str(await self.call("container_list")))
        for path in ("..", "../foreign", "%2e%2e", "a?key"):
            with self.assertRaises(ToolError):
                await self.call("object_list", container=path)
        result = await self.call("object_list", container="docs", prefix="note")
        self.assertEqual(result["items"][0]["content_length"], 5)
        swift.objects.assert_called_once_with("docs", prefix="note")

    async def test_container_must_be_new_or_confirmed_empty(self):
        swift = self.conn.object_store
        swift.get_container_metadata.side_effect = NotFoundException()
        await self.call("container_create", container="docs")
        swift.create_container.assert_called_once_with("docs", if_none_match="*")
        swift.get_container_metadata.side_effect = None
        swift.get_container_metadata.return_value = Container.existing(name="docs", count=1)
        with self.assertRaises(ToolError):
            await self.call("container_create", container="docs")
        swift.create_container.assert_called_once()
        with self.assertRaises(ToolError):
            await self.call("container_delete", container="docs", confirm_name="docs")
        swift.get_container_metadata.return_value = Container.existing(name="docs", count=0)
        with self.assertRaises(ToolError):
            await self.call("container_delete", container="docs", confirm_name="other")
        await self.call("container_delete", container="docs", confirm_name="docs")
        swift.delete_container.assert_called_once_with("docs", ignore_missing=False)

    async def test_upload_requires_safe_paths_private_container_and_strict_base64(self):
        swift = self.conn.object_store
        for key in ("/file", "a/../b", "a//b", "%2f", "a?b", "a#b", "http://host/file", "a\\b"):
            with self.assertRaises(ToolError):
                await self.call(
                    "object_upload", container="docs", object_name=key, data_base64="YQ=="
                )
            with self.assertRaises(ToolError):
                await self.call(
                    "object_delete", container="docs", object_name=key, confirm_path=f"docs/{key}"
                )
        for value in ("bad~", "YQ==\n", "YQ", "YR==", b64encode(b"x" * (1024 * 1024 + 1)).decode()):
            with self.assertRaises(ToolError):
                await self.call(
                    "object_upload", container="docs", object_name="note", data_base64=value
                )
        swift.get_container_metadata.assert_not_called()
        swift.get_container_metadata.return_value = Container.existing(name="docs", read_ACL=".r:*")
        with self.assertRaises(ToolError):
            await self.call(
                "object_upload", container="docs", object_name="note", data_base64="YQ=="
            )
        swift.create_object.assert_not_called()
        swift.delete_object.assert_not_called()

    async def test_real_swift_proxy_sends_conditional_put_and_never_deletes_segments(self):
        swift = SwiftProxy(session=Mock(spec=Session))
        self.conn.object_store = swift
        swift.get_endpoint_data = Mock(return_value=None)
        swift.get_container_metadata = Mock(return_value=Container.existing(name="docs"))
        response = Response()
        response.status_code = 201
        swift.put = Mock(return_value=response)
        swift.delete = Mock(return_value=response)
        content = b"x" * (1024 * 1024)
        target = {"container": "docs", "object_name": "dir/item"}
        result = await self.call("object_upload", **target, data_base64=b64encode(content).decode())
        self.assertEqual(result, {"path": "docs/dir/item", "bytes": len(content)})
        swift.put.assert_called_once_with(
            "/docs/dir/item", data=content, headers={"if-none-match": "*"}
        )
        response.status_code = 412
        with self.assertRaisesRegex(ToolError, "already exists"):
            await self.call("object_upload", **target, data_base64="YQ==")
        response.status_code = 204
        with self.assertRaises(ToolError):
            await self.call("object_delete", **target, confirm_path="dir/item")
        await self.call("object_delete", **target, confirm_path="docs/dir/item")
        swift.delete.assert_called_once()
        self.assertEqual(swift.delete.call_args.args, ("/docs/dir/item",))
