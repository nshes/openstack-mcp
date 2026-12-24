"""Run a native OpenStack MCP server on standard input/output."""

import argparse
import os
from pathlib import Path

from openstack.config import loader
from openstack.connection import Connection

from .server import build_server, discover


def connect(cloud):
    # A client can start us inside an untrusted code checkout.
    def trusted(paths):
        return [path for path in paths if Path(path).parent != Path.cwd()]

    config = loader.OpenStackConfig(
        config_files=trusted(loader.CONFIG_FILES),
        secure_files=trusted(loader.SECURE_FILES),
        vendor_files=trusted(loader.VENDOR_FILES),
        app_name="openstack-mcp",
    )
    region = config.get_one(cloud=cloud, api_timeout=20)
    return Connection(config=region)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--cloud",
        default=os.environ.get("OS_CLOUD"),
        help="Named clouds.yaml entry. Defaults to OS_CLOUD or OpenRC environment.",
    )
    parser.add_argument(
        "--allow-write", action="store_true", help="Enable create and change tools."
    )
    parser.add_argument("--allow-delete", action="store_true", help="Also enable deletion tools.")
    args = parser.parse_args()
    if args.allow_delete and not args.allow_write:
        parser.error("--allow-delete requires --allow-write")
    if not args.cloud and not os.environ.get("OS_AUTH_URL"):
        parser.error("Set --cloud, OS_CLOUD or a project-scoped OpenRC environment.")
    try:
        conn = connect(args.cloud)
        services = discover(conn)
    except Exception:  # noqa: BLE001 - SDK exceptions may contain credentials.
        parser.exit(
            1,
            "Could not open a project-scoped OpenStack session. Check your cloud and credentials.\n",
        )
    try:
        server = build_server(
            lambda: conn, services, allow_write=args.allow_write, allow_delete=args.allow_delete
        )
        server.run(transport="stdio")
    finally:
        conn.close()


if __name__ == "__main__":
    main()
