# OpenStack MCP

OpenStack MCP connects directly to your existing OpenStack cloud. It uses [openstacksdk](https://docs.openstack.org/openstacksdk/latest/) to authenticate with Keystone and call standard service APIs. Whether you use Kolla-Ansible, OpenStack-Ansible or another deployment method, you can leave your playbooks and deployment automation unchanged. No portal, database or SSH broker is required.

Ask your MCP client to inspect a project, diagnose a VM or plan a deployment. You do not need every OpenStack service. The available tools depend on the services discovered in your cloud's catalog at startup.

With Nova, Glance, Neutron, Cinder and Swift available, the server provides 27 read-only tools, 29 write tools and 16 deletion or removal tools. **Only read-only tools are registered by default.** Write and deletion tools require explicit opt-in.

## Quick start

Install the MCP server on the machine where your MCP client runs. That machine must be able to reach Keystone and the OpenStack service endpoints you use. The client starts the server locally over stdio. You do not need to install it on a controller node, provision a dedicated VM or run an always-on network server.

Use Python 3.11+ and a dedicated project with the minimum roles you need. Install this repository in a private environment. The commands below use a POSIX shell.

```sh
umask 077
git clone --branch v1.0.0 https://github.com/nshes/openstack-mcp.git
cd openstack-mcp
python3 -m venv .venv
.venv/bin/python -m pip install .
.venv/bin/openstack-mcp --help
```

### Private cloud configuration

If you already have a project-scoped [clouds.yaml profile](https://docs.openstack.org/openstacksdk/latest/user/config/configuration.html), replace `demo` in the client examples with its name. You can also set `OS_CLOUD` and omit `--cloud`.

For a new profile, create a [Keystone application credential](https://docs.openstack.org/keystone/latest/user/application_credentials.html) scoped to one project. Save the profile in your private SDK configuration file, normally `~/.config/openstack/clouds.yaml` on Linux. Restrict it to your account (mode `0600`).

```yaml
clouds:
  demo:
    region_name: RegionOne
    interface: internal
    cacert: /path/to/private-ca.pem
    auth_type: v3applicationcredential
    auth:
      auth_url: https://identity.example.org/v3
      application_credential_id: REPLACE_WITH_ID
      application_credential_secret: REPLACE_WITH_SECRET
```

Set `auth_url` to your Keystone v3 URL. Choose `region_name` and `interface` (`public` or `internal`) to select reachable service endpoints from the catalog. You may need a VPN or a private network to reach Keystone or the selected endpoints, even with `interface: public`.

If your cloud uses a private CA, set `cacert` to the absolute path of its CA bundle. Omit `cacert` if the SDK already trusts the certificates. Keep TLS verification enabled.

The launcher excludes implicit config files from the working directory. You can point `OS_CLIENT_CONFIG_FILE` at an explicit trusted absolute path.

To use a trusted project OpenRC instead, load its variables, including `OS_AUTH_URL`, into the server's environment. Omit `--cloud` and leave `OS_CLOUD` unset. Some MCP clients filter inherited environment variables.

### Codex

```sh
codex mcp add openstack -- "$PWD/.venv/bin/openstack-mcp" --cloud demo
codex mcp get openstack
```

### Other stdio clients

Use the installed executable's absolute path. On Windows it is under `.venv\\Scripts`.

```json
{
  "mcpServers": {
    "openstack": {
      "command": "/absolute/path/to/.venv/bin/openstack-mcp",
      "args": ["--cloud", "demo"]
    }
  }
}
```

Restart the client and ask it to run `identity_get` and `cloud_overview`. Check the project and roles before changing anything. Credentials stay in the SDK environment or config. Keep them out of prompts, tool arguments and version control.

## Try these tasks

| Ask your assistant | Tools it can use |
| --- | --- |
| Can I fit three more VMs with 2 vCPUs and 4 GiB each? | `quota_check(vcpus=2, ram_mib=4096, count=3)` compares instance, core and RAM quotas. |
| Why is my VM unreachable? | `instance_diagnose` and `network_diagnose` inspect state, attachments, ports, security rules and floating IPs without sending traffic to the VM. |
| Plan an image-backed VM before creating it. | Choose IDs from `image_list`, `flavor_list` and `network_list`, then call `instance_create_plan`. |
| Which resources should I review for cleanup? | `unused_resources_list` returns unattached floating IPs and available volumes. It leaves them intact. |

A successful plan checks known requirements and quotas. Placement capacity, networking and the final policy decision remain with the cloud. Plans reserve nothing.

## Permissions and coverage

| Server arguments | Tools with all five services | Available operations |
| --- | ---: | --- |
| `--cloud demo` | 27 | Read inventory, check quotas, plan, diagnose and wait for instance state. |
| `--cloud demo --allow-write` | 56 | Also create or change resources. Includes disruptive actions such as stop, resize and volume detach. |
| `--cloud demo --allow-write --allow-delete` | 72 | Also allow confirmed deletes, floating IP release and router interface removal. |

These switches control tool registration. `--allow-delete` requires `--allow-write`. Keystone credentials and service policies limit actual access. The confirmation field checks a resource identifier or name. An agent can supply it, so use your client's approval controls for changes and a restricted role for unattended use.

| Service | Coverage |
| --- | --- |
| Keystone | Current identity, roles, project and catalog-based discovery |
| Nova | Instances, flavors, keypair import, snapshots, start, stop, reboot, resize, rename and deletion |
| Neutron | Networks, subnets, ports, routers, floating IPs, security groups and rules |
| Glance | Visible images, rename and deletion of owned, private, unprotected images |
| Cinder | Volume lifecycle, attachments, snapshots and backups when a backup backend is available |
| Swift | Container management, object metadata, create-only uploads up to 1 MiB decoded and confirmed object deletion |

Use `tools/list` for exact schemas and each tool's `_meta.services` and `_meta.access`. The server registers a tool only when it discovers all the services that tool needs. For example, `instance_create_plan` requires Nova, Glance and Neutron. A catalog entry does not guarantee a specific feature or permission.

List tools default to 50 rows with a maximum of 200 and mark truncated results. Visible images, shared networks and external networks may be owned by other projects. Nova keypairs belong to the authenticated user.

For a VM creation, reuse the reviewed plan's IDs in `instance_create` with a name. The tool checks the plan again and returns an instance ID. Follow it with `operation_wait` for a Nova status such as `ACTIVE`. On timeout check the resource before retrying. A successful request can still be running in the cloud.

## Embedding

Applications can import `build_server` and `discover` from `openstack_mcp.server`. Pass a trusted callback that returns an authenticated SDK connection and a fixed set of services. Optionally restrict registration with `allowed_tools`. An embedding service owns request authentication, project binding, connection cleanup and transport security. Never expose a shared privileged connection to multiple tenants.

### Hiding placement details

For a hosted project view, pass `hide_placement=True` to `build_server`.
This setting keeps `availability_zone` and `volume_type` in responses as
`null` and limits Nova fault codes to integers from 100 through 599.
Port inventories and diagnostics show VM ports, project router interfaces
and unbound reservations. They omit service ports and associated floating
IPs before pagination. Compute and router owners use generic labels.
Floating IP inventory may require an additional project port listing.

The default is `False`. The setting leaves tool registration unchanged.
Use `allowed_tools` to limit the catalog and a project-scoped reader for
read-only deployments. Tenant labels, IP addresses and resource IDs remain
visible. Avoid encoding infrastructure details in user-visible names.

## Upgrading from 0.5.x

Version 1.0 replaces the old portal adapter. The executable, authentication and tool names have changed. Remove the old client entry and register the new executable with a project-scoped cloud. Portal tokens, Apps, notification and audit workflows, browser sessions and SSH approvals are outside this package. Historical sources remain in [v0.5.2](https://github.com/nshes/openstack-mcp/tree/v0.5.2).

## Tested environments

The [v1.0.0 CI run](https://github.com/nshes/openstack-mcp/actions/runs/51500206641) passed on Ubuntu with Python 3.11.18 and 3.14.11, both using openstacksdk 4.27.0. The [package requirements](pyproject.toml) are Python 3.11+ and `openstacksdk>=4.27,<5`.

The tests use mock SDK resources and [local HTTP fixtures for Keystone and Nova](tests/test_stdio.py). They require no cloud credentials. This run did not exercise a live cloud or verify compatibility with any specific OpenStack release or deployment method.

## Tests and license

Run `.venv/bin/python -m unittest discover -s tests -v`. This independent project is licensed under [Apache 2.0](LICENSE).
