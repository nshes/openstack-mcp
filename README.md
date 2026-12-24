# OpenStack MCP

Ask an MCP client to inspect a project, diagnose a VM or plan a deployment. This server uses [openstacksdk](https://docs.openstack.org/openstacksdk/latest/) to authenticate with Keystone and call OpenStack services directly. It runs locally over stdio. You need network access to the endpoints in your cloud's service catalog. No portal, database, SSH broker or cloud installer is required.

**Read-only by default.** The server registers tools for the services available in your cloud. With Nova, Glance, Neutron, Cinder and Swift you get 27 read tools. You can enable 29 changes and 16 deletion or removal tools separately.

## Quick start

Use Python 3.11+ and a dedicated project with the minimum roles you need. Install this repository in a private environment. The commands below use a POSIX shell.

```sh
umask 077
git clone --branch v1.0.0 https://github.com/nshes/openstack-mcp.git
cd openstack-mcp
python3 -m venv .venv
.venv/bin/python -m pip install .
.venv/bin/openstack-mcp --help
```

If you already have a named [clouds.yaml profile](https://docs.openstack.org/openstacksdk/latest/user/config/configuration.html), replace `demo` below with its name. Otherwise, create a [Keystone application credential](https://docs.openstack.org/keystone/latest/user/application_credentials.html) scoped to one project. Save a configuration like this in your private SDK configuration directory, normally `~/.config/openstack/clouds.yaml` on Linux. Restrict it to your account (mode `0600`).

```yaml
clouds:
  demo:
    region_name: RegionOne
    interface: public
    auth_type: v3applicationcredential
    auth:
      auth_url: https://identity.example.org/v3
      application_credential_id: REPLACE_WITH_ID
      application_credential_secret: REPLACE_WITH_SECRET
```

Use the CA bundle for your cloud if it uses a private CA. The launcher excludes implicit config files from the working directory. You can point `OS_CLIENT_CONFIG_FILE` at an explicit trusted absolute path. Alternatively, load a trusted project OpenRC into the environment of the MCP server and omit `--cloud`. A client may filter inherited environment variables.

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

| Server arguments | Available operations |
| --- | --- |
| `--cloud demo` | Read inventory, check quotas, plan, diagnose and wait for instance state. |
| `--cloud demo --allow-write` | Also create or change resources. Includes disruptive actions such as stop, resize and volume detach. |
| `--cloud demo --allow-write --allow-delete` | Also allow confirmed deletes, floating IP release and router interface removal. |

These switches control tool registration. Keystone credentials and service policies limit actual access. The confirmation field checks a resource identifier or name. An agent can supply it, so use your client's approval controls for changes and a restricted role for unattended use.

| Service | Coverage |
| --- | --- |
| Keystone | Current identity, roles, project and catalog-based discovery |
| Nova | Instances, flavors, keypair import, snapshots, start, stop, reboot, resize, rename and deletion |
| Neutron | Networks, subnets, ports, routers, floating IPs, security groups and rules |
| Glance | Visible images, rename and deletion of owned, private, unprotected images |
| Cinder | Volume lifecycle, attachments, snapshots and backups when a backup backend is available |
| Swift | Container management, object metadata, create-only uploads up to 1 MiB decoded and confirmed object deletion |

Use `tools/list` for exact schemas and each tool's `_meta.services` and `_meta.access`. A catalog entry does not guarantee a specific feature or permission. List tools default to 50 rows with a maximum of 200 and mark truncated results. Visible images, shared networks and external networks may be owned by other projects. Nova keypairs belong to the authenticated user.

For a VM creation, reuse the reviewed plan's IDs in `instance_create` with a name. The tool checks the plan again and returns an instance ID. Follow it with `operation_wait` for a Nova status such as `ACTIVE`. On timeout check the resource before retrying. A successful request can still be running in the cloud.

## Embedding

Applications can import `build_server` and `discover` from `openstack_mcp.server`. Pass a trusted callback that returns an authenticated SDK connection and a fixed set of services. Optionally restrict registration with `allowed_tools`. An embedding service owns request authentication, project binding, connection cleanup and transport security. Never expose a shared privileged connection to multiple tenants.

## Upgrading from 0.5.x

Version 1.0 replaces the old portal adapter. The executable, authentication and tool names have changed. Remove the old client entry and register the new executable with a project-scoped cloud. Portal tokens, Apps, notification and audit workflows, browser sessions and SSH approvals are outside this package. Historical sources remain in [v0.5.2](https://github.com/nshes/openstack-mcp/tree/v0.5.2).

## Tests and license

Run `.venv/bin/python -m unittest discover -s tests -v`. Tests use mock SDK resources and disposable loopback Keystone and Nova fixtures. They require no cloud credentials. This independent project is licensed under [Apache 2.0](LICENSE).
