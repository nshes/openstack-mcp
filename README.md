# OpenStack Portal MCP

Version 0.5.2 provides 70 desktop MCP tools (67 over remote HTTP) for an authorized portal account: instances, backups, Apps V2, private storage, account activity and legacy workload cleanup. The desktop server runs locally over MCP stdio and calls the scoped user API at `https://cloud.mingyo.kim`. [Remote Streamable HTTP setup](HTTP.md) is available for hosted clients.

The portal checks scopes, account status, project ownership, quota and feature availability for every operation. Selecting a scope grants permission to request an operation; it does not enable a disabled service or restore a retired API.

## Install

Planned official source ZIP: [openstack-portal-mcp-0.5.2.zip](https://cloud.mingyo.kim/downloads/openstack-portal-mcp-0.5.2.zip). This is the publication target; preparing a release does not make that URL available. Until publication, use the reviewed local source or supplied ZIP. The source archive includes the installers, tests and license. Verify its SHA-256 against the release checksums before extraction.

The Python server requires Python 3.11+. The desktop installers configure signing, a private download directory and local SSH approvals. From the extracted or cloned source directory, a manual Python installation on a POSIX host is:

```sh
umask 077
python3 -m venv ~/.local/share/portal-mcp/venv
~/.local/share/portal-mcp/venv/bin/python -m pip install .
```

Use a private checkout and virtual environment. Set `umask 077` before cloning or extracting into a new directory and before installation. The desktop installers already set this mask. The SSH launcher rejects a group- or world-writable transport helper even when it is bundled. For an existing shared checkout or virtual environment, review the source and install into a new private virtual environment instead of changing the launcher's trust checks. Run the installed console scripts; running the SSH launcher directly from a group-writable checkout is deliberately refused.

### macOS quick install

Save the release ZIP to Downloads, extract it into a fresh directory and run the installer:

```sh
work=$(mktemp -d)
unzip -q "$HOME/Downloads/openstack-portal-mcp-0.5.2.zip" -d "$work" && "$work/openstack-portal-mcp/install-macos.sh"
```

The installer uses Homebrew OpenSSH 10.6+ and Python 3.11+ and installs into `~/.local/share/portal-mcp/venv`. It creates two separate hybrid key pairs when absent: `~/.ssh/portal_mcp` for portal registration and `~/.ssh/portal_vm_mldsa44` for VM login. New private keys have an empty passphrase (`-N ''`) and mode `0600`. Existing complete pairs are preserved; keys are never overwritten. It loads both into its dedicated agent automatically. Existing encrypted keys already loaded in that agent are reused. The installer and `ensure-agent.sh` never request a passphrase through a terminal or GUI: a locked or unavailable on-disk key fails with a diagnostic. They never replace an existing registered identity to bypass that failure.

An absent custom public identity produces a diagnostic and leaves the other MCP tools usable; the installer does not generate a key at an arbitrary custom path.

The installer prints the enrollment command, MCP configuration and private object download directory. Register the portal key in **Profile → MCP SSH Keys** yourself. Guest key creation and agent loading do not authorize VM access: use the explicit temporary registration approval or authorize the public key in the guest as described below. To select an existing guest public identity instead, pass `install-macos.sh --ssh-identity /absolute/path/to/guest.pub`. A custom public identity can be backed only by a key already loaded in the dedicated agent; no local private-key file is required in that case.

The dedicated agent uses `~/.local/share/portal-mcp/ssh-agent.sock`. In each new Terminal session, and after an agent restart, run:

```sh
eval "$(~/.local/share/portal-mcp/ensure-agent.sh)"
```

The helper restores available unencrypted default keys and reuses keys already loaded in the agent. If an existing encrypted key is locked, stop unattended setup; do not ask the user for a passphrase or generate a replacement identity. Loading a key with `ssh-add /absolute/path/to/guest` is a separate manual action in your own terminal, outside the installer and helper. For a custom identity, its matching key must be loaded into this same agent. `portal_mcp.pub` identifies the portal registration signer; `portal_vm_mldsa44.pub` (or your selected guest public identity) authenticates inside the VM. They serve different purposes.

The printed desktop MCP configuration runs `launch.sh`, which selects the OpenSSH binaries and dedicated agent for the current machine. On macOS the helper reports an unusable socket. On WSL it can restore its own stale socket after a restart.

### Codex CLI on macOS and Windows

On **macOS**, run the installer above, enroll the portal public key using its printed enrollment command, then register the launcher with Codex:

```sh
codex mcp add openstack-portal -- "$HOME/.local/share/portal-mcp/launch.sh"
codex mcp get openstack-portal
```

On **Windows**, the native Windows Codex CLI runs the same stdio server through WSL 2. Use Windows 11 or Windows 10 build 19044+, WSLg and an initialized Ubuntu 24.04+ distro with a regular Linux user. Install Codex CLI on the Windows side. To set up WSL, run `wsl --install -d Ubuntu` from administrator PowerShell and open Ubuntu once. On an existing installation use `wsl -l -v` to find its name and confirm version 2. [Microsoft WSL setup](https://learn.microsoft.com/en-us/windows/wsl/basic-commands) · [WSLg requirements](https://learn.microsoft.com/en-us/windows/wsl/tutorials/gui-apps)

Install the prerequisites once from the **Ubuntu** shell:

```sh
sudo apt-get update
sudo apt-get install -y python3 python3-venv build-essential libssl-dev zlib1g-dev curl ca-certificates zenity util-linux
```

Extract the release ZIP into a fresh folder. From **Windows PowerShell**, in the folder containing `install-windows.ps1`, run:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\install-windows.ps1 -Distro Ubuntu
codex mcp get openstack-portal
```

Review the downloaded script and verify the release checksum first. The `-ExecutionPolicy Bypass` above applies only to that new PowerShell process; it changes no saved execution policy. An organization policy can still prohibit script execution. Use the distro name from `wsl -l -v` if it differs. The installer uses a local hybrid-capable OpenSSH client or builds pinned client tools in the Linux user's home directory. It registers `wsl.exe --distribution <distro> --exec <absolute-launcher>` in the Windows Codex CLI. If Codex itself runs **inside Ubuntu**, run `bash install-desktop.sh` there and use the printed POSIX `codex mcp add` command. Linux paths such as `~/.ssh/portal_mcp.pub` and the downloads directory refer to that WSL distro. Explorer can open the latter with `explorer.exe .` from the directory in Ubuntu.

Register each device's new signing key in the portal profile using the printed command, then start a new Codex session and open `/mcp`. The installed launcher starts the dedicated agent and loads existing unencrypted keys automatically. To use a different compatible service, set `-Portal https://portal.example` on Windows or `--portal https://portal.example` on macOS/WSL. The selected origin and identities are saved locally. [Codex CLI MCP configuration](https://developers.openai.com/codex/mcp/)

### Create and authorize a VM login key

Ask your MCP client “How do I set up my VM SSH key?” or call `ssh_local_instructions({})` for the guide. A VM UUID is optional. Use the desktop installer above: it creates and loads the dedicated guest key automatically. If you have a key the VM already accepts, reuse that identity.

1. **On the desktop**, start the installer's SSH agent and copy its guest public key:

   ```sh
   eval "$(~/.local/share/portal-mcp/ensure-agent.sh)"
   cat ~/.ssh/portal_vm_mldsa44.pub
   ```

   For manual setup only, choose an unused filename and create a key without overwriting either half of an existing pair. For a guest SSH server that accepts ML-DSA-44 + Ed25519:

   ```sh
   ssh-keygen -t mldsa44-ed25519 -f ~/.ssh/portal_vm_mldsa44 -N '' -C portal-vm
   chmod 600 ~/.ssh/portal_vm_mldsa44
   ```

   For a guest that accepts Ed25519, use `ssh-keygen -t ed25519 -f ~/.ssh/portal_vm_ed25519 -N '' -C portal-vm` with an unused filename instead. Copy that key's `.pub` line and substitute its path below. The private file stays on the desktop.

2. **For an API-enabled VM**, skip the console instructions below. After step 3, call `ssh_session_open({"instance_id":"<VM UUID>","temporary_key":true})`. The desktop asks for permission to send the configured public key to the portal. The guest checks that key through its owner-installed SSH helper and accepts it for one connection within the grant's original 60-second window. The private key stays on the desktop.

   **For a VM using a permanently authorized login key**, use an existing authorized console or the portal's Browser SSH session. Sign in as the guest account used by the relay (default `ubuntu`), then prepare that user's key file:

   ```sh
   mkdir -p ~/.ssh && chmod 700 ~/.ssh
   touch ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys
   vi ~/.ssh/authorized_keys
   ```

   Append the copied public key on its own line and save. Preserve the existing entries. If you have no working console or guest login, give the VM administrator the `.pub` line and the VM name so they can authorize it for the correct account.

3. **On the same desktop**, load the guest key into the MCP agent:

   ```sh
   eval "$(~/.local/share/portal-mcp/ensure-agent.sh)"
   ```

   In the desktop MCP config, set `--ssh-identity` to the absolute path of your guest `.pub` when using a custom key. Reconnect MCP after changing the identity. The installer already configures `portal_vm_mldsa44.pub`. The existing `--public-key` setting authenticates this device to the portal. The portal operator verifies the VM's separate SSH host key before enabling relay access to that VM.

## Connect with a hybrid SSH key

The portal must show **Profile → MCP SSH Keys**. Use OpenSSH 10.6+ and an `ssh-agent` that support `ssh-mldsa44-ed25519`; check with `ssh -Q key`. Your private key stays in the local agent. The portal verifies hybrid signatures for enrollment and sign-in.

1. Prefer the desktop installer, which creates and loads the dedicated registration key automatically. For manual setup, use an unused filename without overwriting an existing private or public key, or reuse your existing dedicated hybrid key if it is already loaded in the agent. The following `ssh-add` is for the new unencrypted key created in this manual example; unattended setup uses `ensure-agent.sh`.

   ```sh
   ssh-keygen -t mldsa44-ed25519 -f ~/.ssh/portal_mcp -N '' -C portal-mcp
   ssh-add ~/.ssh/portal_mcp
   ```

2. Open [Profile → MCP SSH Keys](https://cloud.mingyo.kim/profile#mcp-keys). Run the displayed enrollment command with your key's absolute `.pub` path. Paste its public key and full enrollment signature into the form, choose scopes and expiry, then register it. Enrollment output is a signature, not a login token.
3. Configure your MCP host. Replace the example paths with absolute paths on your computer:

   ```json
   {
     "mcpServers": {
       "openstack-portal": {
         "command": "/absolute/path/to/venv/bin/openstack-portal-mcp",
         "args": ["--portal", "https://cloud.mingyo.kim", "--public-key", "/absolute/path/to/portal_mcp.pub", "--ssh-identity", "/absolute/path/to/guest.pub"]
       }
     }
   }
   ```

4. Pass the agent's `SSH_AUTH_SOCK` and suitable OpenSSH `PATH` through the host's environment. Restart the MCP connection and call `instances_list` with an `instances:read` key. Use `ssh-add -l` locally to check loaded fingerprints.

The adapter signs a timestamp and random nonce for the configured portal origin and caches the resulting session in memory for at most five minutes. It refreshes near expiry. Revoke the registered key on Profile to withdraw access. An inaccurate clock or a locked agent can prevent sign-in.

### Scopes and upgrading an existing key

The enrollment form offers **23 explicitly selectable scopes**. Only these five reads are checked by default: `instances:read`, `apps:read`, `operations:read`, `quota:read` and `storage:read`. Writes, SSH, backups, profile, activity, audit, notifications and legacy workload scopes require an explicit selection.

| Area | Selectable scopes |
| --- | --- |
| Instances and local SSH | `instances:read`, `instances:write`, `ssh:connect` |
| Backups | `backups:read`, `backups:write` |
| Operations and quota | `operations:read`, `quota:read` |
| Activity and project audit | `activity:read`, `audit:read` |
| Notifications | `notifications:read`, `notifications:write` |
| Profile metadata | `profile:read` |
| Apps | `apps:read`, `apps:write` |
| Storage | `storage:read`, `storage:write` |
| Legacy CPU functions | `functions:read`, `functions:write`, `functions:invoke` |
| Legacy GPU jobs | `gpu-functions:read`, `gpu-functions:invoke` |
| Legacy Fargate | `fargate:read`, `fargate:write` |

`tokens:write` is excluded from MCP key enrollment. Credential management stays in the signed-in user's browser. `ssh:connect` authorizes desktop SSH sessions and the separate human terminal CLI. The three desktop SSH tools require a local macOS or Windows/WSLg approval dialog; they are absent from remote HTTP.

Upgrading the package or enrollment form leaves existing keys and their granted rights unchanged. To add rights, retain the old key and enroll a **distinct new key pair** with the desired selections. For example, after upgrading the package and connecting to your existing agent:

```sh
ssh-keygen -t mldsa44-ed25519 -f ~/.ssh/portal_mcp_v2 -N '' -C portal-mcp-v2
ssh-add ~/.ssh/portal_mcp_v2
~/.local/share/portal-mcp/venv/bin/openstack-portal-mcp \
  --portal https://cloud.mingyo.kim \
  --public-key "$HOME/.ssh/portal_mcp_v2.pub" --enroll-for USER_UUID
```

Use an unused filename and replace `USER_UUID` with your Profile ID. Register the new public key and signature, select the additional scopes, then change the MCP configuration's `--public-key` path to the new `.pub` file. Keep the old key until the new connection works. Continue using the same agent/socket. The installer helper automatically loads its default unencrypted `portal_mcp` and `portal_vm_mldsa44` keys; the distinct key in this manual example requires a separate manual `ssh-add` after future agent starts. Do not substitute a new identity merely to bypass a locked key during unattended setup.

### Existing personal token

For token-file authentication, issue a scoped personal token in Profile, save it in a user-owned regular file with mode `0600`, and replace `--public-key …` with `--token-file /absolute/path/to/api-token`. The adapter rereads the file on each request. Keep token values out of MCP configuration, prompts and source control.

## Tool inventory

The following table lists all 70 desktop tools (the three `ssh_session_*` tools are excluded from the 67-tool HTTP adapter) and their required portal scopes. `api_discover` needs an authenticated account without an additional named portal scope. Instructions and browser links are read operations; they do not complete the action described by the handoff.

| Tools | Required portal scopes | Effect |
| --- | --- | --- |
| `api_discover` | Authenticated account | Safe API catalogs and feature boundaries |
| `instances_list`, `instance_detail`, `instance_options` | `instances:read` | Owned VM inventory and supported sizing/access options |
| `instance_create`, `instance_start`, `instance_stop`, `instance_rename`, `instance_delete` | `instances:write` | Queue VM lifecycle operations |
| `instance_access_rules_add`, `instance_security_group_remove`, `instance_snapshot_create` | `instances:write` | Change access or create a quick snapshot |
| `operation_poll` | `operations:read` | Read an owned instance-operation status |
| `backups_list` | `backups:read` | Backup references, snapshots and policies |
| `backup_create`, `backup_policy_set`, `backup_delete` | `backups:write` | Create/delete a backup or set its cadence |
| `ssh_session_open`, `ssh_session_run`, `ssh_session_close` | `ssh:connect` | Desktop only: approved SSH sessions and exact commands, with model-visible results |
| `ssh_local_instructions`, `instance_browser_terminal` | `instances:read` | VM login key setup guide and local CLI or browser terminal access instructions |
| `apps_list`, `app_health`, `app_poll`, `app_usage`, `app_logs` | `apps:read` | Logical app state, usage and runtime event kinds |
| `app_deploy`, `app_static_site_deploy`, `app_start`, `app_stop`, `app_delete` | `apps:write` | Keyed container/static-site deployment and lifecycle |
| `app_bucket_attach`, `app_bucket_detach`, `app_tunnel_disconnect` | `apps:write` | Manage app storage binding or disconnect external access |
| `app_user_handoff` | `apps:read` | Browser entry for private endpoints, tunnel tokens or ZIP uploads |
| `quota_get` | `quota:read` | Separate instance, Apps and storage quotas/usage |
| `buckets_list`, `bucket_objects_list` | `storage:read` | Bucket usage and up to 1,000 object keys/sizes |
| `bucket_create`, `bucket_delete_empty` | `storage:write` | Create a private bucket or delete an empty one |
| `bucket_object_upload`, `bucket_object_download`, `bucket_object_delete` | `storage:write` | Transfer one object through same-origin `/s3-data/` |
| `storage_vm_attach_instructions` | `instances:read`, `storage:read` | Browser enrollment/download handoff for an owned VM |
| `storage_vm_detach`, `storage_credential_revoke` | `storage:write` | Revoke VM storage access or one binding |
| `storage_credentials_instructions`, `storage_transfer_instructions` | `storage:read` | Human credential/transfer handoffs |
| `profile_get`, `credential_management_instructions` | `profile:read` | Safe profile/token metadata or browser credential setup |
| `activity_list` | `activity:read` | Paginated instance/backup activity |
| `audit_recent`, `audit_query` | `audit:read` | Project audit history and restricted SELECT queries |
| `notifications_list` | `notifications:read` | Notification summaries and counts |
| `notifications_read_all`, `notification_delete`, `notifications_delete_all` | `notifications:write` | Mark read or dismiss notifications |
| `legacy_functions_list`, `legacy_function_invocations_list`, `legacy_function_invocation_get` | `functions:read` | Retained CPU function/invocation metadata |
| `legacy_function_delete` | `functions:write` | Delete an owned legacy function |
| `legacy_function_invocation_cancel` | `functions:invoke` | Cancel an owned queued legacy invocation |
| `legacy_gpu_jobs_list`, `legacy_gpu_job_get` | `gpu-functions:read` | Retained GPU job status |
| `legacy_gpu_job_cancel` | `gpu-functions:invoke` | Cancel an owned queued legacy GPU job |
| `legacy_fargate_services_list`, `legacy_fargate_service_get` | `fargate:read` | Retained Fargate service status |
| `legacy_fargate_service_stop`, `legacy_fargate_service_delete` | `fargate:write` | Stop/delete an owned legacy service |

Each tool publishes `readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint` and `_meta.requiredPortalScopes`. These hints describe behavior; the portal remains the authorization boundary. Tools accept resource identifiers rather than a caller-selected account or project. Returned fields use explicit allowlists, and the acting bearer is redacted if reflected upstream. The adapter does not return its private keys, bearer values, SSH grants, S3 secrets, signed URLs, raw container logs or arbitrary legacy workload response bodies. Desktop SSH command stdout/stderr is deliberately returned to the MCP client and model: review commands for sensitive output before approving them.

### Create, poll and delete an instance

Use a key with `instances:read`, `instances:write` and `operations:read`. This MCP call sequence creates a VM named **`my-first-instance`**:

```text
instance_options({})
instance_create({"name":"my-first-instance","flavor":"nano"})
operation_poll({"operation_id":"CREATE_OPERATION_UUID"})
instances_list({})
instance_delete({"instance_id":"INSTANCE_UUID","confirm_name":"my-first-instance"})
operation_poll({"operation_id":"DELETE_OPERATION_UUID"})
```

Replace each operation placeholder with the `id` returned by that mutation. Poll creation until it finishes, then obtain the VM UUID from `instances_list`. Review the VM before deleting it; `confirm_name` must exactly match its current name. Deletion is permanent. Quick snapshots may prune the oldest snapshot when the portal's three-snapshot limit is reached. Backup policies support daily, weekly or monthly cadence.

### Apps V2

`app_deploy` accepts a public digest-pinned image from docker.io, ghcr.io or quay.io, port 1024–65535, `single` or `dual` placement, and optional command/readiness settings. Each replica reserves one nano unit (0.5 vCPU/512 MiB). Optional `bucket_uri` scopes an owned `s3://bucket/prefix/`; writes and deletes default to false. Credentials reach the runtime through its private secret file.

Apps return an **app UUID**: use `app_poll`, `app_health`, `app_usage` and `app_logs` with that ID. `operation_poll` uses instance-operation IDs. `app_logs` returns timestamp/event-kind pairs, without raw container diagnostics. Stop all replicas and wait for reserved capacity to release before `app_bucket_attach` or `app_bucket_detach`.

`app_static_site_deploy` accepts caller-provided `build_zip_base64` containing public built files: at most 8 MiB compressed, 1,024 entries and 32 MiB expanded, with root `index.html`. The portal validates the archive. Reusing a site name replaces its build. Stored builds consume storage quota and persist after app deletion. For sensitive archives, use `app_user_handoff` with `static-site-upload` and upload directly in the browser. Its other purposes, `tunnel-token` and `private-endpoint`, keep Cloudflare credentials and private app URLs in the user's browser. The MCP tool can disconnect a tunnel without reading its token.

### Private objects and local downloads

All three `bucket_object_*` tools require **`storage:write`**, including download: the portal creates a signed URL through a write-scoped presign endpoint. The adapter uses that URL internally and transfers only through the configured portal's exact same-origin `/s3-data/` route. It follows no redirects and sends no portal bearer to the object data route.

`bucket_object_upload(name, key, content_base64)` accepts caller-provided strict base64, up to **1 MiB decoded**, and can overwrite an existing key. It does not read arbitrary local files. For large or sensitive uploads, use `storage_transfer_instructions` and select the file directly in the signed-in browser. Browser single-object transfers support up to 64 MiB.

For desktop downloads, create a private local directory and add its absolute path to the server arguments:

```sh
mkdir -p ~/.local/share/portal-mcp/downloads
chmod 700 ~/.local/share/portal-mcp/downloads
```

```text
--download-dir /absolute/path/to/private/downloads
```

`bucket_object_download(name, key)` saves up to 64 MiB into a new mode-`0600` file within that user-owned mode-`0700` directory. Its result contains the local filename and byte count, not object contents. A remote HTTP client should use the browser handoff for downloads; the HTTP adapter does not configure a desktop download directory. `bucket_object_delete` requires the exact key again as `confirm_key`.

`bucket_delete_empty` relies on the storage service's atomic empty-bucket check, including pending uploads. It never deletes objects to empty a bucket. Detaching a binding leaves objects intact. VM enrollment secrets download directly in the user's browser through `storage_vm_attach_instructions`. `storage_credentials_instructions` supplies an exact local API request for a human HTTP client to save credentials privately, without issuing them through MCP.

### Desktop SSH sessions

The desktop installer configures `~/.ssh/portal_vm_mldsa44.pub` for guest login. The CLI also accepts a local `--ssh-identity` path. The portal registration needs `ssh:connect`, project ownership, a running VM and an operator-verified host pin. An owner-enabled guest can accept a temporary public key for one connection within 60 seconds. That deadline applies to establishing the SSH connection. An authenticated session closes after 15 minutes of idle time or two hours total, as in Browser SSH. Command dispatch and bytes received from guest stdout or stderr reset the idle timer. Session lookups, approval dialogs, command completion without further output, and 30-second WebSocket heartbeats do not reset it. The returned `expires_in` is the remaining hard lifetime.

The first approval shows the portal, VM, reusable read commands and optional exact commands for this session. The read commands are `hostname`, `pwd`, `whoami`, `id`, `uptime`, `uname -sr`, `df -h` and `free -h`. Custom commands run once each in their approved order. With `temporary_key: true` a second dialog approves registering the local public key. If more work is needed, one supplemental approval can cover the current command and a new list in `additional_commands`. The session permits at most three dialogs in total. Cancel or timeout on that supplemental approval uses the opportunity. The user can still run authorized commands and close the connection. Command output is visible to the MCP client and the model.

```text
ssh_session_open({"instance_id":"INSTANCE_UUID","temporary_key":true,"commands":["ls -ld /var/www"]})
ssh_session_run({"session_id":"RETURNED_SESSION_ID","command":"hostname"})
ssh_session_run({"session_id":"RETURNED_SESSION_ID","command":"ls -ld /var/www"})
ssh_session_close({"session_id":"RETURNED_SESSION_ID"})
```

Reuse the returned `session_id`; reopening the same VM returns the active session. Each plan accepts up to six exact commands and 768 characters total. Each command is a printable ASCII line of at most 512 characters. The desktop permits two concurrent VM connections. Commands run as independent SSH exec requests over the same host-pinned connection and return exit status and bounded output (64 KiB per stream). Each run is limited to 60 seconds or the remaining session lifetime. A transport failure or execution timeout closes the session. The SSH tools use a local macOS dialog or a WSLg window on the Windows desktop.

### Human SSH access

`instance_browser_terminal` returns the signed-in portal terminal page when that VM reports browser SSH availability. Open it yourself; its terminal input/output remains in the browser.

For local OpenSSH, the package includes its trusted transport helper. With a hybrid key explicitly enrolled for `ssh:connect` and a guest-authorized SSH identity, run this **in your own interactive terminal**:

```sh
~/.local/share/portal-mcp/venv/bin/openstack-portal-ssh INSTANCE_UUID \
  --portal https://cloud.mingyo.kim \
  --public-key "$HOME/.ssh/portal_mcp.pub" \
  --identity "$HOME/.ssh/portal_vm_mldsa44"
```

Select the new portal `.pub` path if you enrolled a separate registration key. Unlike desktop `--ssh-identity`, the human CLI’s `--identity` names the guest private-key file. To use a separately reviewed [downloaded helper](https://cloud.mingyo.kim/downloads/portal_ssh.py), optionally pass `--helper ./portal_ssh.py`; this override must name the reviewed local regular file, owned by you or root, without a symlink or group/world write permissions. The launcher requires terminal stdin/stdout, checks discovery `v2.localSsh.enabled`, then stages its signed session and checked helper in private temporary files. It removes those files when the helper exits and preserves the helper's TLS, guest-key and pinned-host-key checks. With a personal token, run the downloaded helper directly using `connect INSTANCE_UUID --portal … --token-file /absolute/private/token --identity …`.

The live portal must enable the local relay. Selecting `ssh:connect` or installing this package does not turn it on. `ssh_local_instructions` checks the running VM and relay discovery before supplying the command. The separate launcher obtains its own short-lived authentication and grant; a retry after expiry requires a new launch. The guest must still accept your SSH key. The human launcher’s interactive terminal input/output stays in your terminal. The desktop `ssh_session_*` tools above separately return approved command output to the model. Remote HTTP offers only human SSH handoffs and has no shell execution or raw relay tool.

### Legacy and retired operations

Legacy tools retain inventory, status and supported cleanup. New CPU function deployments/invocations, new legacy GPU submissions, and legacy Fargate deployment/start are closed; additional scopes do not reopen them. New GPU submissions return HTTP 410. Backup and snapshot restore are retired and have no MCP tools. Use Apps V2 for containers and the signed-in portal's `/v2/whisper` page for transcription. Historical function responses, GPU results and Fargate logs stay outside MCP output.

### Retries and cancellation

GET API requests and keyed Apps POST/DELETE requests retry once for a transient connection failure or HTTP 429/502/503/504. For `app_deploy`, `app_static_site_deploy`, `app_start`, `app_stop` and `app_delete`, reuse the **same idempotency key and unchanged inputs** after an uncertain result. A changed request under the same key conflicts.

Unkeyed mutations, including VM creation/actions, backup creation and bucket creation, are not automatically retried. Inspect inventory and existing operations before repeating them after a timeout. Direct object transfers are not automatically retried; check the object before repeating an upload/delete. Repeating a download creates another local file. An idempotency hint does not promise automatic retries. MCP cancellation can occur while a bounded request finishes and does not prove rollback.

## Embed the SSH tools in another MCP

The `ssh_mcp` module registers just the three local SSH session tools on a standard MCP server. A trusted provider supplies its HTTPS origin, credential loader and grant issuer. The engine validates the issued grant, pins the host key, manages the local approval budget and reuses the SSH connection. The included OpenStack adapter is `portal_mcp_openstack.ssh_provider(portal)`. The default CLI also registers the portal's inventory and workload tools.

```python
from mcp.server.fastmcp import FastMCP
from ssh_mcp import SessionProvider, Sessions, register_ssh_tools

# Application-provided callbacks, fixed by local configuration.
provider = SessionProvider("https://portal.example", load_credential, issue_grant)
sessions = Sessions(provider, "/home/alex/.ssh/guest.pub")
server = FastMCP("VM SSH")
register_ssh_tools(server, lambda: sessions)
try:
    server.run(transport="stdio")
finally:
    sessions.shutdown()
```

`issue_grant(instance_id, credential, *, guest_public_key=None)` authorizes the current account and returns `id`, `grantToken`, `expiresAt`, `username`, `hostKeyAlias`, `knownHostsLine` and `websocketPath`. For temporary registration it also returns `guestKeyRegistered: true`. The alias is `instance-<UUID>`, and the pin contains exactly that alias and one verified host public key. The authenticated relay uses `/ws/local-ssh` on the configured origin. The **openstack-vm-ssh-relay** repository owns the server-side gateway, brokers and optional VM key-lease helper. In an OpenStack portal, Browser SSH uses the shared broker’s terminal mode and the MCP relay uses its raw SSH mode. The **browser-ssh** repository owns the browser UI, its gateway and broker client. A desktop MCP installation needs the client package and its local SSH keys. The service embedding it owns identity verification, atomic single-use grants, route selection, host-key enrollment and revocation.

## Shared factory and HTTP adapter

```python
Portal(base_url, token_file=None, *, public_key=None, expected_user_id=None,
       allow_loopback_http=False, download_dir=None)
build_server(portal_provider, *, authorize_tool=None, desktop_sessions=None, **server_options)
```

`build_server` returns an SDK `FastMCP`. Its default catalog contains 67 tools; the local CLI supplies `desktop_sessions` to add the three desktop SSH tools. The HTTP adapter leaves this unset. Its synchronous `authorize_tool(tool_name)` runs before `portal_provider()` in the request context; blocking API work then moves to a thread. `TOOL_SCOPES` is the adapter's authoritative scope mapping. Guard/provider errors use fixed messages without credential details.

For HTTP-bound subjects, `expected_user_id` checks `/api/profile` with the exact credential used for the requested operation. This needs `profile:read` in addition to the tool's portal scopes and prevents a mismapped or rotated file from switching accounts. Use a dedicated per-user credential, never a shared operator credential. The [HTTP adapter](HTTP.md) separately enforces OAuth identity and `mcp:read`/`mcp:write`. Its request limit accommodates an 8 MiB static ZIP after base64 encoding plus JSON overhead; configure matching ingress body limits as described there.

## Test

```sh
~/.local/share/portal-mcp/venv/bin/python -m unittest discover -s tests -v
```

The package tests use local fixtures, disposable keys and the official SDK client for stdio and Streamable HTTP. SSH launcher tests mock authentication and helper execution. The included `tests/test_relay_e2e.py` suite uses loopback networking. It exercises the desktop tools with a real TLS WebSocket, disposable SSH agents and a local OpenSSH server. It simulates the native approval dialog and shortens the session lifetime to test expiration. The tested MCP protocol version is `2025-11-25`.

Linux CI builds checksum-pinned hybrid OpenSSH clients and a fixture-only server, then sets `PORTAL_TEST_OPENSSH_DIR` and `PORTAL_TEST_OPENSSH_AGENT_DIR` so hybrid key and certificate integration tests execute. It also tests an installed wheel outside the source tree. Native macOS smoke compiles the approval AppleScript without displaying it; native Windows PowerShell smoke exercises the installer using fake WSL and Codex commands. These checks do not establish live desktop approval, Homebrew setup or a working WSLg installation. All SSH server configuration and keys in the integration suite are disposable fixtures.

## License

Apache License 2.0. [License text](LICENSE)
