# Remote OpenStack MCP

Version 0.5.2 exposes [67 tools and portal scope requirements](README.md#tool-inventory) over Streamable HTTP at a canonical HTTPS URL ending in `/mcp`. Each caller is bound to a dedicated personal portal credential. The three desktop-only `ssh_session_open`, `ssh_session_run` and `ssh_session_close` tools are not registered in this HTTP adapter. For a single user's desktop, [stdio setup](README.md) supports an enrolled hybrid key or a personal token and can save object downloads on that user's computer.

On a POSIX ingress host with Python 3.11+, install from a reviewed [source release](README.md#install) or the corresponding wheel into a private virtual environment:

```sh
umask 077
python3 -m venv .venv
.venv/bin/python -m pip install .
```

For a wheel, replace the last command with `.venv/bin/python -m pip install /absolute/path/openstack_portal_mcp-0.5.2-py3-none-any.whl`. Both distributions include `openstack-portal-http`; the wheel needs no separate `http_server.py` download. `requirements.txt` remains available in the source distribution for SDK-only development environments.

## Identity provider

Configure an OAuth authorization server for MCP clients using authorization-code flow with PKCE. Register the exact resource URL, including `/mcp`. Every MCP request requires `mcp:read`. Require **both `mcp:read` and `mcp:write`** for tools whose portal scopes include a non-read permission, including `functions:invoke` and `gpu-functions:invoke` cancellation tools. The adapter treats `:invoke` as write authorization even though its name does not end in `:write`.

This also means `bucket_object_download` needs `mcp:write`: all three object tools first call the portal's write-scoped presign endpoint. Portal scopes remain a separate check; OAuth `mcp:write` does not grant `storage:write`, `apps:write` or other portal rights. Read-only browser/instruction handoffs use their listed read scopes and do not perform the proposed action.

Configure a confidential resource-server client for token introspection with HTTP Basic authentication. The issuer must provide OAuth client/server metadata compatible with its MCP clients. [MCP authorization](https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization) · [Token introspection](https://www.rfc-editor.org/rfc/rfc7662)

For an active token, the issuer's HTTPS introspection response must contain these fields. The example uses a fictional subject and account:

```json
{
  "active": true,
  "iss": "https://identity.example.org",
  "aud": "https://mcp.example.org/mcp",
  "sub": "immutable-identity-subject",
  "client_id": "desktop",
  "exp": 1893456000,
  "scope": "mcp:read",
  "portal_user_id": "9df34924-b2c3-414c-8950-70b526e6a953"
}
```

For authorized writes, the `scope` value includes `mcp:read mcp:write`. `portal_user_id` is the immutable UUID from the portal's authenticated `GET /api/profile`. A trusted identity administrator or verified account-linking flow assigns this claim. The adapter checks issuer, audience, subject, client ID, expiry and optional `nbf` for each request. Introspection has a five-second network timeout; an unavailable issuer or invalid token denies access.

## Bind an account

1. As the portal user, issue a dedicated personal token with `profile:read` plus the desired [tool scopes](README.md#tool-inventory). `profile:read` is required even for a tool that otherwise only needs another scope, because the adapter verifies the account binding on every operation. Keep the token value outside the model.
2. Create a service-owned private bindings directory with mode `0700`. Compute the credential filename using the verified issuer and subject:

   ```sh
   .venv/bin/openstack-portal-http --issuer https://identity.example.org --binding-name immutable-identity-subject
   ```

3. Provision that user's portal token into the computed filename inside the bindings directory, with mode `0600`, through the operator's secret delivery channel. Store the introspection client secret in a separate service-owned mode-`0600` file outside that directory. Keep secrets out of shell arguments, logs and source control.
4. On each tool call, the adapter resolves the subject's credential and checks `/api/profile` against the UUID asserted by the issuer. It uses the same credential for that check and the requested portal operation. A mismatched binding fails before the operation. Rotate files by atomic replacement; revoke the portal token and remove the binding to withdraw access.

Use one credential per caller. A shared operator token would defeat the account boundary. Hybrid MCP key enrollment and its 23 selectable scopes are described in the [desktop guide](README.md#scopes-and-upgrading-an-existing-key); the HTTP adapter uses the explicitly provisioned per-user token files above. Neither approach grants token-management access through an MCP tool.

## Run on the ingress host

Use the installed entrypoint from that virtual environment (the source entry `python http_server.py` remains available for development):

```sh
.venv/bin/openstack-portal-http \
  --issuer https://identity.example.org \
  --resource https://mcp.example.org/mcp \
  --introspection-url https://identity.example.org/oauth/introspect \
  --introspection-client portal-mcp \
  --introspection-secret-file /etc/portal-mcp/introspection.secret \
  --bindings /var/lib/portal-mcp/bindings \
  --portal-url https://cloud.mingyo.kim \
  --port 8765
```

The listener binds to `127.0.0.1`. Route `/mcp` and `/.well-known/oauth-protected-resource/mcp` from the configured public TLS origin to it. Preserve Host, Authorization, Origin and MCP request headers. The adapter checks the public Host and browser Origin, serves stateless JSON responses, and advertises the issuer through its unauthenticated challenge and protected-resource metadata. Keep request bodies, bearer headers and tool arguments out of ingress logs. [MCP transports](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports)

## Objects, handoffs and local terminals

Object transfers require the portal to issue signed URLs for its exact same-origin `/s3-data/` route. The adapter rejects another origin/path or a redirect. Signed URLs stay internal and the data request carries no portal bearer. Upload, download and deletion all require the bound portal token's `storage:write` and the caller's OAuth `mcp:write`.

`bucket_object_upload` accepts caller-provided `content_base64`, up to 1 MiB decoded. `app_static_site_deploy` accepts an 8 MiB decoded ZIP. The adapter caps the entire MCP request at **11,250,348 bytes**: the base64 size of an 8 MiB ZIP plus 64 KiB for JSON overhead. Configure the public ingress to accept at least this size; a 12 MiB body limit accommodates it. The per-tool decoded limits still apply. Use browser handoffs for larger or sensitive uploads.

`bucket_object_download` writes to an explicitly configured private desktop `--download-dir`; this HTTP adapter does not configure one and cannot download to the remote caller's computer. Use `storage_transfer_instructions` to open the signed-in portal's browser controls instead. Browser single-object transfers support up to 64 MiB. Object contents and signed URLs remain in that user's browser. Exact-key confirmation is required for `bucket_object_delete`.

`app_user_handoff` opens the portal for private app endpoints, Cloudflare Tunnel token entry or static ZIP upload. `storage_vm_attach_instructions` keeps private enrollment downloads in the user's browser. `storage_credentials_instructions` prepares a local API request that the user executes and saves privately. These tools return a handoff, not a completed mutation or secret.

`instance_browser_terminal` returns the portal terminal page for the user to open. Call `ssh_local_instructions({})` for desktop and guest key setup. The desktop installer creates separate portal and guest hybrid keys without passphrases when absent, preserves existing keys and loads both into its dedicated agent; existing encrypted keys already loaded in that agent are reused. The installer and `ensure-agent.sh` fail with a diagnostic for a locked or unavailable on-disk key, without terminal or GUI passphrase prompts or replacement of an existing registered identity. Do not request a passphrase in unattended setup. Guest registration and each desktop SSH command still require explicit approval. With a VM UUID, it also supplies connection instructions after checking the running instance and `v2.localSsh.enabled`. A separately installed `openstack-portal-ssh` launcher runs in the user's interactive terminal with the bundled helper (or an explicit reviewed `--helper` override), enrolled `--public-key` and guest private `--identity`; see the [SSH example](README.md#human-ssh-access). Its token/grant exchange and interactive terminal input/output stay outside MCP. Local stdio separately offers three desktop SSH tools using a locally approved command plan on macOS or Windows/WSLg; their approved stdout/stderr is model-visible. Those tools are unavailable through HTTP. Enabling a key's `ssh:connect` scope does not activate a disabled relay. User-managed Apps tunnels are also independent of the platform MCP endpoint.

Legacy CPU/GPU/Fargate tools provide retained status and supported cleanup; they do not reopen retired deployment, invocation or submission paths. Backup/snapshot restore is retired. Raw workload responses, container logs, guest secrets, tunnel tokens, bearer values and S3 credentials are not MCP output.

## Retry behavior and validation

GET portal API requests and Apps POST/DELETE requests with an idempotency key retry once on a transient connection failure or HTTP 429/502/503/504. Reuse the same key and unchanged inputs for app deployment, static deployment, start, stop and delete after an uncertain result. Other mutations are not automatically retried; inspect inventory and existing operations before repeating them. Object data transfers are not automatically retried. A client timeout or MCP cancellation does not prove that a mutation rolled back.

Run the isolated suite from this directory:

```sh
python -m unittest discover -s tests -v
```

The HTTP integration tests use the official SDK client and local listeners with disposable introspection/portal fixtures. Launcher tests mock authentication and helper execution. These tests do not establish production writes, real issuer consent or live SSH relay availability. A deployment's acceptance checks must use its chosen issuer, HTTPS ingress and authorized account permissions.
