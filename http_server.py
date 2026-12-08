"""OAuth-protected, loopback-bound Streamable HTTP transport for the portal MCP tools."""

import argparse
import asyncio
import hashlib
import json
import logging
import os
from pathlib import Path
import stat
import time
from urllib.parse import urlsplit
from uuid import UUID

import httpx
import uvicorn
from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.auth.provider import AccessToken
from mcp.server.auth.routes import create_protected_resource_routes
from mcp.server.auth.settings import AuthSettings
from mcp.server.transport_security import TransportSecuritySettings

from portal_mcp import Portal, TOOL_SCOPES, build_server
from portal_mcp_workloads import MAX_BUILD_BYTES

READ = "mcp:read"
WRITE = "mcp:write"
AUDIT = logging.getLogger("portal_mcp.authorization")


def checked_url(value, allow_loopback=False):
    url = urlsplit(value)
    if (
        not url.hostname
        or url.username is not None
        or url.password is not None
        or url.query
        or url.fragment
        or any(ord(c) <= 32 for c in value)
    ):
        raise ValueError("Expected an absolute service URL")
    if url.scheme != "https" and not (
        allow_loopback and url.scheme == "http" and url.hostname == "127.0.0.1"
    ):
        raise ValueError("Service URLs require HTTPS")
    return url


def binding_name(issuer, subject):
    return hashlib.sha256((issuer + "\0" + subject).encode("utf-8")).hexdigest() + ".token"


def private_secret(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise ValueError("Introspection credential must be private and service-owned")
        raw = stream.read(4097)
    secret = raw.rstrip(b"\r\n")
    if not secret or len(raw) > 4096 or any(c < 32 or c == 127 for c in secret):
        raise ValueError("Invalid introspection credential")
    return secret.decode("utf-8")


class IntrospectionVerifier:
    def __init__(self, issuer, resource, endpoint, client_id, secret_file, *, allow_loopback=False):
        for value in (issuer, resource, endpoint):
            checked_url(value, allow_loopback)
        self.issuer, self.resource, self.endpoint = issuer, resource, endpoint
        self.client_id, self.secret_file = client_id, secret_file

    async def verify_token(self, token):
        if not token or len(token) > 8192 or token.startswith("mgy_"):
            return None
        try:
            auth = httpx.BasicAuth(self.client_id, private_secret(self.secret_file))
            async with httpx.AsyncClient(
                auth=auth, trust_env=False, follow_redirects=False, timeout=5
            ) as client:
                async with asyncio.timeout(5):
                    async with client.stream(
                        "POST", self.endpoint, data={"token": token, "token_type_hint": "access_token"}
                    ) as response:
                        if response.status_code != 200:
                            return None
                        body = bytearray()
                        async for chunk in response.aiter_bytes():
                            if len(body) + len(chunk) > 16384:
                                return None
                            body.extend(chunk)
            data = json.loads(body)
            if (
                not isinstance(data, dict)
                or data.get("active") is not True
                or data.get("iss") != self.issuer
            ):
                return None
            audience = data.get("aud")
            if not (
                audience == self.resource or isinstance(audience, list) and self.resource in audience
            ):
                return None
            now = time.time()
            if type(data.get("exp")) is not int or data["exp"] <= now:
                return None
            if "nbf" in data and (type(data["nbf"]) is not int or now < data["nbf"]):
                return None
            for key in ("sub", "client_id", "scope", "portal_user_id"):
                if (
                    not isinstance(data.get(key), str)
                    or not 0 < len(data[key]) <= 1024
                    or "\0" in data[key]
                ):
                    return None
            return AccessToken(
                token=token,
                scopes=data["scope"].split(),
                client_id=data["client_id"],
                subject=data["sub"],
                resource=self.resource,
                expires_at=data["exp"],
                claims={"portal_user_id": str(UUID(data["portal_user_id"]))},
            )
        except (httpx.HTTPError, OSError, ValueError, RecursionError):
            return None


def make_app(verifier, portal_url, bindings, *, allow_loopback=False):
    public = checked_url(verifier.resource, allow_loopback)
    checked_url(portal_url, allow_loopback)
    if public.path != "/mcp":
        raise ValueError("Use the public resource URL ending in /mcp")
    bindings = Path(bindings)
    info = bindings.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise ValueError("Portal credential directory must be private and service-owned")

    def portal():
        actor = get_access_token()
        if (
            actor is None
            or not actor.subject
            or not actor.claims
            or not actor.claims.get("portal_user_id")
        ):
            raise ValueError("MCP authentication required")
        token_path = bindings / binding_name(verifier.issuer, actor.subject)
        return Portal(
            portal_url,
            token_path,
            expected_user_id=actor.claims["portal_user_id"],
            allow_loopback_http=allow_loopback,
        )

    def authorize(tool):
        actor = get_access_token()
        write = any(not scope.endswith(":read") for scope in TOOL_SCOPES[tool])
        if actor is None or READ not in actor.scopes or (write and WRITE not in actor.scopes):
            if actor and actor.claims:
                AUDIT.warning("MCP scope denied account=%s tool=%s", actor.claims.get("portal_user_id"), tool)
            raise PermissionError("Insufficient MCP scope")

    auth = AuthSettings(
        issuer_url=verifier.issuer,
        resource_server_url=verifier.resource,
        validate_token_resource=True,
        required_scopes=[READ],
    )
    server = build_server(
        portal,
        authorize_tool=authorize,
        token_verifier=verifier,
        auth=auth,
        stateless_http=True,
        json_response=True,
        max_request_body_size=4 * ((MAX_BUILD_BYTES + 2) // 3) + 64 * 1024,
        transport_security=TransportSecuritySettings(
            enable_dns_rebinding_protection=True,
            allowed_hosts=[public.netloc],
            allowed_origins=[public.scheme + "://" + public.netloc],
        ),
    )
    app = server.streamable_http_app()
    # Advertise the optional write scope without requiring it for initialize/list/read.
    metadata = create_protected_resource_routes(
        resource_url=auth.resource_server_url,
        authorization_servers=[auth.issuer_url],
        scopes_supported=[READ, WRITE],
    )
    for route in metadata:
        for index, old in enumerate(app.router.routes):
            if old.path == route.path:
                app.router.routes[index] = route
                break
    return app


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--issuer", required=True, help="OAuth authorization server issuer")
    parser.add_argument(
        "--binding-name", metavar="SUBJECT", help="print the credential filename for a verified subject"
    )
    parser.add_argument("--resource", help="canonical public HTTPS URL ending in /mcp")
    parser.add_argument("--introspection-url")
    parser.add_argument("--introspection-client")
    parser.add_argument("--introspection-secret-file", type=Path)
    parser.add_argument("--portal-url")
    parser.add_argument("--bindings", type=Path)
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()
    if args.binding_name:
        checked_url(args.issuer)
        print(binding_name(args.issuer, args.binding_name))
        return
    if not all(
        (
            args.resource,
            args.introspection_url,
            args.introspection_client,
            args.introspection_secret_file,
            args.portal_url,
            args.bindings,
        )
    ):
        parser.error("supply the resource, introspection settings, portal URL and bindings directory")
    verifier = IntrospectionVerifier(
        args.issuer,
        args.resource,
        args.introspection_url,
        args.introspection_client,
        args.introspection_secret_file,
    )
    uvicorn.run(
        make_app(verifier, args.portal_url, args.bindings),
        host="127.0.0.1",
        port=args.port,
        proxy_headers=False,
        access_log=False,
    )


if __name__ == "__main__":
    main()
