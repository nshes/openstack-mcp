#!/usr/bin/env python3
"""Local OpenSSH over a project-authorized portal relay. Standard library only."""

import argparse
import base64
import datetime
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import select
import shlex
import socket
import ssl
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import uuid

MAX_FRAME = 1024 * 1024
HEARTBEAT_INTERVAL = 30
PUBLIC_KEY_TYPES = (
    "ssh-ed25519", "ssh-mldsa44-ed25519", "ssh-rsa",
    "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521",
)


class Denied(ValueError):
    def __init__(self, message, *, http_status=None):
        super().__init__(message)
        self.http_status = http_status


def private_json_or_token(path, as_json=False):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd) as source:
        info = os.fstat(source.fileno())
        if (
            info.st_uid != os.getuid()
            or stat.S_IMODE(info.st_mode) & 0o077
            or not stat.S_ISREG(info.st_mode)
            or info.st_size > 16384
        ):
            raise Denied(
                "Credential file must be user-owned, regular and private (0600)."
            )
        value = source.read()
    return json.loads(value) if as_json else value.strip()


def origin(raw):
    if any(ord(character) <= 32 or ord(character) == 127 for character in raw):
        raise Denied("Invalid portal origin.")
    parsed = urllib.parse.urlsplit(raw)
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username
        or parsed.password
        or parsed.query
        or parsed.fragment
        or parsed.path not in ("", "/")
    ):
        raise Denied("Portal must be a verified HTTPS origin without a path.")
    return parsed


def bearer(token):
    if (
        not token
        or len(token) > 8192
        or any(ord(c) < 33 or ord(c) > 126 for c in token)
    ):
        raise Denied("Invalid local API token.")
    return "Bearer " + token


def canonical_public_key(raw):
    try:
        text = raw.decode("ascii") if isinstance(raw, bytes) else raw
        text = text.strip()
        if len(text) > 16384 or any(ord(c) < 32 or ord(c) > 126 for c in text):
            raise ValueError()
        fields = text.split()
        if len(fields) < 2 or fields[0] not in PUBLIC_KEY_TYPES:
            raise ValueError()
        blob = base64.b64decode(fields[1], validate=True)
        size = struct.unpack(">I", blob[:4])[0]
        if not 8 <= len(blob) <= 8192 or blob[4:4 + size].decode("ascii") != fields[0] or len(blob) <= 4 + size:
            raise ValueError()
        return fields[0] + " " + base64.b64encode(blob).decode("ascii")
    except (ValueError, TypeError, AttributeError, UnicodeError, struct.error):
        raise Denied("Select one OpenSSH public identity, never a private key.") from None


def _unique_object(pairs):
    value = dict(pairs)
    if len(value) != len(pairs):
        raise Denied("Ambiguous SSH grant.")
    return value


def grant(portal, instance, token, cafile=None, *, guest_public_key=None):
    parsed = origin(portal)
    payload = {} if guest_public_key is None else {"guestPublicKey": canonical_public_key(guest_public_key)}
    connection = http.client.HTTPSConnection(
        parsed.hostname,
        parsed.port or 443,
        timeout=20,
        context=ssl.create_default_context(cafile=cafile),
    )
    try:
        connection.request(
            "POST",
            "/api/v2/instances/" + instance + "/ssh-grants",
            body=json.dumps(payload).encode("ascii"),
            headers={
                "Authorization": bearer(token),
                "Content-Type": "application/json",
            },
        )
        response = connection.getresponse()
        if response.status != 200 and response.status != 201:
            raise Denied(
                "Portal rejected SSH access (HTTP " + str(response.status) + ").",
                http_status=response.status,
            )
        body = response.read(16385)
        if len(body) > 16384:
            raise Denied("Oversized SSH grant.")
        return validate_grant(json.loads(body, object_pairs_hook=_unique_object), instance,
                              temporary_key=guest_public_key is not None)
    finally:
        connection.close()


def validate_grant(value, instance, *, temporary_key=False):
    if not isinstance(value, dict):
        raise Denied("Invalid SSH grant.")
    if temporary_key and value.get("guestKeyRegistered") is not True:
        raise Denied("Temporary guest key registration was not confirmed.")
    if value.get("websocketPath") != "/ws/local-ssh":
        raise Denied("Unexpected relay path.")
    alias = "instance-" + str(uuid.UUID(instance))
    if value.get("hostKeyAlias") != alias:
        raise Denied("Host key identity mismatch.")
    line = value.get("knownHostsLine", "")
    fields = line.split(" ")
    if len(fields) != 3 or fields[0] != alias or any(c in line for c in "\r\n\x00"):
        raise Denied("Exactly one instance-scoped host pin is required.")
    if fields[1] not in PUBLIC_KEY_TYPES:
        raise Denied("Unsupported host key type.")
    blob = base64.b64decode(fields[2], validate=True)
    if len(blob) < 8 or len(blob) > 8192:
        raise Denied("Invalid host key.")
    size = struct.unpack(">I", blob[:4])[0]
    if blob[4 : 4 + size].decode("ascii") != fields[1]:
        raise Denied("Host key encoding mismatch.")
    if not re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", value.get("username", "")):
        raise Denied("Invalid SSH username.")
    str(uuid.UUID(value["id"]))
    if (
        not isinstance(value.get("grantToken"), str)
        or not 16 <= len(value["grantToken"]) <= 8192
    ):
        raise Denied("Invalid grant token.")
    expiry = datetime.datetime.fromisoformat(value["expiresAt"].replace("Z", "+00:00"))
    now = datetime.datetime.now(datetime.timezone.utc)
    if expiry.tzinfo is None or not now < expiry <= now + datetime.timedelta(seconds=60 if temporary_key else 300):
        raise Denied("Grant expired or has excessive validity.")
    return value


class WebSocket:
    def __init__(self, portal, path, token, cafile=None):
        parsed = origin(portal)
        context = ssl.create_default_context(cafile=cafile)
        self.socket = socket.create_connection((parsed.hostname, parsed.port or 443), timeout=20)
        try:
            self.socket = context.wrap_socket(self.socket, server_hostname=parsed.hostname)
            self.lock = threading.Lock()
            nonce = base64.b64encode(secrets.token_bytes(16)).decode()
            request = (
                "GET "
                + path
                + " HTTP/1.1\r\nHost: "
                + parsed.netloc
                + "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: "
                + nonce
                + "\r\nSec-WebSocket-Version: 13\r\nAuthorization: "
                + bearer(token)
                + "\r\n\r\n"
            )
            self.socket.sendall(request.encode("ascii"))
            headers = b""
            while not headers.endswith(b"\r\n\r\n"):
                headers += self.read(1)
                if len(headers) > 16384:
                    raise Denied("Oversized WebSocket handshake.")
            lines = headers.split(b"\r\n")
            status = lines[0].decode("ascii").split(" ", 2)
            if len(status) < 2 or not re.fullmatch(r"[1-5][0-9]{2}", status[1]):
                raise Denied("Invalid WebSocket response.")
            if status[1] != "101":
                raise Denied("Relay WebSocket upgrade rejected (HTTP " + status[1] + ").",
                             http_status=int(status[1]))
            if status[0] != "HTTP/1.1":
                raise Denied("Invalid WebSocket response.")
            values = {}
            for line in lines[1:]:
                if b":" in line:
                    key, value = line.split(b":", 1)
                    key = key.lower()
                    if key in {b"sec-websocket-protocol", b"sec-websocket-extensions"}:
                        raise Denied("Unrequested WebSocket negotiation.")
                    if key not in {b"upgrade", b"connection", b"sec-websocket-accept"}:
                        continue
                    key, value = key.decode("ascii"), value.decode("ascii").strip()
                    if key == "connection" and key in values:
                        values[key] += "," + value
                    else:
                        if key in values:
                            raise Denied("Duplicate WebSocket handshake header.")
                        values[key] = value
            expected = base64.b64encode(
                hashlib.sha1(
                    (nonce + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()
                ).digest()
            ).decode()
            if (
                values.get("sec-websocket-accept") != expected
                or values.get("upgrade", "").lower() != "websocket"
                or "upgrade"
                not in {
                    value.strip().lower()
                    for value in values.get("connection", "").split(",")
                }
            ):
                raise Denied("Relay WebSocket authentication failed.")
            self.socket.settimeout(25)  # admission deadline until the grant is redeemed
        except BaseException:
            self.socket.close()
            raise

    def read(self, length):
        result = b""
        while len(result) < length:
            chunk = self.socket.recv(length - len(result))
            if not chunk:
                raise EOFError()
            result += chunk
        return result

    def send(self, opcode, body=b""):
        if len(body) > MAX_FRAME:
            raise Denied("Frame too large.")
        size = len(body)
        mask = secrets.token_bytes(4)
        head = (
            bytes([0x80 | opcode, 0x80 | size])
            if size < 126
            else (
                bytes([0x80 | opcode, 0xFE]) + struct.pack(">H", size)
                if size < 65536
                else bytes([0x80 | opcode, 0xFF]) + struct.pack(">Q", size)
            )
        )
        masked = bytes(value ^ mask[index % 4] for index, value in enumerate(body))
        with self.lock:
            self.socket.sendall(head + mask + masked)

    def receive(self):
        first, second = self.read(2)
        if first & 0x70 or second & 0x80:
            raise Denied("Unsupported WebSocket framing.")
        opcode = first & 15
        size = second & 127
        if size == 126:
            size = struct.unpack(">H", self.read(2))[0]
        elif size == 127:
            size = struct.unpack(">Q", self.read(8))[0]
        if size > MAX_FRAME or opcode >= 8 and (size > 125 or not first & 0x80):
            raise Denied("Invalid WebSocket frame.")
        return opcode, bool(first & 0x80), self.read(size)

    def close(self):
        self.socket.close()


def relay(session_file):
    session = private_json_or_token(session_file, True)
    reporting = session.get("reportStage") is True
    stage_path = Path(session_file).with_name("relay-stage")
    if reporting:
        info = stage_path.parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) & 0o077:
            raise Denied("Relay stage directory must be user-owned and private.")

    def report(stage):
        if reporting:
            fd = os.open(stage_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
            with os.fdopen(fd, "w") as output:
                output.write(stage)

    report("upgrade")
    try:
        ws = WebSocket(
            session["portal"],
            "/ws/local-ssh",
            private_json_or_token(session["tokenFile"]),
            session.get("caFile"),
        )
    except Denied as error:
        if type(error.http_status) is int and 100 <= error.http_status <= 599:
            report("http-" + str(error.http_status))
        raise
    try:
        report("redeem")
        ws.send(
            1,
            json.dumps(
                {
                    "grantId": session["grant"]["id"],
                    "grantToken": session["grant"]["grantToken"],
                }
            ).encode(),
        )
        opcode, final, body = ws.receive()
        if opcode != 1 or not final or len(body) > 16384:
            raise Denied("Invalid relay acknowledgement.")
        ready = json.loads(body)
        if (
            ready.get("type") != "ready"
            or ready.get("grantId") != session["grant"]["id"]
        ):
            raise Denied("SSH grant was not accepted.")
        ws.socket.settimeout(15 * 60)
        report("ready")

        def upstream():
            try:
                next_ping = time.monotonic() + HEARTBEAT_INTERVAL
                while True:
                    wait = next_ping - time.monotonic()
                    if wait <= 0:
                        # A WebSocket ping checks liveness without writing to the guest SSH stream.
                        ws.send(9)
                        next_ping = time.monotonic() + HEARTBEAT_INTERVAL
                        continue
                    if not select.select([0], [], [], wait)[0]:
                        continue
                    data = os.read(0, 32768)
                    if not data:
                        break
                    ws.send(2, data)
                ws.send(8)
            except (OSError, ValueError):
                ws.close()

        threading.Thread(target=upstream, daemon=True).start()
        fragmented = False
        received_data = False
        while True:
            opcode, final, body = ws.receive()
            if opcode == 8:
                return
            if opcode == 9:
                ws.send(10, body)
                continue
            if opcode == 10:
                continue
            if opcode == 2 and not fragmented:
                fragmented = not final
            elif opcode == 0 and fragmented:
                fragmented = not final
            else:
                raise Denied("Unexpected relay message.")
            if body and not received_data:
                report("ssh-data")
                received_data = True
            sys.stdout.buffer.write(body)
            sys.stdout.buffer.flush()
    finally:
        ws.close()


def ssh_command(granted, identity, known_hosts, session_file):
    # OpenSSH expands percent tokens inside ProxyCommand even when shell-quoted.
    proxy = shlex.join(
        [
            sys.executable,
            str(Path(__file__).resolve()),
            "proxy",
            "--session-file",
            str(session_file),
        ]
    ).replace("%", "%%")
    command = [
        "/usr/bin/ssh",
        "-F",
        "/dev/null",
        "-i",
        str(identity),
        "-o",
        "IdentitiesOnly=yes",
        "-o",
        "PreferredAuthentications=publickey",
        "-o",
        "PasswordAuthentication=no",
        "-o",
        "KbdInteractiveAuthentication=no",
        "-o",
        "IdentityAgent=none",
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        "UserKnownHostsFile=" + str(known_hosts),
        "-o",
        "GlobalKnownHostsFile=/dev/null",
        "-o",
        "HostKeyAlias=" + granted["hostKeyAlias"],
        "-o",
        "UpdateHostKeys=no",
        "-o",
        "VerifyHostKeyDNS=no",
        "-o",
        "ClearAllForwardings=yes",
        "-o",
        "ForwardAgent=no",
        "-o",
        "ForwardX11=no",
        "-o",
        "PermitLocalCommand=no",
        "-o",
        "ControlMaster=no",
        "-o",
        "ControlPath=none",
        "-o",
        "ProxyCommand=" + proxy,
        granted["username"] + "@" + granted["hostKeyAlias"],
    ]
    if granted["knownHostsLine"].split(" ")[1] == "ssh-mldsa44-ed25519":
        command[-1:-1] = ["-o", "HostKeyAlgorithms=ssh-mldsa44-ed25519"]
    return command


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="action", required=True)
    connect = actions.add_parser("connect")
    connect.add_argument("instance", type=lambda value: str(uuid.UUID(value)))
    connect.add_argument("--portal", required=True)
    connect.add_argument("--token-file", required=True)
    connect.add_argument("--identity", required=True)
    connect.add_argument("--ca-file")
    proxy = actions.add_parser("proxy")
    proxy.add_argument("--session-file", required=True)
    args = parser.parse_args()
    if args.action == "proxy":
        relay(args.session_file)
        return
    token_path = str(Path(args.token_file).expanduser().resolve())
    identity = Path(args.identity).expanduser().resolve()
    if not identity.is_file():
        raise Denied("Local SSH private key not found.")
    ca = str(Path(args.ca_file).expanduser().resolve()) if args.ca_file else None
    granted = grant(args.portal, args.instance, private_json_or_token(token_path), ca)
    with tempfile.TemporaryDirectory(prefix="portal-ssh-") as directory:
        folder = Path(directory)
        known = folder / "known_hosts"
        session = folder / "session.json"
        known.write_text(granted["knownHostsLine"] + "\n")
        known.chmod(0o600)
        session.write_text(
            json.dumps(
                {
                    "portal": args.portal,
                    "tokenFile": token_path,
                    "grant": granted,
                    "caFile": ca,
                }
            )
        )
        session.chmod(0o600)
        # Validate complete OpenSSH key encoding before launching the transport.
        subprocess.run(
            ["/usr/bin/ssh-keygen", "-l", "-f", str(known)],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        raise SystemExit(
            subprocess.call(ssh_command(granted, identity, known, session))
        )


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, EOFError, KeyError, subprocess.SubprocessError):
        print(
            "Portal SSH failed: verify access, the operator-pinned host key, and local credential files.",
            file=sys.stderr,
        )
        sys.exit(1)
