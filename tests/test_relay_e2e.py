import asyncio
import base64
import datetime
import getpass
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import shutil
import select
import socket
import ssl
import sys
import struct
import subprocess
import tempfile
import threading
import time
import unittest
import uuid
from unittest.mock import patch

import portal_ssh_transport as helper
INSTANCE = str(uuid.uuid4())
GRANT = str(uuid.uuid4())
TOKEN = "local-test-token-" + "a" * 32
SECRET = "one-use-fixture-grant-token"


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def grant_value(key):
    return {
        "id": GRANT,
        "grantToken": SECRET,
        "expiresAt": (
            datetime.datetime.now(datetime.timezone.utc)
            + datetime.timedelta(seconds=60)
        ).isoformat(),
        "websocketPath": "/ws/local-ssh",
        "username": getpass.getuser(),
        "hostKeyAlias": "instance-" + INSTANCE,
        "knownHostsLine": "instance-" + INSTANCE + " " + " ".join(key.split()[:2]),
    }


class TrustTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        subprocess.run(
            [
                "ssh-keygen",
                "-q",
                "-t",
                "ed25519",
                "-N",
                "",
                "-f",
                str(self.root / "host"),
            ],
            check=True,
        )
        self.key = (self.root / "host.pub").read_text()
        self.valid = grant_value(self.key)

    def test_only_authoritative_single_instance_pin_and_fixed_relay(self):
        self.assertEqual(self.valid, helper.validate_grant(self.valid, INSTANCE))
        for changed in (
            {"hostKeyAlias": "*"},
            {"knownHostsLine": "* " + self.key.strip()},
            {"knownHostsLine": self.valid["knownHostsLine"] + "\nmalicious"},
            {"websocketPath": "wss://other/relay"},
            {"username": "user;id"},
            {"expiresAt": "2000-01-01T00:00:00Z"},
        ):
            with self.assertRaises(ValueError):
                helper.validate_grant(self.valid | changed, INSTANCE)
        for endpoint in (
            "http://portal",
            "https://portal/path",
            "https://user@portal",
            "https://portal#secret",
        ):
            with self.assertRaises(ValueError):
                helper.origin(endpoint)

    def test_hybrid_pin_preserves_strict_host_authentication(self):
        key_type = b"ssh-mldsa44-ed25519"
        # Only validates the grant envelope; ssh-keygen validates the full real key.
        blob = struct.pack(">I", len(key_type)) + key_type + b"fixture-public-key"
        value = self.valid | {
            "knownHostsLine": self.valid["hostKeyAlias"]
            + " "
            + key_type.decode()
            + " "
            + base64.b64encode(blob).decode()
        }
        self.assertEqual(value, helper.validate_grant(value, INSTANCE))
        command = helper.ssh_command(
            value,
            self.root / "identity",
            self.root / "known",
            self.root / "session",
        )
        self.assertIn("HostKeyAlgorithms=ssh-mldsa44-ed25519", command)
        self.assertIn("StrictHostKeyChecking=yes", command)
        for malformed in (
            value["knownHostsLine"].replace("ssh-mldsa44-ed25519 ", "ssh-ed25519 "),
            value["knownHostsLine"].replace("ssh-mldsa44-ed25519 ", "ssh-mldsa44 "),
            value["knownHostsLine"] + "\n" + value["knownHostsLine"],
        ):
            with self.assertRaises(ValueError):
                helper.validate_grant(value | {"knownHostsLine": malformed}, INSTANCE)

    def test_private_token_and_ssh_options(self):
        token = self.root / "token"
        token.write_text(TOKEN)
        token.chmod(0o644)
        with self.assertRaises(ValueError):
            helper.private_json_or_token(token)
        token.chmod(0o600)
        self.assertEqual(TOKEN, helper.private_json_or_token(token))
        link = self.root / "link"
        link.symlink_to(token)
        with self.assertRaises(OSError):
            helper.private_json_or_token(link)
        command = helper.ssh_command(
            self.valid,
            self.root / "private",
            self.root / "known",
            self.root / "a%h secret",
        )
        self.assertIn("StrictHostKeyChecking=yes", command)
        self.assertFalse(
            any(value.startswith("HostKeyAlgorithms=") for value in command)
        )
        rsa = self.valid | {
            "knownHostsLine": self.valid["hostKeyAlias"] + " ssh-rsa fixture"
        }
        rsa_command = helper.ssh_command(
            rsa, self.root / "key", self.root / "known", token
        )
        self.assertFalse(
            any(value.startswith("HostKeyAlgorithms=") for value in rsa_command)
        )
        self.assertIn("IdentityAgent=none", command)
        self.assertIn("PreferredAuthentications=publickey", command)
        self.assertIn("PasswordAuthentication=no", command)
        self.assertIn("KbdInteractiveAuthentication=no", command)
        self.assertIn("ClearAllForwardings=yes", command)
        self.assertNotIn("accept-new", " ".join(command))
        self.assertIn("%%h", next(c for c in command if c.startswith("ProxyCommand=")))


@unittest.skipUnless(
    shutil.which("sshd") and shutil.which("openssl"),
    "OpenSSH server and OpenSSL required",
)
class OpenSshIntegrationTest(unittest.TestCase):
    def test_real_tls_websocket_and_local_key_auth_with_strict_host_pin(self):
        self.connect_case("ed25519")

    def test_automatic_sibling_user_certificate_with_strict_host_pin(self):
        self.connect_case("ed25519", certificate=True)

    def test_hybrid_host_and_automatic_hybrid_user_certificate(self):
        directory = os.environ.get("PORTAL_TEST_OPENSSH_DIR")
        if not directory:
            self.skipTest(
                "PORTAL_TEST_OPENSSH_DIR with hybrid OpenSSH binaries required"
            )
        for certificate in (False, True):
            with self.subTest(certificate=certificate):
                self.connect_case(
                    "mldsa44-ed25519", certificate=certificate, binaries=Path(directory)
                )

    def test_desktop_mcp_commands_use_one_authenticated_pinned_transport(self):
        self.connect_case("ed25519", desktop=True)

    def test_desktop_mcp_hybrid_agent_and_host_pin(self):
        directory = os.environ.get("PORTAL_TEST_OPENSSH_DIR")
        if not directory:
            self.skipTest("PORTAL_TEST_OPENSSH_DIR with hybrid OpenSSH binaries required")
        agents = Path(os.environ.get("PORTAL_TEST_OPENSSH_AGENT_DIR", directory))
        if not all((agents / name).is_file() for name in ("ssh-agent", "ssh-add")):
            self.skipTest("Hybrid ssh-agent and ssh-add required in PORTAL_TEST_OPENSSH_AGENT_DIR")
        self.connect_case("mldsa44-ed25519", binaries=Path(directory), desktop=True)

    def desktop_case(self, root, server, state, binaries):
        # The only mocked behavior is the local desktop dialog. All network, TLS,
        # one-use grant redemption, agent authentication and SSH execs are real.
        from portal_mcp import Portal, build_server
        from portal_mcp_openstack import ssh_provider
        import portal_mcp_sessions
        from mcp.server.fastmcp.exceptions import ToolError
        agent_socket = root / "agent.sock"
        agent_directory = Path(os.environ.get("PORTAL_TEST_OPENSSH_AGENT_DIR", str(binaries))) if binaries else None
        agent_binary = str(agent_directory / "ssh-agent") if binaries else shutil.which("ssh-agent")
        add_binary = str(agent_directory / "ssh-add") if binaries else shutil.which("ssh-add")
        agent = subprocess.Popen([agent_binary, "-D", "-a", str(agent_socket)],
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        sessions = None
        try:
            deadline = time.monotonic() + 5
            while not agent_socket.exists():
                if agent.poll() is not None or time.monotonic() >= deadline:
                    self.fail("Fixture agent did not start")
                time.sleep(.02)
            with patch.dict(os.environ, {"SSH_AUTH_SOCK": str(agent_socket),
                                         "SSL_CERT_FILE": str(root / "tls.crt")}):
                subprocess.run([add_binary, str(root / "client")], check=True,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                portal = Portal("https://localhost:" + str(server.server_port), root / "token")
                sessions = portal_mcp_sessions.Sessions(ssh_provider(portal), root / "client.pub",
                            str(binaries / "ssh") if binaries else shutil.which("ssh"))
                mcp = build_server(lambda: portal, desktop_sessions=lambda: sessions)

                async def exercise():
                    async def call(name, arguments):
                        result = await mcp.call_tool(name, arguments)
                        self.assertIsInstance(result, tuple)
                        return result[1]
                    with patch.object(portal_mcp_sessions, "_approve") as approve:
                        opened = await call("ssh_session_open", {"instance_id": INSTANCE,
                            "commands": ["printf fixture-one", "printf fixture-two"]})
                        sid = opened["session_id"]
                        directory = sessions._sessions[sid]["directory"]
                        for name in ("one", "two"):
                            result = await call("ssh_session_run", {"session_id": sid, "command": "printf fixture-" + name})
                            self.assertEqual(0, result["exit_code"])
                            self.assertEqual("fixture-" + name + "\n", result["stdout"])
                            self.assertEqual("", result["stderr"])
                        self.assertEqual(["exec", "exec"], (root / "exec.log").read_text().splitlines())
                        self.assertEqual((1, 1), (state["post"], state["relay"]))
                        self.assertEqual(1, approve.call_count)
                        reused = await call("ssh_session_open", {"instance_id": INSTANCE})
                        self.assertEqual(sid, reused["session_id"])
                        self.assertEqual(1, approve.call_count)
                        approve.side_effect = ValueError("Local SSH approval denied.")
                        with self.assertRaises(ToolError):
                            await call("ssh_session_run", {"session_id": sid, "command": "printf fixture-one"})
                        self.assertEqual(2, len((root / "exec.log").read_text().splitlines()))
                        with self.assertRaises(ToolError):
                            await call("ssh_session_open", {"instance_id": str(uuid.uuid4())})
                        self.assertEqual((1, 1), (state["post"], state["relay"]))
                        approve.side_effect = None
                        await call("ssh_session_close", {"session_id": sid})
                        self.assertFalse(directory.exists())
                        with self.assertRaises(ToolError):
                            await call("ssh_session_run", {"session_id": sid, "command": "printf fixture-one"})
                        # Shorten the fixture's lifetime, then let the real timer reap it.
                        with patch.object(portal_mcp_sessions, "LIFETIME", 1):
                            expired = await call("ssh_session_open", {"instance_id": INSTANCE})
                        expiring_directory = sessions._sessions[expired["session_id"]]["directory"]
                        await asyncio.sleep(1.3)
                        self.assertFalse(expiring_directory.exists())
                        with self.assertRaises(ToolError):
                            await call("ssh_session_run", {"session_id": expired["session_id"], "command": "printf fixture-one"})
                        state["key"] = (root / "wrong-host.pub").read_text()
                        with self.assertRaises(ToolError):
                            await call("ssh_session_open", {"instance_id": INSTANCE})
                        self.assertFalse(sessions._sessions)
                        self.assertEqual((3, 3), (state["post"], state["relay"]))
                        self.assertEqual(2, len((root / "exec.log").read_text().splitlines()))
                asyncio.run(exercise())
        finally:
            if sessions:
                sessions.shutdown()
            agent.terminate()
            agent.wait(timeout=5)

    def connect_case(self, key_type, certificate=False, binaries=None, desktop=False):
        keygen = (
            str(binaries / "ssh-keygen") if binaries else shutil.which("ssh-keygen")
        )
        sshd_binary = str(binaries / "sshd") if binaries else shutil.which("sshd")
        if binaries and not Path(sshd_binary).is_file():
            sshd_binary = str(binaries.parent / "sbin" / "sshd")
        with tempfile.TemporaryDirectory(prefix="portal-ssh-test-") as directory:
            root = Path(directory)
            for name in ("host", "client", "wrong-host", "ca"):
                subprocess.run(
                    [
                        keygen,
                        "-q",
                        "-t",
                        key_type,
                        "-N",
                        "",
                        "-f",
                        str(root / name),
                    ],
                    check=True,
                )
            if certificate:
                subprocess.run(
                    [
                        keygen,
                        "-q",
                        "-s",
                        str(root / "ca"),
                        "-I",
                        "local-test",
                        "-n",
                        getpass.getuser(),
                        "-V",
                        "-1m:+5m",
                        str(root / "client.pub"),
                    ],
                    check=True,
                )
            subprocess.run(
                [
                    "openssl",
                    "req",
                    "-x509",
                    "-newkey",
                    "rsa:2048",
                    "-nodes",
                    "-days",
                    "1",
                    "-subj",
                    "/CN=localhost",
                    "-addext",
                    "subjectAltName=DNS:localhost,IP:127.0.0.1",
                    "-keyout",
                    str(root / "tls.key"),
                    "-out",
                    str(root / "tls.crt"),
                ],
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            ssh_port = free_port()
            config = root / "sshd.conf"
            forced = root / "forced.sh"
            if desktop:
                forced.write_text(f"""#!/bin/sh
printf 'exec\\n' >> '{root / 'exec.log'}'
case "$SSH_ORIGINAL_COMMAND" in
 'printf fixture-one') printf 'fixture-one\\n';;
 'printf fixture-two') printf 'fixture-two\\n';;
 *) exit 126;;
esac
""")
                forced.chmod(0o700)
            config.write_text(f"""Port {ssh_port}
ListenAddress 127.0.0.1
HostKey {root/'host'}
PidFile {root/'sshd.pid'}
AuthorizedKeysFile {"none" if certificate else root/"client.pub"}
{("TrustedUserCAKeys " + str(root/"ca.pub")) if certificate else ""}
StrictModes no
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM no
PubkeyAuthentication yes
AllowUsers {getpass.getuser()}
AllowTcpForwarding no
X11Forwarding no
PermitTTY no
ForceCommand {str(forced) if desktop else "internal-sftp"}
Subsystem sftp internal-sftp
LogLevel ERROR
""")
            ssh_log = open(root / "sshd.log", "wb")
            sshd = subprocess.Popen(
                [sshd_binary, "-D", "-e", "-f", str(config)],
                stdout=subprocess.DEVNULL,
                stderr=ssh_log,
            )
            state = {
                "key": (root / "host.pub").read_text(),
                "post": 0,
                "relay": 0,
                "consumed": False,
            }

            def server_frame(writer, opcode, body):
                header = (
                    bytes([0x80 | opcode, len(body)])
                    if len(body) < 126
                    else bytes([0x80 | opcode, 126]) + struct.pack(">H", len(body))
                )
                writer.write(header + body)
                writer.flush()

            def client_frame(reader):
                header = reader.read(2)
                if len(header) != 2:
                    raise EOFError()
                first, second = header
                size = second & 127
                if size == 126:
                    size = struct.unpack(">H", reader.read(2))[0]
                elif size == 127:
                    size = struct.unpack(">Q", reader.read(8))[0]
                if size > 1048576 or not second & 128:
                    raise ValueError()
                mask = reader.read(4)
                body = reader.read(size)
                return first & 15, bytes(
                    value ^ mask[index % 4] for index, value in enumerate(body)
                )

            class Portal(BaseHTTPRequestHandler):
                protocol_version = "HTTP/1.1"

                def log_message(self, *_):
                    pass

                def do_POST(self):
                    if (
                        self.path != "/api/v2/instances/" + INSTANCE + "/ssh-grants"
                        or self.headers.get("Authorization") != "Bearer " + TOKEN
                    ):
                        self.send_error(403)
                        return
                    assert self.rfile.read(int(self.headers["Content-Length"])) == b"{}"
                    state["post"] += 1
                    state["consumed"] = False
                    body = json.dumps(grant_value(state["key"])).encode()
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

                def do_GET(self):
                    if (
                        self.path != "/ws/local-ssh"
                        or self.headers.get("Authorization") != "Bearer " + TOKEN
                    ):
                        self.send_error(403)
                        return
                    nonce = self.headers["Sec-WebSocket-Key"]
                    accept = base64.b64encode(
                        hashlib.sha1(
                            (nonce + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()
                        ).digest()
                    ).decode()
                    self.send_response(101)
                    self.send_header("Upgrade", "websocket")
                    self.send_header("Connection", "keep-alive")
                    self.send_header("Connection", "Upgrade")
                    self.send_header("Sec-WebSocket-Accept", accept)
                    self.send_header("Server-Timing", "fixture-origin;dur=1")
                    self.send_header("Server-Timing", "fixture-edge;dur=2")
                    self.end_headers()
                    self.wfile.flush()
                    opcode, body = client_frame(self.rfile)
                    assert (
                        opcode == 1
                        and json.loads(body) == {"grantId": GRANT, "grantToken": SECRET}
                        and not state["consumed"]
                    )
                    state["consumed"] = True
                    state["relay"] += 1
                    connection = socket.create_connection(
                        ("127.0.0.1", ssh_port), timeout=5
                    )
                    server_frame(
                        self.wfile,
                        1,
                        json.dumps({"type": "ready", "grantId": GRANT}).encode(),
                    )

                    def upstream():
                        try:
                            while True:
                                opcode, data = client_frame(self.rfile)
                                if opcode == 8:
                                    break
                                assert opcode == 2
                                connection.sendall(data)
                            connection.shutdown(socket.SHUT_WR)
                        except (OSError, EOFError):
                            pass

                    threading.Thread(target=upstream, daemon=True).start()
                    try:
                        while True:
                            data = connection.recv(32768)
                            if not data:
                                break
                            server_frame(self.wfile, 2, data)
                        server_frame(self.wfile, 8, b"")
                    except OSError:
                        pass
                    finally:
                        connection.close()

            server = ThreadingHTTPServer(("127.0.0.1", 0), Portal)
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(root / "tls.crt", root / "tls.key")
            server.socket = context.wrap_socket(server.socket, server_side=True)
            threading.Thread(target=server.serve_forever, daemon=True).start()
            try:
                deadline = time.monotonic() + 5
                while True:
                    if sshd.poll() is not None:
                        self.fail((root / "sshd.log").read_text())
                    try:
                        with socket.create_connection(
                            ("127.0.0.1", ssh_port), timeout=0.1
                        ):
                            break
                    except OSError:
                        if time.monotonic() > deadline:
                            raise
                        time.sleep(0.05)
                token = root / "token"
                token.write_text(TOKEN)
                token.chmod(0o600)

                def client_command():
                    portal = "https://localhost:" + str(server.server_port)
                    granted = helper.grant(
                        portal, INSTANCE, TOKEN, str(root / "tls.crt")
                    )
                    known = root / "known"
                    known.write_text(granted["knownHostsLine"] + "\n")
                    known.chmod(0o600)
                    session = root / "session"
                    session.write_text(
                        json.dumps(
                            {
                                "portal": portal,
                                "tokenFile": str(token),
                                "grant": granted,
                                "caFile": str(root / "tls.crt"),
                            }
                        )
                    )
                    session.chmod(0o600)
                    command = helper.ssh_command(
                        granted, root / "client", known, session
                    )
                    if binaries:
                        command[0] = str(binaries / "ssh")
                    command.insert(len(command) - 1, "-s")
                    command.append("sftp")
                    return command

                if desktop:
                    self.desktop_case(root, server, state, binaries)
                    return

                # Internal SFTP performs a protocol handshake only; no user shell or file mutation.
                init = struct.pack(">IBI", 5, 1, 3)

                def run_client():
                    command = client_command()
                    process = subprocess.Popen(
                        command,
                        stdin=subprocess.PIPE,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                    )
                    try:
                        process.stdin.write(init)
                        process.stdin.flush()
                        if not select.select([process.stdout], [], [], 10)[0]:
                            raise AssertionError("No SFTP handshake response")
                        first = os.read(process.stdout.fileno(), 65536)
                        process.stdin.close()
                        process.stdin = None
                        output, error = process.communicate(timeout=10)
                        return subprocess.CompletedProcess(
                            command, process.returncode, first + output, error
                        )
                    finally:
                        if process.poll() is None:
                            process.kill()
                            process.wait()

                result = run_client()
                self.assertEqual(
                    0,
                    result.returncode,
                    result.stderr.decode()
                    + "\nserver: "
                    + (root / "sshd.log").read_text()
                    + "\noutput: "
                    + repr(result.stdout),
                )
                self.assertGreater(len(result.stdout), 8)
                self.assertEqual(2, result.stdout[4])
                self.assertEqual(3, struct.unpack(">I", result.stdout[5:9])[0])
                state["key"] = (root / "wrong-host.pub").read_text()
                wrong = run_client()
                self.assertNotEqual(0, wrong.returncode)
                self.assertIn(b"Host key verification failed", wrong.stderr)
                self.assertEqual(2, state["post"])
                self.assertEqual(2, state["relay"])
            finally:
                server.shutdown()
                server.server_close()
                sshd.terminate()
                sshd.wait(timeout=5)
                ssh_log.close()


if __name__ == "__main__":
    unittest.main()
