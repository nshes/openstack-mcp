"""Public-key-only SSH agent signatures for Portal MCP enrollment and login."""

import base64
import ipaddress
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
import tempfile
import time
from urllib.parse import urlsplit

ALGORITHM = 'ssh-mldsa44-ed25519'
SIGNING_ERROR = ('SSH agent signing failed. OpenSSH 10.6+ with ssh-mldsa44-ed25519 support '
                 'and the matching hybrid key loaded in ssh-agent are required.')


def canonical_origin(value: str, *, allow_loopback_http=False) -> str:
    """Normalize an HTTPS origin; plain loopback HTTP is reserved for fixtures."""
    try:
        if not value or len(value) > 2048 or any(not 33 <= ord(c) <= 126 for c in value):
            raise ValueError()
        url = urlsplit(value)
        host, port = url.hostname, url.port
        if (not host or url.username is not None or url.password is not None
                or url.path not in ('', '/') or url.query or url.fragment):
            raise ValueError()
        try:
            address = ipaddress.ip_address(host)
            loopback = address.is_loopback
            host = '[' + address.compressed + ']' if address.version == 6 else str(address)
        except ValueError:
            loopback = False
            if len(host) > 253 or not all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', label)
                                          for label in host.split('.')):
                raise ValueError()
        if url.scheme != 'https' and not (allow_loopback_http and url.scheme == 'http' and loopback):
            raise ValueError()
        if port is not None and not 1 <= port <= 65535:
            raise ValueError()
        suffix = '' if port is None or port == (443 if url.scheme == 'https' else 80) else ':' + str(port)
        return url.scheme + '://' + host + suffix
    except (ValueError, TypeError, AttributeError):
        raise ValueError('Configure an HTTPS portal origin without a path or credentials.') from None


class AgentKey:
    """Read only an explicitly selected .pub file; ssh-agent owns the private key."""

    def __init__(self, public_key: str | Path):
        try:
            path = Path(public_key).expanduser()
            if not path.is_absolute() or path.suffix != '.pub':
                raise ValueError()
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
            with os.fdopen(fd, 'rb') as stream:
                if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                    raise ValueError()
                raw = stream.read(4097)
            if len(raw) > 4096:
                raise ValueError()
            text = raw.decode('utf-8').strip()
            if '\n' in text or '\r' in text:
                raise ValueError()
            parts = text.split()
            if len(parts) < 2 or parts[0] != ALGORITHM:
                raise ValueError()
            blob = base64.b64decode(parts[1], validate=True)
            # OpenSSH serializes ML-DSA-44 (1312) followed by Ed25519 (32) as one SSH string.
            prefix = len(ALGORITHM).to_bytes(4, 'big') + ALGORITHM.encode('ascii') + (1344).to_bytes(4, 'big')
            if len(blob) != len(prefix) + 1344 or not blob.startswith(prefix):
                raise ValueError()
            self.public_key = ALGORITHM + ' ' + base64.b64encode(blob).decode('ascii')
        except (OSError, ValueError, UnicodeError, RuntimeError):
            raise ValueError('Select an absolute, regular ssh-mldsa44-ed25519 .pub file, without symlinks.') from None

    def sign(self, message: str, namespace: str) -> str:
        if namespace not in ('portal-mcp-enroll-v1', 'portal-mcp-login-v1'):
            raise ValueError('Unsupported Portal MCP signature namespace.')
        if not os.environ.get('SSH_AUTH_SOCK'):
            raise ValueError(SIGNING_ERROR)
        environment = dict(os.environ, SSH_ASKPASS_REQUIRE='never')
        environment.pop('DISPLAY', None)
        environment.pop('SSH_ASKPASS', None)
        try:
            with tempfile.TemporaryDirectory(prefix='portal-mcp-sign-') as directory:
                public = Path(directory) / 'key.pub'
                public.write_text(self.public_key + '\n', encoding='ascii')
                result = subprocess.run(
                    ['ssh-keygen', '-Y', 'sign', '-f', str(public), '-n', namespace],
                    input=message.encode('ascii'), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                    env=environment, timeout=10, check=True, start_new_session=True,
                )
            signature = result.stdout.decode('ascii')
            if not (signature.startswith('-----BEGIN SSH SIGNATURE-----\n')
                    and signature.endswith('-----END SSH SIGNATURE-----\n') and len(signature) < 16384):
                raise ValueError()
            return signature
        except (OSError, UnicodeError, subprocess.SubprocessError, ValueError):
            raise ValueError(SIGNING_ERROR) from None

    def enrollment(self, origin: str, user_id: str) -> str:
        return self.sign(origin + '\n' + user_id + '\n', 'portal-mcp-enroll-v1')

    def login(self, origin: str) -> dict:
        issued_at, nonce = int(time.time()), secrets.token_hex(32)
        return dict(publicKey=self.public_key, nonce=nonce, issuedAt=issued_at,
                    signature=self.sign(origin + '\n' + str(issued_at) + '\n' + nonce + '\n',
                                        'portal-mcp-login-v1'))
