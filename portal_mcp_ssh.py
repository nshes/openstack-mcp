"""Start the reviewed portal SSH helper from the user's interactive local terminal."""
import argparse
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile

from mcp.server.fastmcp.exceptions import ToolError

from portal_mcp import Portal, ident
from portal_mcp_sessions import private_file


def helper_bytes(path):
    # Stage the checked open file so a later path replacement cannot change what runs.
    descriptor = os.open(Path(path).expanduser(), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(descriptor, 'rb') as source:
        info = os.fstat(source.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid not in (0, os.geteuid())
                or info.st_mode & 0o022 or not 0 < info.st_size <= 1024 * 1024):
            raise ValueError('Select a trusted, non-writable local portal SSH helper.')
        value = source.read(1024 * 1024 + 1)
    if not value or len(value) > 1024 * 1024:
        raise ValueError('Invalid portal SSH helper.')
    return value


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('instance_id', help='Owned running instance UUID')
    parser.add_argument('--portal', default='https://cloud.mingyo.kim', help='Verified HTTPS portal origin')
    parser.add_argument('--public-key', required=True, type=Path, help='Enrolled absolute hybrid .pub path; private key stays in ssh-agent')
    parser.add_argument('--identity', required=True, type=Path, help='Guest OpenSSH private identity on your computer')
    parser.add_argument('--helper', type=Path, default=Path(__file__).with_name('portal_ssh_transport.py'),
                        help='Trusted local SSH helper override (default: bundled portal_ssh_transport.py)')
    args = parser.parse_args(argv)
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        parser.exit(2, 'Run this command in your own interactive terminal; stdin and stdout must be terminals.\n')
    try:
        resource = ident(args.instance_id)
        helper = helper_bytes(args.helper)
        identity = args.identity.expanduser().resolve(strict=True)
        if not identity.is_file():
            raise ValueError('Guest SSH identity must be a regular local file.')
        portal = Portal(args.portal, public_key=args.public_key)
        discovery = portal._request('GET', '/api')
        enabled = (isinstance(discovery, dict) and isinstance(discovery.get('v2'), dict)
                   and isinstance(discovery['v2'].get('localSsh'), dict)
                   and discovery['v2']['localSsh'].get('enabled') is True)
        if not enabled:
            print('Local SSH is disabled or unavailable on this portal.', file=sys.stderr)
            return 1
        token = portal._token()  # Reuses the signed discovery session; never enters argv or the environment.
        with tempfile.TemporaryDirectory(prefix='portal-local-ssh-') as directory:
            folder = Path(directory)
            helper_path, token_path = folder / 'portal_ssh.py', folder / 'token'
            private_file(helper_path, helper)
            private_file(token_path, token.encode('ascii'))
            return subprocess.run([sys.executable, str(helper_path), 'connect', resource,
                '--portal', portal.base_url, '--token-file', str(token_path), '--identity', str(identity)],
                check=False).returncode
    except KeyboardInterrupt:
        return 130
    except (OSError, ValueError, ToolError, subprocess.SubprocessError):
        print('Portal SSH unavailable. Verify the relay, scoped hybrid key in ssh-agent, trusted helper and guest identity.',
              file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
