"""Desktop SSH sessions with native approval of exact, bounded command plans."""
import datetime
from dataclasses import dataclass
import json
import os
from pathlib import Path
import selectors
import secrets
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
from typing import Callable
import uuid

from portal_mcp_key import canonical_origin

MAX_SESSIONS = 2
LIFETIME = 2 * 60 * 60
IDLE_TIMEOUT = 15 * 60
COMMAND_TIMEOUT = 60
OUTPUT_LIMIT = 65536
READ_COMMANDS = ('hostname', 'pwd', 'whoami', 'id', 'uptime', 'uname -sr', 'df -h', 'free -h')
MAX_PLAN_COMMANDS = 6
MAX_PLAN_CHARS = 768


@dataclass(frozen=True)
class SessionProvider:
    """Trusted local callbacks for the fixed SSH relay protocol; never tool inputs.

    request_grant(instance_id, credential, *, guest_public_key=None) returns the
    grant schema checked by portal_ssh_transport.validate_grant. The relay stays
    at /ws/local-ssh on origin; only the local callback chooses the grant API route.
    """
    origin: str
    credential: Callable[[], str]
    request_grant: Callable[..., dict]


def instance_id(value):
    try:
        return str(uuid.UUID(value))
    except (ValueError, TypeError, AttributeError):
        raise ValueError('A canonical resource UUID is required.') from None


def private_file(path, value):
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600)
    with os.fdopen(descriptor, 'wb') as output:
        output.write(value)


def _command(value):
    if (not isinstance(value, str) or not value.strip() or len(value) > 512
            or any(not 32 <= ord(c) <= 126 for c in value)):
        raise ValueError('Commands must be a single printable ASCII line of at most 512 characters.')
    return value


def _plan(commands):
    if commands is None:
        return ()
    if not isinstance(commands, (list, tuple)) or len(commands) > MAX_PLAN_COMMANDS:
        raise ValueError(f'A command plan may contain at most {MAX_PLAN_COMMANDS} exact commands.')
    result = tuple(_command(command) for command in commands)
    if sum(map(len, result)) > MAX_PLAN_CHARS:
        raise ValueError(f'A command plan may contain at most {MAX_PLAN_CHARS} characters in total.')
    return result

DIALOG = '''on run argv
set promptText to item 1 of argv
try
set answer to display dialog promptText with title "Portal SSH approval" buttons {"Cancel", "Approve"} default button "Cancel" cancel button "Cancel" giving up after 60
if gave up of answer then return "DENIED"
if button returned of answer is "Approve" then return "APPROVED"
on error
return "DENIED"
end try
return "DENIED"
end run'''


def _approve(origin, instance, command=None, *, temporary_key=False, approved_commands=()):
    prompt = 'Portal: ' + origin + '\nVM: ' + instance + '\n\n'
    if temporary_key:
        prompt += ('Register the configured local SSH public key through the portal API for one connection? '
                   'Registration expires within 60 seconds. The VM owner must have enabled AuthorizedKeysCommand.')
    elif command is None:
        prompt += ('Open this SSH session for up to 2 hours? It closes after 15 minutes without command activity. '
                   'Command output is shared with your MCP client and model.')
        reads = [label for label in approved_commands if label in READ_COMMANDS]
        planned = [label for label in approved_commands if label not in READ_COMMANDS]
        if reads:
            prompt += '\n\nMay run repeatedly: ' + ', '.join(reads)
        if planned:
            prompt += '\n\nMay run once each, in this order:\n' + '\n'.join(planned)
    else:
        prompt += ('Allow these exact commands once each in this session? '
                   'Output is shared with your MCP client and model.\n\n' +
                   '\n'.join((command, *approved_commands)))
    try:
        if sys.platform == 'darwin' and os.stat('/dev/console').st_uid == os.getuid():
            result = subprocess.run(['/usr/bin/osascript', '-', prompt],
                                    input=DIALOG.encode('utf-8'), capture_output=True, timeout=65,
                                    env={'PATH': '/usr/bin:/bin'}, check=False)
            accepted = result.returncode == 0 and result.stdout == b'APPROVED\n'
        elif sys.platform == 'linux' and 'wsl2' in os.uname().release.lower() and os.getuid() != 0:
            runtime = Path('/mnt/wslg/runtime-dir')
            socket = (runtime / 'wayland-0').lstat()
            if not stat.S_ISSOCK(socket.st_mode) or socket.st_uid != os.getuid():
                raise ValueError('Use the WSLg desktop owned by the current WSL user.')
            # Pin the local compositor. An inherited DISPLAY or Wayland socket may point elsewhere.
            result = subprocess.run(['/usr/bin/zenity', '--question', '--no-markup', '--default-cancel',
                                     '--timeout=60', '--width=640', '--title=Portal SSH approval',
                                     '--ok-label=Approve', '--cancel-label=Cancel', '--text=' + prompt],
                                    stdin=subprocess.DEVNULL, capture_output=True, timeout=65, check=False,
                                    env={'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8', 'GDK_BACKEND': 'wayland',
                                         'XDG_RUNTIME_DIR': str(runtime), 'WAYLAND_DISPLAY': 'wayland-0'})
            accepted = result.returncode == 0
        else:
            raise ValueError('SSH approval requires a local macOS desktop or Windows with WSL 2 and WSLg.')
    except (OSError, subprocess.SubprocessError):
        raise ValueError('Local SSH approval unavailable. On Windows check WSLg and the zenity package.') from None
    if not accepted:
        raise ValueError('Local SSH approval denied.')


def _stop(process):
    if process is not None:
        try:
            os.killpg(process.pid, signal.SIGTERM)
            process.wait(timeout=2)
        except ProcessLookupError:
            pass
        except subprocess.TimeoutExpired:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait(timeout=2)


def _bounded(command, timeout, on_output=None):
    process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, start_new_session=True)
    output = [bytearray(), bytearray()]
    truncated = [False, False]
    timed_out = False
    deadline = time.monotonic() + timeout
    try:
        with selectors.DefaultSelector() as selector:
            for index, stream in enumerate((process.stdout, process.stderr)):
                os.set_blocking(stream.fileno(), False)
                selector.register(stream, selectors.EVENT_READ, index)
            while selector.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    timed_out = True
                    break
                for key, _ in selector.select(min(remaining, .2)):
                    block = os.read(key.fileobj.fileno(), 8192)
                    if not block:
                        selector.unregister(key.fileobj)
                        continue
                    if on_output is not None:
                        on_output()
                    index = key.data
                    room = OUTPUT_LIMIT - len(output[index])
                    output[index].extend(block[:room])
                    truncated[index] |= len(block) > room
            if not timed_out:
                try:
                    process.wait(timeout=max(.01, deadline - time.monotonic()))
                except subprocess.TimeoutExpired:
                    timed_out = True
    finally:
        _stop(process)
        process.stdout.close()
        process.stderr.close()
    return {'stdout': output[0].decode('utf-8', 'replace'),
            'stderr': output[1].decode('utf-8', 'replace'), 'exit_code': process.returncode,
            'timed_out': timed_out, 'output_truncated': any(truncated)}


def _auth_deadline(granted, temporary_key):
    started = time.monotonic()
    if 'expiresAt' not in granted and not temporary_key:
        return started + 20
    expiry = datetime.datetime.fromisoformat(granted['expiresAt'].replace('Z', '+00:00'))
    now = datetime.datetime.now(datetime.timezone.utc)
    if expiry.tzinfo is None or not now < expiry <= now + datetime.timedelta(seconds=60 if temporary_key else 300):
        raise ValueError('SSH grant expired or has excessive validity.')
    return min(started + 20, started + (expiry - now).total_seconds())


def _open_failure(directory, step, error):
    # Report only local milestones and numeric HTTP status. SSH stderr and response bodies may contain secrets.
    if step == 'token':
        return 'Could not obtain a portal API credential.'
    if step == 'grant':
        status = getattr(error, 'http_status', None)
        if type(status) is int and 100 <= status <= 599:
            return f'Portal SSH grant request failed (HTTP {status}).'
        return 'Could not obtain a valid SSH grant from the portal.'
    if step == 'prepare':
        return 'Portal grant response or local SSH setup failed before starting the relay.'
    try:
        with (directory / 'relay-stage').open('rb') as source:
            stage = source.read(16)
    except OSError:
        stage = b''
    if len(stage) == 8 and stage.startswith(b'http-') and stage[5:].isdigit():
        code = int(stage[5:])
        if 100 <= code <= 599:
            return f'Portal WebSocket upgrade failed (HTTP {code}).'
    return {
        b'upgrade': 'Could not complete the portal WebSocket upgrade.',
        b'redeem': 'Portal WebSocket connected; the relay did not confirm SSH grant redemption.',
        b'ready': 'The relay accepted the grant but returned no SSH data before the connection ended.',
        b'ssh-data': 'The relay returned SSH data; the pinned, authenticated SSH session did not become ready.',
    }.get(stage, 'Local OpenSSH failed to start its portal relay connection.')


class Sessions:
    def __init__(self, provider: SessionProvider, identity, ssh_bin=None):
        self.provider = provider
        self.origin = canonical_origin(provider.origin)
        self.identity = Path(identity).expanduser()
        if not self.identity.is_absolute() or self.identity.suffix != '.pub':
            raise ValueError('Choose an absolute guest public .pub identity loaded in your local ssh-agent.')
        self.ssh = str(Path(ssh_bin or shutil.which('ssh') or '/usr/bin/ssh'))
        info = os.stat(self.ssh)
        if not Path(self.ssh).is_absolute() or not stat.S_ISREG(info.st_mode) or info.st_uid not in (0, os.getuid()) or info.st_mode & 0o022:
            raise ValueError('Choose a trusted absolute OpenSSH executable.')
        self._sessions = {}
        self._lock = threading.RLock()

    def open(self, instance_uuid, temporary_key=False, commands=None):
        if type(temporary_key) is not bool:
            raise ValueError('temporary_key must be an explicit boolean.')
        instance = instance_id(instance_uuid)
        commands = _plan(commands)
        with self._lock:
            self._reap()
            for sid, session in self._sessions.items():
                if session['instance'] == instance:
                    return {'session_id': sid, 'instance_id': instance,
                            'expires_in': max(0, int(session['expires'] - time.monotonic())), 'reused': True,
                            'instructions': 'Existing approvals are unchanged. For a new command plan, use ssh_session_run with additional_commands.'}
            if len(self._sessions) >= MAX_SESSIONS:
                raise ValueError('Close an existing SSH session first.')
            _approve(self.origin, instance, approved_commands=READ_COMMANDS + commands)
            if temporary_key:
                _approve(self.origin, instance, temporary_key=True)
            agent = os.environ.get('SSH_AUTH_SOCK', '')
            try:
                agent_info = os.stat(agent) if os.path.isabs(agent) else None
            except OSError:
                agent_info = None
            if agent_info is None or not stat.S_ISSOCK(agent_info.st_mode) or agent_info.st_uid != os.getuid():
                raise ValueError('A local ssh-agent with the selected guest identity is required.')
            try:
                fd = os.open(self.identity, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            except OSError:
                raise ValueError('Cannot open the guest public key. Check the desktop MCP --ssh-identity path.') from None
            with os.fdopen(fd, 'rb') as source:
                info = os.fstat(source.fileno())
                if not stat.S_ISREG(info.st_mode) or info.st_uid not in (0, os.getuid()) or info.st_mode & 0o022:
                    raise ValueError('Select a trusted regular guest public identity.')
                public = source.read(16385)
            import portal_ssh_transport as transport
            if len(public) > 16384:
                raise ValueError('Select one OpenSSH public identity.')
            public = transport.canonical_public_key(public)
            directory = Path(tempfile.mkdtemp(prefix='pm-', dir='/tmp'))
            process = None
            step = 'token'
            try:
                os.chmod(directory, 0o700)
                bearer = self.provider.credential()
                transport.bearer(bearer)
                step = 'grant'
                granted = (self.provider.request_grant(instance, bearer, guest_public_key=public) if temporary_key else
                           self.provider.request_grant(instance, bearer))
                granted = transport.validate_grant(granted, instance, temporary_key=temporary_key)
                step = 'prepare'
                if temporary_key and granted.get('guestKeyRegistered') is not True:
                    raise ValueError('Temporary guest key registration was not confirmed.')
                deadline = _auth_deadline(granted, temporary_key)
                known, session, token, identity = [directory / n for n in ('known', 'session', 'token', 'guest.pub')]
                private_file(known, (granted['knownHostsLine'] + '\n').encode('ascii'))
                private_file(identity, (public + '\n').encode('ascii'))
                private_file(token, bearer.encode('ascii'))
                private_file(session, json.dumps({'portal': self.origin, 'tokenFile': str(token), 'grant': granted,
                                                 'caFile': None, 'reportStage': True}).encode())
                socket = str(directory / 's')
                base = transport.ssh_command(granted, identity, known, session)
                # First options win in OpenSSH. Only this master may establish the fixed WSS route.
                options = ['-o', 'BatchMode=yes', '-o', 'IdentityAgent=' + agent,
                           '-o', 'ControlMaster=yes', '-o', 'ControlPath=' + socket,
                           '-o', 'ControlPersist=no', '-o', 'ServerAliveInterval=0',
                           '-o', 'ConnectTimeout=15']
                master = [self.ssh, *options, *base[1:-1], '-N', '-T', base[-1]]
                if time.monotonic() >= deadline:
                    raise ValueError('SSH grant expired before connection.')
                step = 'relay'
                process = subprocess.Popen(master, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                           stderr=subprocess.DEVNULL, start_new_session=True)
                while True:
                    remaining = deadline - time.monotonic()
                    if process.poll() is not None or remaining <= 0:
                        raise ValueError('SSH connection unavailable; verify relay, host pin and local agent identity.')
                    if Path(socket).exists():
                        break
                    time.sleep(min(.05, remaining))
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise ValueError('SSH grant expired before connection check.')
                checked = subprocess.run([self.ssh, '-F', '/dev/null', '-S', socket,
                    '-o', 'ProxyCommand=/usr/bin/false', '-o', 'BatchMode=yes',
                    '-O', 'check', base[-1]], stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=min(5, remaining), check=False)
                if checked.returncode or process.poll() is not None or time.monotonic() >= deadline:
                    raise ValueError('SSH control master is unavailable.')
                # Multiplex clients cannot establish a replacement connection if the master dies.
                client = [self.ssh, '-F', '/dev/null', '-S', socket, '-o', 'ControlMaster=no',
                          '-o', 'ProxyCommand=/usr/bin/false', '-o', 'BatchMode=yes',
                          '-o', 'IdentityAgent=none', '-o', 'PasswordAuthentication=no',
                          '-o', 'KbdInteractiveAuthentication=no', '-o', 'ForwardAgent=no',
                          '-o', 'ClearAllForwardings=yes', '-o', 'PermitLocalCommand=no', '-T', base[-1]]
                for path in (session, token):
                    path.unlink()
                sid = secrets.token_urlsafe(24)
                now = time.monotonic()
                self._sessions[sid] = {'instance': instance, 'directory': directory, 'process': process,
                                       'client': client, 'expires': now + LIFETIME, 'idle_until': now + IDLE_TIMEOUT,
                                       'commands': [command for command in commands if command not in READ_COMMANDS],
                                       'supplemental_used': False}
                try:
                    self._schedule_expiry(sid, min(IDLE_TIMEOUT, LIFETIME))
                except RuntimeError:
                    del self._sessions[sid]
                    raise
                return {'session_id': sid, 'instance_id': instance, 'expires_in': LIFETIME}
            except Exception as error:
                try:
                    _stop(process)
                    message = _open_failure(directory, step, error)
                finally:
                    shutil.rmtree(directory, ignore_errors=True)
                raise ValueError(message) from None

    def _schedule_expiry(self, sid, delay):
        timer = threading.Timer(delay, self._expire, args=(sid,))
        timer.daemon = True
        self._sessions[sid]['timer'] = timer
        timer.start()

    def _expire(self, sid):
        with self._lock:
            session = self._sessions.get(sid)
            if session is None:
                return
            remaining = min(session['expires'], session['idle_until']) - time.monotonic()
            if remaining <= 0 or session['process'].poll() is not None:
                self.close(sid)
                return
            # Command activity may have moved the idle deadline since the last wakeup.
            try:
                self._schedule_expiry(sid, remaining)
            except RuntimeError:
                self.close(sid)

    def _reap(self):
        now = time.monotonic()
        for sid, session in list(self._sessions.items()):
            if min(session['expires'], session['idle_until']) <= now or session['process'].poll() is not None:
                self.close(sid)

    def run(self, session_id, command, additional_commands=None):
        command = _command(command)
        extras = _plan(additional_commands)
        with self._lock:
            self._reap()
            session = self._sessions.get(session_id)
            if session is None:
                raise ValueError('SSH session is closed or expired.')
            pending = session['commands']
            approved = command in READ_COMMANDS or bool(pending and pending[0] == command)
            if approved:
                if extras:
                    raise ValueError('Supply additional_commands with the first unapproved command in that plan.')
                if pending and pending[0] == command:
                    pending.pop(0)
            elif command in pending:
                raise ValueError('Custom commands must follow their approved order. Run the next planned command first.')
            else:
                _plan((command, *extras))
                if session['supplemental_used']:
                    raise ValueError('Command is not approved; this session has used its one supplemental approval. Close it before requesting a new plan.')
                session['supplemental_used'] = True
                _approve(self.origin, session['instance'], command, approved_commands=extras)
                pending.extend(extra for extra in extras if extra not in READ_COMMANDS)
            now = time.monotonic()
            if min(session['expires'], session['idle_until']) <= now:
                self.close(session_id)
                raise ValueError('SSH session expired during approval.')
            def mark_output():
                session['idle_until'] = time.monotonic() + IDLE_TIMEOUT

            try:
                session['idle_until'] = now + IDLE_TIMEOUT
                result = _bounded([*session['client'], command], min(COMMAND_TIMEOUT, session['expires'] - now),
                                  on_output=mark_output)
                if result['timed_out'] or result['exit_code'] == 255:
                    self.close(session_id)
                return result
            except (OSError, subprocess.SubprocessError):
                self.close(session_id)
                raise ValueError('SSH execution failed; session closed.') from None

    def close(self, session_id):
        with self._lock:
            session = self._sessions.pop(session_id, None)
            if session is not None:
                session['timer'].cancel()
                try:
                    _stop(session['process'])
                finally:
                    shutil.rmtree(session['directory'], ignore_errors=True)
            return {'closed': True}

    def shutdown(self):
        with self._lock:
            for sid in list(self._sessions):
                self.close(sid)
