#!/usr/bin/env python3
"""Root integration check using disposable interfaces; never uses production wg0."""
import fcntl
import os
from pathlib import Path
import pty
import re
import select
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import termios
import time

SERVER = 'wgctest'
CLIENT = 'wgctestc'
CONF = Path('/etc/wireguard/wgctest.conf')
METADATA = CONF.with_suffix('.clients.toml')
UNIT = 'wg-quick@wgctest.service'
BINARY = sys.argv[1]


def run(*args, data=None, check=True):
    p = subprocess.run(args, input=data, text=True, capture_output=True)
    if check and p.returncode:
        raise RuntimeError('Command failed: ' + ' '.join(args[:3]))
    return p.stdout.strip()


def wait_for(predicate, label, seconds=10):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        drain()
        if predicate():
            return
        time.sleep(.05)
    raise RuntimeError('Timeout: ' + label)


buffer = bytearray()
fd = None
pid = None


def drain():
    if fd is None:
        return
    while select.select([fd], [], [], .05)[0]:
        try:
            chunk = os.read(fd, 65536)
        except OSError:
            break
        if not chunk:
            break
        buffer.extend(chunk)


def seen(text, since=0):
    clean = re.sub(rb'\x1b\[[0-?]*[ -/]*[@-~]', b'', bytes(buffer[since:]))
    return re.sub(rb'\s+', b'', text) in re.sub(rb'\s+', b'', clean)


def send(data):
    os.write(fd, data.encode())
    time.sleep(.15)
    drain()


assert os.geteuid() == 0
assert not CONF.exists(), 'Reserved test config already exists'
assert not METADATA.exists(), 'Reserved test metadata already exists'
assert not METADATA.with_suffix('.toml.bak').exists(), 'Reserved metadata backup already exists'
assert SERVER not in run('/usr/bin/wg', 'show', 'interfaces').split()
assert CLIENT not in run('/usr/bin/wg', 'show', 'interfaces').split()
with tempfile.TemporaryDirectory(prefix='wg-clients-test-') as tmp:
    try:
        key = run('/usr/bin/wg', 'genkey')
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.bind(('127.0.0.1', 0))
            port = sock.getsockname()[1]
        CONF.write_text(f'[Interface]\nAddress = 198.18.99.1/24\nListenPort = {port}\nPrivateKey = {key}\nMTU = 1300\nPostUp = if [ -e {tmp}/fail-once ]; then rm -f {tmp}/fail-once; exit 1; fi\n')
        CONF.chmod(0o600)
        settings = Path(tmp) / 'settings.toml'
        settings.write_text(f'interface = "{SERVER}"\nendpoint = "127.0.0.1:{port}"\nclient_allowed_ips = "198.18.99.0/24"\n')
        run('/usr/bin/systemctl', 'start', UNIT)
        run(BINARY, '--config', str(settings), '--check')
        assert not METADATA.exists(), '--check must not initialize metadata'
        pid, fd = pty.fork()
        if pid == 0:
            os.environ['TERM'] = 'xterm-256color'
            os.execv(BINARY, [BINARY, '--config', str(settings)])
        fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack('HHHH', 32, 120, 0, 0))
        wait_for(lambda: seen(b'WireGuard clients'), 'TUI startup')
        assert METADATA.exists()
        assert METADATA.stat().st_mode & 0o777 == 0o600
        send('n')
        send('integration-client\r')
        send('Temporary integration device\r')
        wait_for(lambda: seen(b'Press Enter after copying'), 'one-time credentials')
        keys = re.findall(rb'PrivateKey = ([A-Za-z0-9+/=]{44})', buffer)
        assert len(keys) == 1, 'Credentials must print once'
        client_private = keys[0].decode()
        client_public = run('/usr/bin/wg', 'pubkey', data=client_private)
        server_public = run('/usr/bin/wg', 'show', SERVER, 'public-key')
        assert client_public in run('/usr/bin/wg', 'show', SERVER, 'peers')
        assert 'AllowedIPs = 198.18.99.2/32' in CONF.read_text()
        assert client_private not in CONF.read_text()
        assert client_private not in CONF.with_suffix('.conf.wg-clients.bak').read_text()
        assert client_private not in METADATA.read_text()
        assert 'description = "Temporary integration device"' in METADATA.read_text()
        assert b'MTU = 1300' in buffer
        # Use the printed configuration to complete an actual WireGuard handshake.
        run('/usr/sbin/ip', 'link', 'add', CLIENT, 'type', 'wireguard')
        run('/usr/bin/wg', 'setconf', CLIENT, '/dev/stdin', data=f'[Interface]\nPrivateKey = {client_private}\n[Peer]\nPublicKey = {server_public}\nEndpoint = 127.0.0.1:{port}\nAllowedIPs = 198.18.99.0/24\nPersistentKeepalive = 1\n')
        run('/usr/sbin/ip', 'link', 'set', CLIENT, 'up')
        wait_for(lambda: run('/usr/bin/wg', 'show', SERVER, 'latest-handshakes').split()[-1] != '0', 'client handshake')
        send('\r')
        wait_for(lambda: seen(b'WireGuard clients'), 'return to TUI')
        service_started = run('/usr/bin/systemctl', 'show', UNIT, '--property=ActiveEnterTimestampMonotonic', '--value')
        config_before_description = CONF.read_text()
        send('c'); send('\x15Lab laptop · café\r')
        wait_for(lambda: 'description = "Lab laptop · café"' in METADATA.read_text(), 'edit description')
        assert CONF.read_text() == config_before_description
        assert service_started == run('/usr/bin/systemctl', 'show', UNIT, '--property=ActiveEnterTimestampMonotonic', '--value')
        saved_metadata = METADATA.read_text()
        send('c'); send('\x15discard this\x1b')
        assert METADATA.read_text() == saved_metadata, 'Cancelled description must not be saved'
        METADATA.write_text(saved_metadata + '# external metadata edit\n')
        external_metadata = METADATA.read_text()
        send('c'); send('\x15must not overwrite\r')
        wait_for(lambda: seen(b'descriptions changed externally'), 'metadata conflict detection')
        assert METADATA.read_text() == external_metadata
        assert service_started == run('/usr/bin/systemctl', 'show', UNIT, '--property=ActiveEnterTimestampMonotonic', '--value')
        send('\x1b[15~')  # F5
        send('r'); send('renamed-client\r')
        wait_for(lambda: '# wg-tui-name: renamed-client' in CONF.read_text(), 'rename')
        assert 'description = "Lab laptop · café"' in METADATA.read_text()
        send('e'); send('DISABLE\r')
        wait_for(lambda: client_public not in run('/usr/bin/wg', 'show', SERVER, 'peers'), 'disable')
        assert '# wg-tui-disabled: [Peer]' in CONF.read_text()
        assert 'description = "Lab laptop · café"' in METADATA.read_text()
        send('e'); send('ENABLE\r')
        wait_for(lambda: client_public in run('/usr/bin/wg', 'show', SERVER, 'peers'), 'enable')
        wait_for(lambda: run('/usr/bin/systemctl', 'is-active', UNIT, check=False) == 'active', 'enable service completion')
        # Make a transient PostUp failure; rollback must recover automatically.
        stable = CONF.read_text()
        stable_metadata = METADATA.read_text()
        (Path(tmp) / 'fail-once').touch()
        rollback_start = len(buffer)
        send('r'); send('rollback-test\r')
        wait_for(lambda: seen(b'rolled back', rollback_start), 'restart failure rollback')
        assert CONF.read_text() == stable, 'Failed change was not reverted'
        assert METADATA.read_text() == stable_metadata, 'Failed change must restore metadata'
        assert run('/usr/bin/systemctl', 'is-active', UNIT) == 'active'
        assert client_public in run('/usr/bin/wg', 'show', SERVER, 'peers')
        # Creation failure must roll back the new description entry as well.
        (Path(tmp) / 'fail-once').touch()
        rollback_start = len(buffer)
        send('n'); send('failed-client\r'); send('Description should roll back\r')
        wait_for(lambda: seen(b'rolled back', rollback_start), 'create failure metadata rollback')
        assert CONF.read_text() == stable
        assert METADATA.read_text() == stable_metadata
        assert run('/usr/bin/wg', 'show', SERVER, 'peers') == client_public
        # Detect a peer added externally without losing it or editing the file.
        extra_private = run('/usr/bin/wg', 'genkey')
        extra_public = run('/usr/bin/wg', 'pubkey', data=extra_private)
        run('/usr/bin/wg', 'set', SERVER, 'peer', extra_public, 'allowed-ips', '198.18.99.50/32')
        send('r'); send('must-not-apply\r')
        wait_for(lambda: seen(b'Live peers differ'), 'live drift detection')
        assert CONF.read_text() == stable
        assert extra_public in run('/usr/bin/wg', 'show', SERVER, 'peers')
        run('/usr/bin/wg', 'set', SERVER, 'peer', extra_public, 'remove')
        external = stable + '# external edit\n'
        CONF.write_text(external)
        send('r'); send('must-not-apply\r')
        wait_for(lambda: seen(b'Config changed externally'), 'file conflict detection')
        assert CONF.read_text() == external
        send('\x1b[15~')  # F5
        send('d'); send('DELETE\r')
        wait_for(lambda: client_public not in run('/usr/bin/wg', 'show', SERVER, 'peers'), 'delete')
        assert client_public not in CONF.read_text()
        assert client_public not in METADATA.read_text(), 'Deletion must remove current metadata'
        assert len(re.findall(rb'PrivateKey = ([A-Za-z0-9+/=]{44})', buffer)) == 1
        run(BINARY, '--config', str(settings), '--check')
        send('q')
        _, status = os.waitpid(pid, 0)
        pid = None
        assert os.waitstatus_to_exitcode(status) == 0
        print('PASS: create, one-time credentials, handshake, description edit/cancel without restart, metadata conflict detection, rename, disable, enable, rollback, delete, clean exit')
    finally:
        if pid:
            try:
                os.kill(pid, signal.SIGTERM)
                os.waitpid(pid, 0)
            except (ProcessLookupError, ChildProcessError):
                pass
        if fd is not None:
            os.close(fd)
        run('/usr/sbin/ip', 'link', 'delete', CLIENT, check=False)
        run('/usr/bin/systemctl', 'stop', UNIT, check=False)
        run('/usr/bin/systemctl', 'reset-failed', UNIT, check=False)
        CONF.unlink(missing_ok=True)
        CONF.with_suffix('.conf.wg-clients.bak').unlink(missing_ok=True)
        METADATA.unlink(missing_ok=True)
        METADATA.with_suffix('.toml.bak').unlink(missing_ok=True)
