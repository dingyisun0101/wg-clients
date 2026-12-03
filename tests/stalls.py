#!/usr/bin/env python3
"""Focused live-reload/UI regression on a disposable WireGuard interface.

Creates and deletes one client, verifies progress and one-time credentials,
and checks that a sentinel peer's learned endpoint and the service lifetime
survive both operations. No production interface or VPN handshake is used.
"""
import fcntl
import os
from pathlib import Path
import pty
import re
import select
import signal
import struct
import subprocess
import sys
import tempfile
import termios
import time

BINARY = str(Path(sys.argv[1]).resolve())
INTERFACE = 'wgstallprobe'
CONF = Path('/etc/wireguard/' + INTERFACE + '.conf')
METADATA = CONF.with_suffix('.clients.toml')
UNIT = 'wg-quick@' + INTERFACE
OTHER = 'wgotherprobe'
OTHER_CONF = Path('/etc/wireguard/' + OTHER + '.conf')
OTHER_META = OTHER_CONF.with_suffix('.clients.toml')
MISSING = 'wgabsentprobe'
fd = None
pid = None
output = bytearray()


def command(*args, data=None, check=True):
    """Run a fixture helper without printing credential-bearing output."""
    result = subprocess.run(args, input=data, text=True, capture_output=True)
    if check and result.returncode:
        raise RuntimeError('Failed command: ' + args[0])
    return result.stdout.strip()


def drain():
    """Collect currently available terminal output into the private test buffer."""
    if fd is None:
        return
    while select.select([fd], [], [], .03)[0]:
        try:
            chunk = os.read(fd, 65536)
        except OSError:
            break
        if not chunk:
            break
        output.extend(chunk)


def seen(text, start=0):
    """Match text independently of ANSI movement and terminal space elision."""
    clean = re.sub(rb'\x1b\[[0-?]*[ -/]*[@-~]', b'', bytes(output[start:]))
    return re.sub(rb'\s+', b'', text) in re.sub(rb'\s+', b'', clean)


def wait_for(predicate, label, seconds=10):
    """Apply a functional deadline while continuing to drain terminal output."""
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        drain()
        if predicate():
            return
        time.sleep(.03)
    raise RuntimeError('Timeout: ' + label)


def send(text):
    """Send simulated input, allowing the event loop to process it."""
    os.write(fd, text.encode())
    time.sleep(.1)
    drain()


assert os.geteuid() == 0
fixture_files = [CONF, CONF.with_suffix(".conf.wg-clients.bak"), METADATA, METADATA.with_suffix(".toml.bak"),
                 OTHER_CONF, OTHER_CONF.with_suffix('.conf.wg-clients.bak'), OTHER_META, OTHER_META.with_suffix('.toml.bak')]
assert not any(path.exists() for path in fixture_files)
assert not Path('/etc/wireguard/' + MISSING + '.conf').exists()
assert not {INTERFACE, OTHER, MISSING}.intersection(command('/usr/bin/wg', 'show', 'interfaces').split())
try:
    with tempfile.TemporaryDirectory(prefix='wg-stall-probe-') as tmp:
        private = command('/usr/bin/wg', 'genkey')
        sentinel_private = command('/usr/bin/wg', 'genkey')
        sentinel = command('/usr/bin/wg', 'pubkey', data=sentinel_private)
        hook_runs = Path(tmp) / 'hook-runs'
        CONF.write_text(f'[Interface]\nAddress = 198.19.241.1/24\nPrivateKey = {private}\n'
                        f'PostUp = printf run >> {hook_runs}\n'
                        f'[Peer]\nPublicKey = {sentinel}\nAllowedIPs = 198.19.241.2/32\n')
        CONF.chmod(0o600)
        OTHER_CONF.write_text(f'[Interface]\nAddress = 198.19.240.1/24\nPrivateKey = {private}\n'
                              f'[Peer]\nPublicKey = {sentinel}\nAllowedIPs = 198.19.240.2/32\n')
        OTHER_CONF.chmod(0o600)
        settings = Path(tmp) / 'manager.toml'
        settings.write_text(f'default_interface = "{INTERFACE}"\n\n[[interfaces]]\ninterface = "{INTERFACE}"\nendpoint = "127.0.0.1:51820"\n'
                            'client_allowed_ips = "198.19.241.0/24"\n'
                            'require_manual_ip = true\nstatic_ip = true\n'
                            f'[[interfaces]]\ninterface = "{OTHER}"\nendpoint = "127.0.0.1:51821"\n'
                            'client_allowed_ips = "198.19.240.0/24"\nrequire_manual_ip = false\nstatic_ip = true\n'
                            f'[[interfaces]]\ninterface = "{MISSING}"\nendpoint = "127.0.0.1:51822"\n'
                            'client_allowed_ips = "198.19.239.0/24"\n')
        command('/usr/bin/systemctl', 'start', UNIT)
        command('/usr/bin/wg-quick', 'up', OTHER)
        other_before = (OTHER_CONF.read_bytes(), command('/usr/bin/wg', 'show', OTHER, 'allowed-ips'))
        # Simulate an endpoint learned after the service starts. A full restart
        # would discard it because it is absent from the persisted config.
        command('/usr/bin/wg', 'set', INTERFACE, 'peer', sentinel, 'endpoint', '127.0.0.1:59999')
        endpoints = command('/usr/bin/wg', 'show', INTERFACE, 'endpoints')
        service_started = command('/usr/bin/systemctl', 'show', UNIT, '--property=ActiveEnterTimestampMonotonic', '--value')
        pid, fd = pty.fork()
        if pid == 0:
            os.environ['TERM'] = 'xterm-256color'
            os.execv(BINARY, [BINARY, '--config', str(settings)])
        fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack('HHHH', 32, 120, 0, 0))
        wait_for(lambda: seen(b'WireGuard clients'), 'startup')
        unchanged = (CONF.read_bytes(), METADATA.read_bytes(), command('/usr/bin/wg', 'show', INTERFACE, 'allowed-ips'))
        for address, error in [('', b'A manually entered IPv4 address is required'),
                               ('198.19.241.2', b'Client IP is already reserved'),
                               ('198.19.242.42', b'Client IP must be inside')]:
            start = len(output)
            send('n')
            send('rejected-probe\r')
            send(address + '\r')
            wait_for(lambda: seen(error, start), 'manual address rejection')
            assert unchanged == (CONF.read_bytes(), METADATA.read_bytes(), command('/usr/bin/wg', 'show', INTERFACE, 'allowed-ips'))
            assert b'PrivateKey = ' not in output, 'Rejected input exposed credentials'
        send('n')
        send('stall-probe\r')
        send('198.19.241.42\r')
        creation_start = len(output)
        send('\rq')  # A queued quit must not execute after the transaction.
        wait_for(lambda: seen(b'Press Enter after copying', creation_start), 'credentials')
        assert seen(b'Working', creation_start), 'Creation did not render progress'
        assert len(re.findall(rb'PrivateKey = [A-Za-z0-9+/=]{44}', output)) == 1
        client_private = re.findall(rb'PrivateKey = ([A-Za-z0-9+/=]{44})', output)[0]
        assert f'private_key = "{client_private.decode()}"' in METADATA.read_text()
        assert METADATA.stat().st_mode & 0o777 == 0o600
        assert client_private.decode() not in CONF.read_text()
        assert b'Address = 198.19.241.42/32' in output
        assert 'AllowedIPs = 198.19.241.42/32' in CONF.read_text()
        assert sentinel + '\t127.0.0.1:59999' in command('/usr/bin/wg', 'show', INTERFACE, 'endpoints')
        resume_start = len(output)
        send('\r')
        wait_for(lambda: seen(b'WireGuard clients', resume_start), 'resume')
        display_start = len(output)
        send('\x1b[B')  # Select the newly created client after the sentinel.
        wait_for(lambda: seen(client_private, display_start), 'retained private key display')
        refresh_start = len(output)
        send('\x1b[15~')  # F5 reloads retained credentials from metadata.
        wait_for(lambda: seen(b'Refreshed.', refresh_start), 'retained metadata refresh')
        send('d')
        delete_start = len(output)
        send('DELETE\rq')
        wait_for(lambda: seen(b'DELETE completed', delete_start), 'delete completion')
        assert seen(b'Working', delete_start), 'Deletion did not render progress'
        assert command('/usr/bin/wg', 'show', INTERFACE, 'peers') == sentinel
        assert client_private.decode() not in METADATA.read_text()
        assert client_private.decode() in METADATA.with_suffix('.toml.bak').read_text()
        assert METADATA.with_suffix('.toml.bak').stat().st_mode & 0o777 == 0o600
        assert command('/usr/bin/wg', 'show', INTERFACE, 'endpoints') == endpoints
        assert command('/usr/bin/systemctl', 'show', UNIT, '--property=ActiveEnterTimestampMonotonic', '--value') == service_started
        assert hook_runs.read_text() == 'run', 'Peer changes reran interface hooks'
        assert other_before == (OTHER_CONF.read_bytes(), command('/usr/bin/wg', 'show', OTHER, 'allowed-ips'))
        first_before = (CONF.read_bytes(), METADATA.read_bytes(), command('/usr/bin/wg', 'show', INTERFACE, 'allowed-ips'))
        switch_start = len(output)
        send('\t')
        wait_for(lambda: seen(b'Managing wgotherprobe', switch_start), 'switch to second interface')
        rename_start = len(output)
        send('r'); send('other-config-client\r')
        wait_for(lambda: '# wg-tui-name: other-config-client' in OTHER_CONF.read_text(), 'rename on second interface')
        wait_for(lambda: seen(b'Client renamed; WireGuard reloaded.', rename_start), 'second interface rename completion')
        failed_start = len(output)
        send('w'); send(MISSING + '\r')
        wait_for(lambda: seen(b'Cannot load wgabsentprobe', failed_start), 'failed switch')
        send('c'); send('Only on second interface\r')
        wait_for(lambda: OTHER_META.exists() and 'Only on second interface' in OTHER_META.read_text(), 'second interface metadata')
        assert first_before == (CONF.read_bytes(), METADATA.read_bytes(), command('/usr/bin/wg', 'show', INTERFACE, 'allowed-ips'))
        switch_start = len(output)
        send('\x1b[Z')  # Shift+Tab returns from second to first.
        wait_for(lambda: seen(b'Managing wgstallprobe', switch_start), 'switch back')
        command(BINARY, '--config', str(settings), '--interface', INTERFACE, '--check')
        result = subprocess.run([BINARY, '--config', str(settings), '--check'],text=True,capture_output=True)
        assert result.returncode != 0 and MISSING in result.stderr
        assert INTERFACE + ':' in result.stdout and OTHER + ':' in result.stdout
        assert command('/usr/bin/systemctl', 'show', UNIT, '--property=ActiveEnterTimestampMonotonic', '--value') == service_started
        send('q')
        wait_for(lambda: os.waitpid(pid, os.WNOHANG)[0] != 0, 'exit')
        pid = None
        print('PASS: multi-interface switching and isolation, failed switch recovery, selected/all config checks, manual fixed IP, retained keys, create/delete progress, learned endpoint and service preserved')
finally:
    if pid:
        try:
            os.kill(pid, signal.SIGTERM)
            os.waitpid(pid, 0)
        except (ProcessLookupError, ChildProcessError):
            pass
    if fd is not None:
        os.close(fd)
    command('/usr/bin/systemctl', 'stop', UNIT, check=False)
    command('/usr/bin/systemctl', 'reset-failed', UNIT, check=False)
    command('/usr/bin/wg-quick', 'down', OTHER, check=False)
    for path in fixture_files:
        path.unlink(missing_ok=True)
