#!/usr/bin/env python3
"""Exercise installer staging, upgrades, file permissions, and input rejection."""
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile

source = Path(__file__).resolve().parents[1]
binary = Path(sys.argv[1]).resolve()


def run(destination, *args, succeeds=True):
    result = subprocess.run(
        [str(source / 'install.sh'), '--binary', str(binary), '--destdir', str(destination), *args],
        text=True, capture_output=True,
    )
    assert (result.returncode == 0) == succeeds, result.stdout + result.stderr
    return result


with tempfile.TemporaryDirectory(prefix='wg-clients-install-test-') as tmp:
    destination = Path(tmp) / 'stage'
    run(destination, '--endpoint', 'vpn.example.com:51820', '--allowed-ips', '10.77.0.0/16')
    installed = destination / 'usr/local/bin/wg-clients'
    settings = destination / 'etc/wireguard/wg-clients.toml'
    assert installed.read_bytes() == binary.read_bytes()
    assert stat.S_IMODE(installed.stat().st_mode) == 0o755
    assert stat.S_IMODE(settings.stat().st_mode) == 0o600
    assert 'require_manual_ip = false' in settings.read_text()
    assert 'static_ip = true' in settings.read_text()
    subprocess.run([str(installed), '--help'], check=True, stdout=subprocess.DEVNULL)
    preserved = settings.read_bytes() + b'# administrator customization\n'
    settings.write_bytes(preserved)
    run(destination)
    assert settings.read_bytes() == preserved
    run(destination, '--endpoint', 'changed.example.com:51900', '--allowed-ips', '10.88.0.0/16')
    run(destination, '--require-manual-ip')
    assert settings.read_bytes() == preserved
    run(destination, '--endpoint', 'bad\nendpoint:51820', succeeds=False)
    run(destination, '--endpoint', 'vpn.example.com:99999', succeeds=False)
    run(destination, '--allowed-ips', 'not-a-network', succeeds=False)
    run(destination, '--dns', 'not-an-address', succeeds=False)
    run(destination, '--interface', '../bad', succeeds=False)
    assert settings.read_bytes() == preserved
    fresh = Path(tmp) / 'fresh'
    run(fresh, succeeds=False)
    assert not (fresh / 'usr/local/bin/wg-clients').exists()
    assert not (fresh / 'etc/wireguard/wg-clients.toml').exists()
    run(fresh, '--endpoint', '[2001:db8::1]:51820', '--allowed-ips', '10.77.0.0/16, fd00::/64', '--dns', '1.1.1.1,2606:4700:4700::1111', '--require-manual-ip')
    assert 'require_manual_ip = true' in (fresh / 'etc/wireguard/wg-clients.toml').read_text()
    assert 'endpoint = "[2001:db8::1]:51820"' in (fresh / 'etc/wireguard/wg-clients.toml').read_text()
    assert not list(destination.rglob('.wg-clients*'))
    print('PASS: installer staging, executable, modes, upgrade preservation, invalid input rejection, IPv6 settings, cleanup')
