#!/usr/bin/env bash
set -euo pipefail

usage() {
    cat <<'HELP'
Usage: ./install.sh [options]

Build and install wg-clients for an existing Linux wg-quick server.
Existing settings are preserved; the old single-interface format is upgraded once.
The installer does not restart WireGuard.

  --interface NAME     Server interface (default: wg0)
  --endpoint HOST:PORT  Public endpoint; required when creating settings
  --allowed-ips CIDRS  Client routes; required when creating settings
  --dns IPS            Optional comma-separated client DNS addresses
  --require-manual-ip  Require an IPv4 address when creating each client
  --binary PATH        Install an existing executable instead of building with Cargo
  --install-deps       Install Debian/Ubuntu dependencies and Rust if missing
  --destdir DIR        Stage files under an absolute directory without sudo or
                       checking for a live WireGuard installation
  -h, --help           Show this help

Example:
  ./install.sh --endpoint vpn.example.com:51820 --allowed-ips 10.77.0.0/16
HELP
}
fail() { printf 'Error: %s\n' "$*" >&2; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || fail "Missing $1. See README.md or use --install-deps on Debian/Ubuntu."; }

interface=wg0
endpoint=
allowed_ips=
dns=
binary=
destdir=
install_deps=false
require_manual_ip=false
while (($#)); do
    case "$1" in
        --interface|--endpoint|--allowed-ips|--dns|--binary|--destdir)
            (($# >= 2)) || fail "$1 requires a value"
            case "$1" in
                --interface) interface=$2;;
                --endpoint) endpoint=$2;;
                --allowed-ips) allowed_ips=$2;;
                --dns) dns=$2;;
                --binary) binary=$2;;
                --destdir) destdir=$2;;
            esac
            shift 2;;
        --install-deps) install_deps=true; shift;;
        --require-manual-ip) require_manual_ip=true; shift;;
        --help|-h) usage; exit 0;;
        *) fail "Unknown option: $1";;
    esac
done

[[ $(uname -s) == Linux ]] || fail 'Linux is required.'
[[ $interface =~ ^[a-zA-Z0-9_=+.-]{1,15}$ ]] || fail 'Invalid interface name.'
[[ -z $destdir || $destdir == /* ]] || fail '--destdir must be an absolute path.'
[[ $destdir != / ]] || fail 'Omit --destdir to install on this system.'
[[ -z $destdir || $install_deps == false ]] || fail '--destdir cannot be combined with --install-deps.'
destdir=${destdir%/}
source_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
settings="$destdir/etc/wireguard/wg-clients.toml"
bin_dir="$destdir/usr/local/bin"
as_root=()
if [[ -z $destdir && $EUID != 0 ]]; then
    need sudo
    as_root=(sudo)
fi
run() { "${as_root[@]}" "$@"; }

if $install_deps; then
    need apt-get
    run apt-get update
    packages=(ca-certificates curl openssh-client python3 wireguard-tools)
    if [[ -z $binary ]]; then packages+=(build-essential pkg-config); fi
    run apt-get install -y "${packages[@]}"
    if [[ -z $binary ]] && ! command -v cargo >/dev/null 2>&1; then
        rustup_script=$(mktemp)
        if ! curl --proto '=https' --tlsv1.2 --fail --show-error --silent \
            https://sh.rustup.rs -o "$rustup_script"; then
            rm -f -- "$rustup_script"
            fail 'Cannot download the official Rust installer.'
        fi
        if ! sh "$rustup_script" -y --profile minimal --no-modify-path; then
            rm -f -- "$rustup_script"
            fail 'Rust installation failed.'
        fi
        rm -f -- "$rustup_script"
        export PATH="$HOME/.cargo/bin:$PATH"
    fi
fi
need python3

# Validate all supplied values before interpolating them into TOML or installing files.
python3 - "$interface" "$endpoint" "$allowed_ips" "$dns" <<'PY'
import ipaddress
import re
import sys
_, interface, endpoint, routes, dns = sys.argv
try:
    for value in (endpoint, routes, dns):
        if any(ord(c) < 32 or ord(c) > 126 or c in '\\"' for c in value):
            raise ValueError('Values must be printable ASCII without quotes or backslashes')
    if endpoint:
        host, port = endpoint.rsplit(':', 1)
        if not 1 <= int(port) <= 65535:
            raise ValueError('Endpoint port must be 1 through 65535')
        if host.startswith('[') and host.endswith(']'):
            ipaddress.IPv6Address(host[1:-1])
        elif not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9.-]*', host):
            raise ValueError('Endpoint must be hostname:port, IPv4:port, or [IPv6]:port')
    if routes:
        for route in routes.split(','):
            ipaddress.ip_network(route.strip(), strict=False)
    if dns:
        for address in dns.split(','):
            ipaddress.ip_address(address.strip())
except (ValueError, TypeError) as error:
    sys.exit('Invalid setting: ' + str(error))
PY

new_settings=true
if run test -e "$settings" || run test -L "$settings"; then
    new_settings=false
    printf 'Preserving existing settings: %s\n' "$settings"
else
    [[ -n $endpoint && -n $allowed_ips ]] || fail 'New settings require --endpoint and --allowed-ips. See --help.'
fi
if [[ -z $destdir ]]; then
    need wg
    need wg-quick
    need systemctl
    run test -f "/etc/wireguard/$interface.conf" || fail "Configure /etc/wireguard/$interface.conf first."
fi

if [[ -z $binary ]]; then
    need cargo
    printf 'Building release binary from %s\n' "$source_dir"
    # Keep the artifact location predictable even if CARGO_TARGET_DIR is set.
    cargo build --locked --release --manifest-path "$source_dir/Cargo.toml" --target-dir "$source_dir/target"
    binary="$source_dir/target/release/wg-clients"
fi
[[ -f $binary && -x $binary ]] || fail "Not an executable file: $binary"
"$binary" --help >/dev/null || fail 'Executable cannot run on this machine (check architecture and libc compatibility).'

local_settings=
bin_tmp=
config_tmp=
migration_backup=
cleanup() {
    local status=$?
    if ((status != 0)) && [[ -n $migration_backup ]]; then
        run cp -- "$migration_backup" "$settings"
    fi
    [[ -z $local_settings ]] || rm -f -- "$local_settings"
    [[ -z $bin_tmp ]] || run rm -f -- "$bin_tmp"
    [[ -z $config_tmp ]] || run rm -f -- "$config_tmp"
    return 0
}
trap cleanup EXIT
run install -d -m 0755 "$bin_dir"
if $new_settings; then
    local_settings=$(mktemp)
    printf 'default_interface = "%s"\n\n[[interfaces]]\ninterface = "%s"\nendpoint = "%s"\nclient_allowed_ips = "%s"\ndns = "%s"\nrequire_manual_ip = %s\nstatic_ip = true\n' \
        "$interface" "$interface" "$endpoint" "$allowed_ips" "$dns" "$require_manual_ip" >"$local_settings"
    run mkdir -p -- "$(dirname -- "$settings")"
    config_tmp=$(run mktemp "$(dirname -- "$settings")/.wg-clients-config.XXXXXX")
    run install -m 0600 -- "$local_settings" "$config_tmp"
    # A hard link creates the destination atomically and refuses to overwrite it.
    run ln -- "$config_tmp" "$settings" || fail 'Settings appeared during installation; they were preserved. Retry the installer.'
else
    # One-time format conversion belongs in installation, not runtime parsing.
    migrated=$(run python3 - "$settings" <<'PY'
import os
from pathlib import Path
import re
import sys
import tempfile
path = Path(sys.argv[1])
original = path.read_bytes()
text = original.decode()
if re.search(r'^\s*\[\[\s*interfaces\s*\]\]', text, re.M):
    sys.exit(0)
match = re.search(r'''^\s*interface\s*=\s*["']([A-Za-z0-9_=+.-]{1,15})["']\s*(?:\#.*)?$''', text, re.M)
if not match or re.search(r'^\s*\[', text, re.M):
    sys.exit('Cannot upgrade manager settings: expected the original single-interface format')
def write(destination, data):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        name = stream.name
        os.fchmod(stream.fileno(), 0o600)
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    try:
        os.replace(name, destination)
    finally:
        if os.path.exists(name): os.unlink(name)
backup = Path(str(path) + '.wg-clients.bak')
write(backup, original)
if path.read_bytes() != original:
    sys.exit('Manager settings changed during upgrade; retry')
write(path, ('default_interface = "' + match[1] + '"\n\n[[interfaces]]\n' + text).encode())
print('converted')
PY
    )
    if [[ $migrated == converted ]]; then
        migration_backup="$settings.wg-clients.bak"
        printf 'Upgraded manager settings; original saved at %s\n' "$migration_backup"
    fi
fi
bin_tmp=$(run mktemp "$bin_dir/.wg-clients.XXXXXX")
run install -m 0755 -- "$binary" "$bin_tmp"
run mv -f -- "$bin_tmp" "$bin_dir/wg-clients"
bin_tmp=
# Once the new executable is active, retain its matching settings format.
migration_backup=
if [[ -z $destdir ]]; then
    # Also keep a preexisting server private key out of world-readable config files.
    run chmod 0600 "/etc/wireguard/$interface.conf"
fi
printf '\nInstalled: %s/wg-clients\nSettings: %s\n' "$bin_dir" "$settings"
if [[ -z $destdir ]]; then
    printf 'Verify: sudo wg-clients --check\nLaunch: sudo wg-clients\n'
else
    printf 'Staged installation only; no live configuration or services were changed.\n'
fi
