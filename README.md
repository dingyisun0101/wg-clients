# wg-clients

A small Rust terminal application for managing clients on an existing Linux WireGuard server.

- Switch between multiple WireGuard server configs, each with its own clients and settings.
- Browse existing peers, public keys, endpoints, handshakes, and traffic counters.
- Create a named client with a chosen IPv4 address, or automatically select a free one when allowed.
- Rename, disable, enable, or delete clients.
- Add a description to each client, stored alongside the server configuration.
- Apply peer changes live without restarting WireGuard, with private backups and rollback on failure.
- Print a complete new client configuration for copying and retain its private key for display in the manager.
- Export a ready-to-import WireGuard profile and send it directly to a Linux client over SSH.

## Requirements

- A Linux server using `wg-quick` and systemd, with a working `/etc/wireguard/INTERFACE.conf` and corresponding `wg-quick@INTERFACE` service.
- Root access through `sudo` or a root login.
- An interactive terminal; use `ssh -t` when connecting remotely.
- Python 3 for the installer and integration tests.
- A current stable Rust toolchain and a C toolchain when building from source. Rust is not needed when installing a compatible prebuilt binary.

This application manages clients on an existing server. Set up the server, firewall, forwarding, and any router UDP port forwarding first. For automatic allocation, the interface must have an IPv4 subnet between /12 and /30. `SaveConfig=true` must be disabled because wg-quick would overwrite file edits during shutdown.

## Install

Clone the repository onto the WireGuard server:

```sh
git clone https://github.com/dingyisun0101/wg-clients.git
cd wg-clients
```

Choose your real public WireGuard endpoint and the networks clients should route through the tunnel. The values below are examples; replace them for your deployment:

```sh
./install.sh \
  --endpoint vpn.example.com:51820 \
  --allowed-ips 10.77.0.0/16
```

The installer builds a release binary, installs it at `/usr/local/bin/wg-clients`, and creates `/etc/wireguard/wg-clients.toml` with mode 0600. It uses sudo for system writes when run as a regular user. Existing manager settings are preserved on subsequent runs. The installer converts the original single-interface format once and saves the original at `wg-clients.toml.wg-clients.bak` (mode 0600). The selected server configuration is restricted to mode 0600 to protect its private key. Installation does not restart WireGuard.

On Debian or Ubuntu, install build/runtime dependencies and install Rust if missing automatically:

```sh
./install.sh --install-deps \
  --endpoint vpn.example.com:51820 \
  --allowed-ips 10.77.0.0/16
```

`--install-deps` uses apt and downloads the official Rust installer from `sh.rustup.rs` if Cargo is missing. Run it as your regular user so Rust is installed in that user's account. On other distributions, install Python 3, WireGuard tools, systemd, Rust, and a C build toolchain using your normal package manager, then run the installer without that flag.

Optional arguments:

| Argument | Purpose |
| --- | --- |
| `--interface wg1` | Select an interface other than the default `wg0`. |
| `--dns 1.1.1.1,1.0.0.1` | Include DNS server addresses in newly created profiles. |
| `--require-manual-ip` | Require manual client addresses in newly created settings. |
| `--binary /path/to/wg-clients` | Install a compatible executable without building or needing Rust. |
| `--destdir /absolute/staging/path` | Stage files without sudo or live server checks; intended for packaging and installer tests. |
| `--help` | Show installer options. |

When settings already exist, command-line endpoint, routes, DNS, and IP policy do not replace them. Edit the settings file to change those values. For a custom interface, pass the same `--interface` on upgrades.

Verify and launch:

```sh
sudo wg-clients --check
sudo wg-clients
```

From another machine:

```sh
ssh -t user@vpn.example.com 'sudo wg-clients'
```

## Configure

Edit `/etc/wireguard/wg-clients.toml` with a root-capable editor. A placeholder example is included in `wg-clients.toml.example`:

```toml
default_interface = "wg0"

[[interfaces]]
interface = "wg0"
endpoint = "vpn.example.com:51820"
client_allowed_ips = "10.77.0.0/16"
dns = ""
require_manual_ip = true
static_ip = true

[[interfaces]]
interface = "wg1"
endpoint = "vpn.example.com:51821"
client_allowed_ips = "10.88.0.0/16"
dns = ""
require_manual_ip = true
static_ip = true
```

| Setting | Meaning |
| --- | --- |
| `default_interface` | Top-level name of the interface selected at startup. It must match one entry. |
| `[[interfaces]]` | One entry per managed server config. The remaining settings below belong inside each entry. |
| `interface` | Unique existing server interface name, for example `wg0` for `/etc/wireguard/wg0.conf`. |
| `endpoint` | Public hostname or IP and UDP port clients use to reach the server. Bracket IPv6 addresses, for example `[2001:db8::1]:51820`. |
| `client_allowed_ips` | Comma-separated routes installed on new clients. Match your intended VPN routing. |
| `dns` | Optional comma-separated DNS server IP addresses; empty applies no DNS override. |
| `require_manual_ip` | `true` requires an IPv4 address for each new client. `false` (default) permits either a chosen address or blank for automatic selection. |
| `static_ip` | `true` (default) explicitly requires fixed client addresses. `false` is rejected: this manager does not implement dynamic address leasing. |

The example above registers two interfaces and enables manual + static addressing for each. Enter a bare IPv4 address such as `10.77.0.10`, without `/32`. The address must be a usable host in the server interface's first IPv4 subnet; network, broadcast, server, existing peer, and disabled peer addresses are rejected, including addresses covered by peer route ranges. Invalid input returns an error in the TUI before generating credentials or changing files.

Both manual and automatic selection write the chosen address as `Address = IP/32` in the printed client profile and `AllowedIPs = IP/32` on the server. Automatic selection happens once at creation; it is not DHCP. The manager never renumbers a client during refresh, rename, description edits, disable/enable, or live reload. Disabling reserves the address; deleting releases it for reuse. These policies govern manager operations; external tools and client administrators can still edit their own configurations.

Automatic selection uses the first free IPv4 address in the server subnet, excluding the server's addresses and all existing peer routes, including disabled peers. New clients inherit the server MTU when it is specified. A full tunnel also needs working forwarding/NAT and appropriate IPv6 handling; changing client routes alone does not configure those server features.

The installer writes both IP policy settings for new installations; existing files that omit them retain automatic selection with fixed addresses. The TUI title and `--check` show the active IP policy. Existing profiles keep their current settings. Changes to endpoint, routes, DNS, or MTU affect profiles created or exported afterward. Copies already on client machines are unchanged. Restart the TUI after editing manager settings. To use another settings file:

```sh
sudo wg-clients --config /path/to/settings.toml
sudo wg-clients --config /path/to/settings.toml --check
```

### Multiple WireGuard configs

Add an `[[interfaces]]` entry for each existing server configuration you want to manage, then restart the TUI. Set its actual endpoint/UDP port, client routes, DNS, and IP policy independently. Entries are explicit; the manager does not invent settings for unlisted `.conf` files or create new server interfaces.

Use Tab for the next configured interface, Shift+Tab for the previous one, or `w` to choose an interface by name from the displayed list. The header shows the current interface, its IP policy, and its position in the list. Switching loads that interface's clients, descriptions, retained private keys, and runtime statistics. It does not reload or restart WireGuard. A failed switch leaves the prior selection intact.

The selected interface must already be running. Start it using your normal service management, such as `sudo systemctl start wg-quick@wg1`, before selecting it. The manager does not start or stop interfaces. Use `--interface` to launch directly into another configured interface if the default is stopped:

```sh
sudo wg-clients --interface wg1
sudo wg-clients --interface wg1 --check
```

`--check` alone checks every listed interface, reports each result, and exits with failure if any is unreadable, stopped, or inconsistent. Adding `--interface NAME` limits the check to that entry. Checks remain read-only.

Client changes apply only to the selected interface. For example, `wg0` uses `wg0.clients.toml` and `wg0.conf.wg-clients.bak`; `wg1` uses `wg1.clients.toml` and `wg1.conf.wg-clients.bak`. Names and IP reservations are scoped to each config. Identical client public keys in different configs still have separate descriptions and retained-key records. Use distinct, appropriate subnets and ports when setting up server interfaces; the manager does not configure OS routing between them.

## Manage clients

| Key | Action |
| --- | --- |
| Up/Down or j/k | Select a client. |
| Tab / Shift+Tab | Switch to the next / previous configured WireGuard interface. |
| w | Choose a configured WireGuard interface by name. |
| x | Export the selected client profile to a Linux SSH account. |
| n | Create a client; enter a unique name, an IPv4 address (required or optional according to settings), and an optional description. |
| r | Rename the selected client. |
| c | Edit the selected client's description; Enter saves, Ctrl+U clears, Esc cancels. |
| e | Enable or disable the selected client; type the displayed confirmation word. |
| d | Delete the selected client; type `DELETE` to confirm. |
| F5 | Reread server configuration and peer status. |
| q or Esc | Quit; Esc also cancels a prompt. |

Existing unnamed peers appear under their assigned address. Names can contain 1–48 ASCII letters, numbers, spaces, hyphens, underscores, or periods. Details show the public key, the client private key directly underneath it, endpoint, latest handshake, and received/transmitted bytes. Status refreshes every five seconds. A missing or old handshake alone does not indicate a configuration error; the client may be offline. Handshake and traffic counters reset when WireGuard restarts.

The TUI uses a dark, high-contrast palette with distinct colors for each purpose:

| Color | Meaning |
| --- | --- |
| Green | Enabled state, successful operations, and handshakes within the last three minutes. |
| Amber | Older handshakes, rollback notices, warnings, and disable confirmations. |
| Red | Errors, critical recovery messages, and delete confirmations. |
| Violet | Client descriptions and the description editor. |
| Blue / cyan | Addresses, connection details, navigation, and transmit counters. |
| Muted gray | Disabled clients, missing handshakes, and secondary information. |

Text labels remain visible alongside color. The selected row keeps its state and handshake colors, and a separate status panel highlights operation results. Handshake age is shown in seconds, minutes, hours, or days; the three-minute color threshold is a visual cue, not a connectivity test. Enabled means the peer is configured, not that its device is online. A terminal with true-color support displays the full palette. Printed client credentials remain plain text for copying.

Creating, renaming, enabling, disabling, or deleting a client applies peer settings immediately using `wg syncconf`. The interface stays up, so unchanged peers retain their sessions and learned endpoints. Editing a description only updates metadata. The application does not restart the service or rerun interface hooks for peer changes.

Client changes run in a worker while the terminal redraws a `Working` panel with elapsed time. Keys typed during a transaction are discarded rather than replayed as new commands; wait for completion before starting another action. A transaction finishes or rolls back before control returns. Each helper command has a ten-second deadline, concurrent pipe draining, and process-group cleanup, so blocked helper I/O cannot wait indefinitely. This is a per-command deadline, not an overall transaction deadline.

Live reload avoids interrupting an SSH connection carried by an unchanged WireGuard peer. Deleting or disabling the peer carrying your own connection still revokes its access immediately. After new credentials print, the manager intentionally waits for a fresh Enter press before returning to the TUI.

Live reload updates WireGuard peer settings only. It does not reapply interface addresses, MTU, firewall hooks, DNS, or operating-system routes. Newly allocated client addresses are within the server's existing connected subnet. If a removed peer had extra routes outside that subnet, manage those OS routes separately. Full service restarts are reserved for deliberate interface-level maintenance.

### Client descriptions and retained keys

The description panel shows the selected client's notes. Descriptions are optional, single-line Unicode text up to 240 characters. Press `c` to edit the current description, use Backspace to edit from the end or Ctrl+U to clear it, and press Enter to save. An empty value clears the description.

For `/etc/wireguard/wg0.conf`, descriptions are stored in `/etc/wireguard/wg0.clients.toml` with mode 0600. Other interfaces use `INTERFACE.clients.toml` in the same directory. The first interactive launch creates empty description entries for existing clients; `--check` remains read-only. Entries are keyed by public key so descriptions and retained private keys survive renaming, enabling, and disabling. New clients store their `private_key` in the same entry as their description. Deleting a client removes its current metadata entry. The metadata file and its backup use mode 0600; client private keys are kept out of the server peer configuration. Descriptions are not included in the printed client profile.

You can edit the metadata privately in an editor and press F5 to reload it. Keep the public-key table names intact. Metadata changes made outside the TUI are detected before a save or peer change; refresh and retry instead of overwriting them. Like server-config edits, avoid simultaneous metadata edits. Descriptions for clients removed outside the manager are pruned on the next interactive startup or successful metadata/peer save.

### Copy a new profile

After creation succeeds, the program leaves the TUI and prints a complete WireGuard configuration once. Copy everything from `[Interface]` through the end into a private client file such as `laptop.conf`. Import that file using your client's WireGuard application, or activate it with wg-quick on a supported client. Press Enter in the server terminal to resume the manager.

The complete profile is printed once after creation. Its private key is retained in `INTERFACE.clients.toml` and displayed without masking beneath the selected client's public key. You can read the key again after returning to the TUI or restarting the manager. The application does not archive complete client profiles; keep the copied profile for convenient importing. Terminal scrollback or recording can also retain displayed credentials.

Clients created before key retention was added, and peers imported only through the server configuration, show `Unavailable (not saved)`. Their private keys cannot be recovered from public keys. If you still have an original client profile, you can add its `private_key` string to that client's existing public-key entry in the metadata and press F5. Use the matching client key, not the server private key. If neither the client profile nor its key exists, create a replacement client.

Disabling a client preserves its public-key configuration and address reservation as marked comments in the server file. Re-enabling restores access using the same client credentials. Deleting removes its current access and releases its address for reuse. Existing client private keys cannot be recovered from a server's public-key-only peer configuration.

### Send a profile to a client over SSH

1. Set up SSH access **from the WireGuard server to the Linux client** over a network that already works, such as your LAN. The client needs a running SSH server, `wg-quick`, and the privileges to run it. The manager uses OpenSSH as its own account (normally root via `sudo`): configure that account with a verified client host key and noninteractive SSH authentication. Test from the server with `sudo ssh -o BatchMode=yes -o StrictHostKeyChecking=yes alice@laptop true`. For a custom SSH port or identity, configure a host alias in that account's SSH config. The installer includes OpenSSH when run with `--install-deps`.
2. Select an enabled client and press `x`. Enter the SSH alias or `user@host`, then a tunnel name such as `home-vpn`. Use up to 15 letters, numbers, underscores or hyphens, starting with a letter or number. Enter sends the `.conf` to the SSH account's home directory with permission 0600. If that filename already exists, choose a different one or move the old file aside. The manager does not overwrite it.
3. On the client, when logged in as the recipient, bring up the received file directly:

   ```sh
   sudo wg-quick up ~/home-vpn.conf
   ```

   If the profile specifies DNS servers, the client needs the `resolvconf` integration used by its `wg-quick` installation. Use `sudo wg-quick down ~/home-vpn.conf` to stop the tunnel.

Export uses the selected server interface's live public key and the current endpoint, routes, DNS, and MTU defaults. It includes the selected peer's saved private key and any configured preshared key. It supports single-device peers with one IPv4 `/32` and/or one IPv6 `/128`; routed subnets and ambiguous address lists need a separately authored client config. An older peer with no saved key must have its matching key added to metadata before export. Sending a copy does not modify either host's WireGuard state or generate a new key.

If delivery is not confirmed, check SSH reachability, host trust, key authentication, and whether the destination file already exists. The manager puts the profile on SSH stdin and does not print it during export. An interrupted transfer will not publish a partial profile; if the acknowledgement was lost after publication, the complete file may already exist on the client.

## Backups and recovery

Before applying a change, the manager checks for external file changes and differences between configured/live peers. It serializes its own writes with `/run/lock/wg-clients.lock`, strips wg-quick-only options, saves the previous config, atomically replaces the file, applies it with `wg syncconf` through stdin, and verifies live peer keys and AllowedIPs. If reload or verification fails, it restores the previous file and reloads the previous peer configuration. Key-bearing helper input/output stays in memory; command diagnostics do not echo it. The wg-quick service remains running.

For `wg0`, the previous config is `/etc/wireguard/wg0.conf.wg-clients.bak`. Other interfaces use the same filename pattern. This single mode-0600 backup is replaced by the next change. It contains server key material and may contain historical peer access data; protect it like the server configuration. A hard shutdown between file replacement and service activation can still require manual recovery.

Description updates also keep a private backup at `/etc/wireguard/wg0.clients.toml.bak`. Peer changes save the metadata before reloading WireGuard and restore the previous metadata if activation fails. Each file is replaced atomically; a hard shutdown between the two file replacements may require reconciling metadata with the server config manually. If restoring a server-config backup, restore its corresponding metadata backup when appropriate to recover descriptions for restored peers. Metadata backups may retain descriptions and private keys of deleted clients until replaced by a later save.

| Problem | What to do |
| --- | --- |
| `Run with sudo` | Start with `sudo wg-clients`. |
| `Interactive terminal required` | Use a normal terminal and `ssh -t` for remote sessions. |
| `SaveConfig=true` | Disable that setting in the server config and reconcile the file with live state before using the manager. |
| `Config changed externally` | Press F5, review the updated profiles, and retry. |
| `Client metadata changed externally` | Press F5 to reload metadata before saving again. |
| Invalid client metadata TOML | Correct the metadata file or restore its `.bak` before restarting the TUI. |
| `Live peers differ from the config` | Reconcile changes made by another tool before retrying. Preserve any live peers you want to keep. |
| Another manager is applying a change | Wait for the other operation to finish, then retry. |
| A manually entered IPv4 address is required | Enter an address, or deliberately change `require_manual_ip` to `false` and relaunch. |
| Client IP is already reserved | Choose an unused address; disabled peers still reserve theirs. |
| Dynamic IP assignment is not supported | Set `static_ip = true`; dynamic leasing is not implemented. |
| `Client subnet is full` | Remove an unused client or expand the server subnet deliberately. |
| Reload failed and was rolled back | The previous configuration was restored; review the error and current interface state before retrying. |
| `CRITICAL` recovery failure | Check the config/backup and service state manually before further edits. |

Useful diagnostics, replacing `wg0` if necessary:

```sh
sudo wg-clients --check
sudo systemctl status wg-quick@wg0 --no-pager
sudo journalctl -u wg-quick@wg0 -n 50 --no-pager
sudo wg show wg0
```

If manual restoration is needed, inspect the backup privately, then restore it and restart:

```sh
sudo install -m 0600 /etc/wireguard/wg0.conf.wg-clients.bak /etc/wireguard/wg0.conf
sudo systemctl reset-failed wg-quick@wg0
sudo systemctl restart wg-quick@wg0
sudo wg-clients --check
```

This restores the previous peer list; a previously removed peer may regain access. Existing WireGuard tools do not share the manager's lock, so avoid simultaneous edits.

## Build and test

```sh
cargo fmt -- --check
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
cargo build --locked --release
python3 tests/install.py ./target/release/wg-clients
```

The focused regression creates the disposable `wgstallprobe` and `wgotherprobe` interfaces on `198.19.241.0/24` and `198.19.240.0/24`, plus an intentionally absent `wgabsentprobe` entry for failed-switch checks. It checks required manual IP entry, rejection of blank/reserved/out-of-subnet addresses without file or peer changes, exact fixed-address output, private-key storage/display/removal and private backup permissions, create/delete progress, discarded queued quit keys, one-time credentials, return to the UI, preservation of an existing peer's learned endpoint, unchanged service start time, and absence of repeated interface hooks. It also checks forward/backward switching, failed selection recovery, mutations and metadata isolation, and selected/all-interface validation. It does not modify production `wg0` or perform a VPN handshake:

```sh
sudo python3 tests/stalls.py ./target/release/wg-clients
```

The unit checks also cover large-output pipe draining, timeout cleanup of descendants holding pipes, blocked stdin, and suppression of key-bearing command diagnostics. A separate root-only rollback test uses the unused `wgrollbackprobe` interface on `198.19.242.0/24`; it deliberately supplies an invalid new peer and verifies restoration of config, metadata, and live peers:

```sh
cargo test --locked --no-run
# Run the test executable path printed by Cargo, for example:
sudo /path/to/wg_clients-TEST_HASH --ignored --exact tests::live_reload_rollback
```

These are focused functional/deadline regressions, not throughput or endurance measurements.

Build a static binary for an x86-64 Linux server without Rust installed:

```sh
rustup target add x86_64-unknown-linux-musl
cargo build --locked --release --target x86_64-unknown-linux-musl
```

Copy that binary and `install.sh` to the server, then use `./install.sh --binary ./wg-clients ...`. `--install-deps` can supply runtime dependencies without installing Rust when `--binary` is given.

The root integration check creates disposable `wgctest` and `wgctestc` interfaces and removes them afterward. It exercises the TUI, one-time output, a real handshake, description editing without a restart, metadata persistence, successful live mutations, and external-change rejection. Run it on a Linux system with wg-quick and systemd, where those interface names and `198.18.99.0/24` are unused:

```sh
sudo python3 tests/integration.py ./target/release/wg-clients
```

IPv6 routes on existing peers are preserved, but automatic new-client allocation currently assigns IPv4 only. The manager supports standard wg-quick configuration files; it does not manage container dashboards, network-manager-owned configurations, firewall rules, or client applications.

## Upgrade or uninstall

Pull updates and rerun the installer; existing settings are preserved and the old single-interface settings format is automatically converted:

```sh
git pull --ff-only
./install.sh
```

Pass `--interface NAME` when upgrading a custom interface. The installer creates the initial entry on fresh installation; add further `[[interfaces]]` entries in the settings file. Conversion keeps endpoint, routes, DNS, IP policy, and comments, and does not change server configurations or metadata. Multi-interface settings are preserved byte-for-byte on later upgrades. This release reads the new format only; rerun the installer to convert old settings before launching it. The original settings backup is for rollback with the matching older binary. To uninstall the application:

```sh
sudo rm /usr/local/bin/wg-clients
```

This leaves WireGuard, all existing peers, manager settings, descriptions, and backups intact. Remove `/etc/wireguard/wg-clients.toml` and the corresponding `INTERFACE.clients.toml` metadata and backup separately if no longer needed. Do not remove the server configuration to uninstall this application.

## Keep credentials private

This repository contains source code and placeholder settings. Keep real server configurations, client profiles, private keys, descriptions, backups, and terminal logs outside the repository. Git ignores common credential file types, `*.clients.toml` metadata and backups, and the local `wg-clients.toml` settings file. These ignore rules are a safeguard; review staged changes before publishing. Client private keys are retained in the server's mode-0600 metadata and backups, and appear in the TUI and initial profile output. The program disables its core dumps and clears owned credential buffers when released. Real metadata stays on your server and is never part of the public repository.
