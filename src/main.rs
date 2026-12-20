mod commands;
mod delivery;

use anyhow::{bail, ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use commands::command;
use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use fs2::FileExt;
use ipnet::{IpNet, Ipv4Net};
use ratatui::{
    layout::{Constraint, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span, Text},
    widgets::{Block, Cell, Clear, Paragraph, Row, Table, TableState, Wrap},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fs::{self, File, OpenOptions},
    io::{self, IsTerminal, Write},
    net::{IpAddr, Ipv4Addr},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use zeroize::{Zeroize, Zeroizing};

const NAME: &str = "# wg-tui-name: ";
const OFF: &str = "# wg-tui-disabled: ";

// Explicit foreground/background pairs keep semantic colors readable on both
// light and dark terminal themes, including the selected row.
const BACKGROUND: Color = Color::Rgb(11, 17, 29);
const PANEL: Color = Color::Rgb(17, 24, 39);
const SELECTED: Color = Color::Rgb(33, 53, 71);
const TEXT: Color = Color::Rgb(229, 231, 235);
const MUTED: Color = Color::Rgb(156, 163, 175);
const BORDER: Color = Color::Rgb(71, 85, 105);
const CYAN: Color = Color::Rgb(103, 232, 249);
const BLUE: Color = Color::Rgb(147, 197, 253);
const GREEN: Color = Color::Rgb(134, 239, 172);
const AMBER: Color = Color::Rgb(253, 224, 71);
const RED: Color = Color::Rgb(252, 165, 165);
const VIOLET: Color = Color::Rgb(196, 181, 253);

fn colored(text: impl Into<String>, color: Color) -> Span<'static> {
    Span::styled(text.into(), Style::default().fg(color))
}
fn bold(text: impl Into<String>, color: Color) -> Span<'static> {
    Span::styled(
        text.into(),
        Style::default().fg(color).add_modifier(Modifier::BOLD),
    )
}
fn panel(title: &str, accent: Color) -> Block<'_> {
    Block::bordered()
        .title(title)
        .style(Style::default().bg(PANEL).fg(TEXT))
        .border_style(Style::default().fg(BORDER))
        .title_style(Style::default().fg(accent).add_modifier(Modifier::BOLD))
}

enum Tone {
    Info,
    Success,
    Warning,
    Error,
    Critical,
}
struct Status {
    text: String,
    tone: Tone,
}
impl Status {
    fn success(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            tone: Tone::Success,
        }
    }
    fn error(error: &anyhow::Error) -> Self {
        let text = format!("Error: {error:#}");
        let tone = if text.contains("CRITICAL:") {
            Tone::Critical
        } else if text.contains("rolled back") {
            Tone::Warning
        } else {
            Tone::Error
        };
        Self { text, tone }
    }
    fn color(&self) -> Color {
        match self.tone {
            Tone::Info => BLUE,
            Tone::Success => GREEN,
            Tone::Warning => AMBER,
            Tone::Error | Tone::Critical => RED,
        }
    }
    fn label(&self) -> &str {
        match self.tone {
            Tone::Info => "Status",
            Tone::Success => "Success",
            Tone::Warning => "Notice",
            Tone::Error => "Error",
            Tone::Critical => "CRITICAL · recovery needed",
        }
    }
}

fn handshake_color(enabled: bool, age: Option<u64>) -> Color {
    match (enabled, age) {
        (false, _) | (_, None) => MUTED,
        (true, Some(0..=180)) => GREEN,
        _ => AMBER,
    }
}
fn age_label(seconds: u64) -> String {
    if seconds < 60 {
        format!("{seconds}s ago")
    } else if seconds < 3600 {
        format!("{}m ago", seconds / 60)
    } else if seconds < 86400 {
        format!("{}h ago", seconds / 3600)
    } else {
        format!("{}d ago", seconds / 86400)
    }
}

/// Manager-wide selection and independent client defaults for each server config.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct ManagerSettings {
    /// Initial selection; the CLI can override it without changing the file.
    default_interface: String,
    /// Explicitly managed server configs, each with independent client policy.
    interfaces: Vec<Settings>,
}
impl ManagerSettings {
    /// Reject ambiguous selection and validate every interface before any I/O.
    fn validate(&self) -> Result<()> {
        ensure!(
            !self.interfaces.is_empty(),
            "Configure at least one WireGuard interface"
        );
        let mut names = HashSet::new();
        for settings in &self.interfaces {
            settings
                .validate()
                .with_context(|| format!("Invalid settings for {}", settings.interface))?;
            ensure!(
                names.insert(&settings.interface),
                "Duplicate interface: {}",
                settings.interface
            );
        }
        self.select(&self.default_interface)?;
        Ok(())
    }
    /// Resolve only explicitly registered names, never arbitrary config paths.
    fn select(&self, name: &str) -> Result<&Settings> {
        self.interfaces
            .iter()
            .find(|settings| settings.interface == name)
            .with_context(|| format!("Interface {name} is not listed in manager settings"))
    }
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    interface: String,
    endpoint: String,
    client_allowed_ips: String,
    #[serde(default)]
    dns: String,
    /// Require an explicit IPv4 address instead of allowing automatic selection.
    #[serde(default)]
    require_manual_ip: bool,
    /// Fixed addresses are the only supported WireGuard profile addressing mode.
    #[serde(default = "static_ip_default")]
    static_ip: bool,
}
/// Existing installations already use fixed /32 client addresses.
fn static_ip_default() -> bool {
    true
}
impl Settings {
    fn validate(&self) -> Result<()> {
        ensure!(
            self.static_ip,
            "Dynamic IP assignment is not supported; set static_ip = true"
        );
        ensure!(
            !self.interface.is_empty()
                && self.interface.len() <= 15
                && self
                    .interface
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"_=+.-".contains(&c)),
            "Invalid interface name"
        );
        let (host, port) = self
            .endpoint
            .rsplit_once(':')
            .context("Endpoint must be host:port")?;
        ensure!(
            !host.is_empty()
                && host
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b".-:[]".contains(&c))
                && port.parse::<u16>().unwrap_or(0) > 0,
            "Invalid endpoint"
        );
        networks(&self.client_allowed_ips)?;
        for dns in self.dns.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            dns.parse::<IpAddr>()
                .context("DNS must contain IP addresses")?;
        }
        Ok(())
    }
    fn path(&self) -> PathBuf {
        PathBuf::from(format!("/etc/wireguard/{}.conf", self.interface))
    }
    fn metadata_path(&self) -> PathBuf {
        self.path().with_extension("clients.toml")
    }
    /// Resolve a requested address before generating keys or changing any files.
    fn client_ip(&self, config: &Config, input: &str) -> Result<Ipv4Addr> {
        if input.trim().is_empty() {
            ensure!(
                !self.require_manual_ip,
                "A manually entered IPv4 address is required"
            );
            return config.next_ip();
        }
        let ip = input
            .trim()
            .parse::<Ipv4Addr>()
            .context("Enter an IPv4 address without a prefix, for example 10.77.0.10")?;
        config.validate_client_ip(ip)?;
        Ok(ip)
    }
    /// Describe selection separately from the fixed lifetime of an assignment.
    fn ip_policy(&self) -> &'static str {
        if self.require_manual_ip {
            "manual IP required · static"
        } else {
            "manual or auto IP · static"
        }
    }
}

#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ClientMetadata {
    #[serde(default)]
    description: String,
    /// Retained client credential; empty for peers whose private key is unknown.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    private_key: String,
}
impl Drop for ClientMetadata {
    fn drop(&mut self) {
        self.private_key.zeroize();
    }
}

#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Metadata {
    #[serde(default)]
    clients: BTreeMap<String, ClientMetadata>,
}
impl Metadata {
    fn reconcile(&mut self, config: &Config) {
        let keys: HashSet<String> = config.peers.iter().map(Peer::key).collect();
        self.clients.retain(|key, _| keys.contains(key));
        for key in keys {
            self.clients.entry(key).or_default();
        }
    }
    fn description(&self, key: &str) -> &str {
        self.clients
            .get(key)
            .map(|c| c.description.as_str())
            .unwrap_or("")
    }
    /// Return a retained key, never substitute the server's private key.
    fn private_key(&self, key: &str) -> Option<&str> {
        self.clients
            .get(key)
            .map(|c| c.private_key.as_str())
            .filter(|key| !key.is_empty())
    }
    fn render(&self) -> Result<Zeroizing<String>> {
        for (key, client) in &self.clients {
            ensure!(valid_key(key), "Invalid public key in client metadata");
            validate_description(&client.description)?;
            ensure!(
                client.private_key.is_empty() || valid_key(&client.private_key),
                "Invalid private key in client metadata"
            );
        }
        Ok(Zeroizing::new(toml::to_string_pretty(self)?))
    }
}
#[derive(Clone)]
struct MetadataSnapshot {
    original: Option<String>,
    data: Metadata,
}
impl Drop for MetadataSnapshot {
    fn drop(&mut self) {
        self.original.zeroize();
    }
}
impl MetadataSnapshot {
    fn load(path: &Path) -> Result<Self> {
        let original = match fs::read_to_string(path) {
            Ok(text) => Some(text),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(error).context("Cannot read client metadata"),
        };
        let data: Metadata = original
            .as_deref()
            .map(toml::from_str)
            .transpose()
            // Parser diagnostics can contain the source line, including a key.
            .map_err(|_| anyhow::anyhow!("Invalid client metadata TOML"))?
            .unwrap_or_default();
        data.render()?;
        Ok(Self { original, data })
    }
    fn ensure_current(&self, path: &Path) -> Result<()> {
        ensure!(
            Self::load(path)?.original == self.original,
            "Client metadata changed externally. Refresh and retry."
        );
        Ok(())
    }
    fn write(&self, path: &Path, data: &Metadata) -> Result<()> {
        let text = data.render()?;
        if let Some(original) = &self.original {
            atomic_write(&path.with_extension("toml.bak"), original)?;
        }
        atomic_write(path, &text)
    }
    fn restore(&self, path: &Path) -> Result<()> {
        if let Some(original) = &self.original {
            atomic_write(path, original)
        } else {
            fs::remove_file(path)?;
            File::open(path.parent().context("No metadata parent directory")?)?.sync_all()?;
            Ok(())
        }
    }
}

#[derive(Clone)]
struct Peer {
    raw: String,
    enabled: bool,
}
impl Peer {
    fn plain(&self) -> String {
        self.raw
            .lines()
            .map(|l| l.strip_prefix(OFF).unwrap_or(l))
            .collect::<Vec<_>>()
            .join("\n")
            + "\n"
    }
    fn field(&self, key: &str) -> Option<String> {
        field(&self.plain(), key)
    }
    fn key(&self) -> String {
        self.field("PublicKey").unwrap_or_default()
    }
    fn name(&self) -> String {
        self.plain()
            .lines()
            .find_map(|l| l.strip_prefix(NAME).map(str::to_owned))
            .unwrap_or_else(|| self.field("AllowedIPs").unwrap_or_else(|| "unnamed".into()))
    }
    fn set_name(&mut self, name: &str) {
        let plain = self.plain();
        let mut lines: Vec<&str> = plain.lines().filter(|l| !l.starts_with(NAME)).collect();
        lines.insert(1.min(lines.len()), "");
        let mut new = lines.join("\n") + "\n";
        new = new.replacen("\n\n", &format!("\n{NAME}{name}\n"), 1);
        self.set_plain(&new);
    }
    fn set_plain(&mut self, plain: &str) {
        self.raw = if self.enabled {
            plain.to_owned()
        } else {
            plain.lines().map(|l| format!("{OFF}{l}\n")).collect()
        };
    }
    fn toggle(&mut self) {
        let plain = self.plain();
        self.enabled = !self.enabled;
        self.set_plain(&plain);
    }
}
struct Config {
    header: Zeroizing<String>,
    peers: Vec<Peer>,
}
fn field(text: &str, key: &str) -> Option<String> {
    text.lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .filter_map(|l| l.split_once('='))
        .find(|(k, _)| k.trim().eq_ignore_ascii_case(key))
        .map(|(_, v)| v.split('#').next().unwrap_or("").trim().to_owned())
}
fn networks(text: &str) -> Result<Vec<IpNet>> {
    let list = text
        .split(',')
        .map(str::trim)
        .map(|s| {
            if s.contains('/') {
                s.parse::<IpNet>().map_err(anyhow::Error::from)
            } else {
                s.parse::<IpAddr>()
                    .map(IpNet::from)
                    .map_err(anyhow::Error::from)
            }
        })
        .collect::<Result<Vec<_>>>()?;
    ensure!(!list.is_empty(), "Empty address list");
    Ok(list)
}
fn valid_key(key: &str) -> bool {
    STANDARD
        .decode(key)
        .is_ok_and(|v| Zeroizing::new(v).len() == 32)
}
impl Config {
    fn parse(text: &str) -> Result<Self> {
        let mut header = Zeroizing::new(String::new());
        let mut peers: Vec<Peer> = vec![];
        for line in text.lines() {
            if line.trim() == "[Peer]"
                || line.strip_prefix(OFF).is_some_and(|s| s.trim() == "[Peer]")
            {
                peers.push(Peer {
                    raw: String::new(),
                    enabled: !line.starts_with(OFF),
                });
            }
            if let Some(peer) = peers.last_mut() {
                peer.raw.push_str(line);
                peer.raw.push('\n');
            } else {
                header.push_str(line);
                header.push('\n');
            }
        }
        ensure!(
            header.lines().any(|l| l.trim() == "[Interface]"),
            "Missing [Interface]"
        );
        ensure!(
            !field(&header, "SaveConfig").is_some_and(|s| s.eq_ignore_ascii_case("true")),
            "SaveConfig=true would overwrite edits during restart; disable it first"
        );
        let mut keys = HashSet::new();
        for peer in &peers {
            ensure!(valid_key(&peer.key()), "Invalid or missing peer public key");
            ensure!(keys.insert(peer.key()), "Duplicate peer public key");
            networks(
                &peer
                    .field("AllowedIPs")
                    .context("Peer missing AllowedIPs")?,
            )?;
        }
        Ok(Self { header, peers })
    }
    fn render(&self) -> Zeroizing<String> {
        let mut s = Zeroizing::new(self.header.to_string());
        for p in &self.peers {
            s.push_str(&p.raw);
        }
        s
    }
    fn subnet(&self) -> Result<Ipv4Net> {
        networks(&field(&self.header, "Address").context("Missing interface Address")?)?
            .into_iter()
            .find_map(|n| if let IpNet::V4(v) = n { Some(v) } else { None })
            .context("Client addressing requires an IPv4 interface subnet")
    }
    /// Reserve server addresses and every enabled or disabled peer route.
    fn reserved_networks(&self) -> Result<Vec<IpNet>> {
        let mut reserved = networks(&field(&self.header, "Address").context("Missing Address")?)?
            .into_iter()
            .map(|n| IpNet::from(n.addr()))
            .collect::<Vec<_>>();
        for p in &self.peers {
            reserved.extend(networks(
                &p.field("AllowedIPs").context("Missing AllowedIPs")?,
            )?);
        }
        Ok(reserved)
    }
    /// Reject unusable host addresses and overlaps with existing reservations.
    fn validate_client_ip(&self, ip: Ipv4Addr) -> Result<()> {
        let subnet = self.subnet()?;
        ensure!(
            subnet.prefix_len() <= 30,
            "Client subnet must have usable host addresses"
        );
        ensure!(subnet.contains(&ip), "Client IP must be inside {subnet}");
        ensure!(
            ip != subnet.network() && ip != subnet.broadcast(),
            "Network and broadcast addresses cannot be assigned"
        );
        ensure!(
            !self
                .reserved_networks()?
                .iter()
                .any(|n| n.contains(&IpAddr::V4(ip))),
            "Client IP is already reserved by the server or an enabled/disabled peer"
        );
        Ok(())
    }
    fn next_ip(&self) -> Result<Ipv4Addr> {
        let subnet = self.subnet()?;
        ensure!(
            subnet.prefix_len() >= 12 && subnet.prefix_len() <= 30,
            "Use an IPv4 subnet between /12 and /30 for automatic allocation"
        );
        let reserved = self.reserved_networks()?;
        subnet
            .hosts()
            .find(|ip| !reserved.iter().any(|n| n.contains(&IpAddr::V4(*ip))))
            .context("Client subnet is full")
    }
}

fn atomic_write(path: &Path, data: &str) -> Result<()> {
    let parent = path.parent().context("No parent directory")?;
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    tmp.as_file()
        .set_permissions(fs::Permissions::from_mode(0o600))?;
    tmp.write_all(data.as_bytes())?;
    tmp.as_file().sync_all()?;
    tmp.persist(path).map_err(|e| e.error)?;
    File::open(parent)?.sync_all()?;
    Ok(())
}
fn lock() -> Result<File> {
    let f = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open("/run/lock/wg-clients.lock")?;
    f.try_lock_exclusive()
        .context("Another wg-clients session is applying a change")?;
    Ok(f)
}
fn runtime_peers(settings: &Settings) -> Result<HashMap<String, Vec<IpNet>>> {
    let out = command(
        "/usr/bin/wg",
        &["show", &settings.interface, "allowed-ips"],
        None,
    )?;
    let mut result = HashMap::new();
    for line in out.lines() {
        let (key, ips) = line.split_once('\t').context("Invalid wg output")?;
        result.insert(key.into(), networks(ips)?);
    }
    Ok(result)
}
fn ensure_runtime(settings: &Settings, config: &Config) -> Result<()> {
    let live = runtime_peers(settings)?;
    let expected = config
        .peers
        .iter()
        .filter(|p| p.enabled)
        .map(|p| {
            Ok((
                p.key(),
                networks(&p.field("AllowedIPs").context("Missing AllowedIPs")?)?,
            ))
        })
        .collect::<Result<HashMap<_, _>>>()?;
    ensure!(
        live == expected,
        "Live peers differ from the config. Reconcile external changes before applying peer updates."
    );
    Ok(())
}
/// Apply only changed peer settings while preserving the interface and sessions.
/// The stripped configuration contains key material and stays in memory/stdin.
fn reload(settings: &Settings, stripped: &str) -> Result<()> {
    command(
        "/usr/bin/wg",
        &["syncconf", &settings.interface, "/dev/stdin"],
        Some(stripped),
    )?;
    Ok(())
}

fn apply(
    settings: &Settings,
    original: &str,
    new: &Config,
    metadata: &MetadataSnapshot,
    descriptions: &Metadata,
) -> Result<()> {
    let _lock = lock()?;
    let current = Zeroizing::new(fs::read_to_string(settings.path())?);
    ensure!(
        current.as_str() == original,
        "Config changed externally. Refresh and retry."
    );
    let old = Config::parse(original)?;
    metadata.ensure_current(&settings.metadata_path())?;
    ensure_runtime(settings, &old)?;
    let text = new.render();
    Config::parse(&text)?;
    // strip checks wg-quick syntax without running hooks or touching the interface.
    let dir = tempfile::tempdir_in("/etc/wireguard")?;
    let check_path = dir.path().join(format!("{}.conf", settings.interface));
    atomic_write(&check_path, &text)?;
    let stripped = command(
        "/usr/bin/wg-quick",
        &["strip", check_path.to_str().context("Invalid path")?],
        None,
    )?;
    atomic_write(&check_path, original)?;
    let previous = command(
        "/usr/bin/wg-quick",
        &["strip", check_path.to_str().context("Invalid path")?],
        None,
    )?;
    atomic_write(
        &settings.path().with_extension("conf.wg-clients.bak"),
        original,
    )?;
    let mut descriptions = descriptions.clone();
    descriptions.reconcile(new);
    metadata.write(&settings.metadata_path(), &descriptions)?;
    let activation = atomic_write(&settings.path(), &text)
        .and_then(|_| reload(settings, &stripped))
        .and_then(|_| ensure_runtime(settings, new));
    if let Err(error) = activation {
        let metadata_recovery = metadata.restore(&settings.metadata_path());
        atomic_write(&settings.path(), original)
            .context("CRITICAL: cannot restore config backup")?;
        reload(settings, &previous)
            .and_then(|_| ensure_runtime(settings, &old))
            .context("CRITICAL: original config restored but live peer recovery failed")?;
        metadata_recovery
            .context("CRITICAL: WireGuard recovered but client metadata recovery failed")?;
        bail!("Change failed and was rolled back: {error}");
    }
    Ok(())
}
fn validate_description(description: &str) -> Result<()> {
    ensure!(
        description.chars().count() <= 240 && !description.chars().any(char::is_control),
        "Description must be a single line of up to 240 characters"
    );
    Ok(())
}
fn validate_name(name: &str) -> Result<()> {
    ensure!(
        !name.is_empty()
            && name.len() <= 48
            && name
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"-_. ".contains(&c)),
        "Use 1–48 letters, numbers, spaces, -, _ or ."
    );
    Ok(())
}

/// Render a ready-to-import profile for both creation and export. Only the
/// routing defaults, MTU, and server public key cross from the server config;
/// server hooks and the server private key are never included.
fn render_profile(
    settings: &Settings,
    config: &Config,
    private: &str,
    server_public: &str,
    addresses: &str,
    preshared_key: Option<&str>,
) -> Result<Zeroizing<String>> {
    ensure!(
        valid_key(private) && valid_key(server_public),
        "Invalid WireGuard profile key"
    );
    let mut profile = Zeroizing::new(format!(
        "[Interface]\nPrivateKey = {private}\nAddress = {addresses}\n"
    ));
    let dns = settings
        .dns
        .split(',')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join(", ");
    if !dns.is_empty() {
        profile.push_str(&format!("DNS = {dns}\n"));
    }
    if let Some(mtu) = field(&config.header, "MTU") {
        let mtu: u16 = mtu.parse().context("Invalid server MTU")?;
        profile.push_str(&format!("MTU = {mtu}\n"));
    }
    profile.push_str(&format!("\n[Peer]\nPublicKey = {server_public}\n"));
    if let Some(key) = preshared_key {
        ensure!(valid_key(key), "Invalid peer preshared key");
        use std::fmt::Write as _;
        writeln!(profile, "PresharedKey = {key}")?;
    }
    let routes = networks(&settings.client_allowed_ips)?
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    profile.push_str(&format!(
        "Endpoint = {}\nAllowedIPs = {routes}\nPersistentKeepalive = 25\n",
        settings.endpoint
    ));
    Ok(profile)
}

/// Single-device peer routes are its tunnel addresses. Routed subnets or
/// several addresses in one family need a separately authored client config.
fn export_addresses(peer: &Peer) -> Result<String> {
    let addresses = networks(
        &peer
            .field("AllowedIPs")
            .context("Peer missing AllowedIPs")?,
    )?;
    let (mut ipv4, mut ipv6) = (false, false);
    for address in &addresses {
        let (host, found) = match address {
            IpNet::V4(address) => (address.prefix_len() == 32, &mut ipv4),
            IpNet::V6(address) => (address.prefix_len() == 128, &mut ipv6),
        };
        ensure!(host && !*found, "Export needs one host address per family (/32 for IPv4, /128 for IPv6), without routed subnets");
        *found = true;
    }
    Ok(addresses
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", "))
}

/// Build a profile from the current selected interface and matching metadata.
/// Refuse stale UI snapshots and keys that would not authenticate as this peer.
fn export_profile(
    settings: &Settings,
    original: &str,
    metadata: &MetadataSnapshot,
    key: &str,
) -> Result<Zeroizing<String>> {
    let _lock = lock()?;
    let current = Zeroizing::new(fs::read_to_string(settings.path())?);
    ensure!(
        current.as_str() == original,
        "Config changed externally. Refresh and retry."
    );
    metadata.ensure_current(&settings.metadata_path())?;
    let config = Config::parse(&current)?;
    let peer = config
        .peers
        .iter()
        .find(|peer| peer.key() == key)
        .context("Client no longer exists")?;
    ensure!(
        peer.enabled,
        "Enable this client before exporting a usable profile"
    );
    let addresses = export_addresses(peer)?;
    let private = metadata
        .data
        .private_key(key)
        .context("No private key saved for this client")?;
    let derived = command("/usr/bin/wg", &["pubkey"], Some(private))?;
    ensure!(
        derived.as_str() == key,
        "Saved private key does not match this client"
    );
    ensure_runtime(settings, &config)?;
    let server_public = command(
        "/usr/bin/wg",
        &["show", &settings.interface, "public-key"],
        None,
    )?;
    let psk = Zeroizing::new(peer.field("PresharedKey"));
    render_profile(
        settings,
        &config,
        private,
        &server_public,
        &addresses,
        psk.as_deref(),
    )
}

fn create(
    settings: &Settings,
    original: &str,
    metadata: &MetadataSnapshot,
    name: &str,
    description: &str,
    requested_ip: &str,
) -> Result<Zeroizing<String>> {
    validate_name(name)?;
    validate_description(description)?;
    let mut config = Config::parse(original)?;
    ensure!(
        !config.peers.iter().any(|p| p.name() == name),
        "That client name already exists"
    );
    let ip = settings.client_ip(&config, requested_ip)?;
    let private = command("/usr/bin/wg", &["genkey"], None)?;
    let public = command("/usr/bin/wg", &["pubkey"], Some(&private))?;
    let server_private =
        Zeroizing::new(field(&config.header, "PrivateKey").context("Missing server PrivateKey")?);
    let server_public = command("/usr/bin/wg", &["pubkey"], Some(&server_private))?;
    let credentials = render_profile(
        settings,
        &config,
        &private,
        &server_public,
        &format!("{ip}/32"),
        None,
    )?;
    config.peers.push(Peer {
        raw: format!(
            "\n[Peer]\n{NAME}{name}\nPublicKey = {}\nAllowedIPs = {ip}/32\n",
            public.as_str()
        ),
        enabled: true,
    });
    let mut descriptions = metadata.data.clone();
    descriptions.clients.insert(
        public.to_string(),
        ClientMetadata {
            description: description.to_owned(),
            private_key: private.to_string(),
        },
    );
    apply(settings, original, &config, metadata, &descriptions)?;
    Ok(credentials)
}

#[derive(Default)]
struct Stats {
    endpoint: String,
    handshake: String,
    handshake_age: Option<u64>,
    transfer: String,
}
fn stats(settings: &Settings) -> Result<HashMap<String, Stats>> {
    let mut all = HashMap::<String, Stats>::new();
    // Avoid `wg show dump`, which also exposes the server private key.
    for kind in ["endpoints", "latest-handshakes", "transfer"] {
        let out = command("/usr/bin/wg", &["show", &settings.interface, kind], None)?;
        for line in out.lines() {
            let parts = line.split('\t').collect::<Vec<_>>();
            if parts.len() < 2 {
                continue;
            }
            let entry = all.entry(parts[0].into()).or_default();
            match kind {
                "endpoints" => entry.endpoint = parts[1].into(),
                "latest-handshakes" => {
                    let timestamp = parts[1].parse::<u64>().unwrap_or(0);
                    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
                    entry.handshake_age = (timestamp != 0).then(|| now.saturating_sub(timestamp));
                    entry.handshake = entry
                        .handshake_age
                        .map(age_label)
                        .unwrap_or_else(|| "never".into());
                }
                _ if parts.len() >= 3 => {
                    entry.transfer = format!("{} / {}", bytes(parts[1]), bytes(parts[2]))
                }
                _ => (),
            }
        }
    }
    Ok(all)
}
fn bytes(s: &str) -> String {
    let n = s.parse::<f64>().unwrap_or(0.0);
    if n >= 1048576.0 {
        format!("{:.1}M", n / 1048576.0)
    } else if n >= 1024.0 {
        format!("{:.1}K", n / 1024.0)
    } else {
        format!("{n:.0}B")
    }
}
struct App {
    settings: Settings,
    /// Stable list of configured interfaces; refreshing one never replaces it.
    interfaces: Vec<Settings>,
    original: Zeroizing<String>,
    config: Config,
    metadata: MetadataSnapshot,
    state: TableState,
    stats: HashMap<String, Stats>,
    status: Status,
    /// A transaction is owned by a worker while this thread redraws/polls input.
    busy: Option<(&'static str, Instant)>,
}
impl App {
    fn load(settings: Settings) -> Result<Self> {
        let original = Zeroizing::new(fs::read_to_string(settings.path())?);
        let config = Config::parse(&original)?;
        let mut metadata = MetadataSnapshot::load(&settings.metadata_path())?;
        metadata.data.reconcile(&config);
        let stats = stats(&settings)?;
        Ok(Self {
            interfaces: vec![settings.clone()],
            settings,
            original,
            config,
            metadata,
            state: TableState::default().with_selected(Some(0)),
            stats,
            status: Status {
                text: "Ready. Peer changes reload live; active tunnels stay up.".into(),
                tone: Tone::Info,
            },
            busy: None,
        })
    }
    fn refresh(&mut self) -> Result<()> {
        self.accept_refresh(Self::load(self.settings.clone())?);
        Ok(())
    }
    /// Load and adopt another config only after it is fully readable and active.
    /// A failed switch preserves the previous interface and selection.
    fn switch_interface(
        &mut self,
        terminal: &mut ratatui::DefaultTerminal,
        previous: bool,
    ) -> Result<()> {
        let index = self
            .interfaces
            .iter()
            .position(|entry| entry.interface == self.settings.interface)
            .context("Current interface missing from manager settings")?;
        let count = self.interfaces.len();
        if count == 1 {
            self.status = Status::success(
                "Only one interface is configured. Add entries in wg-clients.toml.",
            );
            return Ok(());
        }
        let next = if previous {
            (index + count - 1) % count
        } else {
            (index + 1) % count
        };
        self.switch_to(terminal, self.interfaces[next].clone())
    }
    /// Adopt the requested interface after a complete successful load.
    fn switch_to(
        &mut self,
        terminal: &mut ratatui::DefaultTerminal,
        settings: Settings,
    ) -> Result<()> {
        let name = settings.interface.clone();
        let updated = self.work(terminal, "Switching WireGuard config", move || {
            Self::load(settings).with_context(|| {
                format!("Cannot load {name}; check its config and start wg-quick@{name} if stopped")
            })
        })?;
        self.settings = updated.settings.clone();
        self.accept_refresh(updated);
        self.state.select(Some(0));
        self.status = Status::success(format!(
            "Managing {}. Changes apply only to this interface.",
            self.settings.interface
        ));
        Ok(())
    }
    /// Adopt a fully loaded snapshot without resetting the current selection.
    fn accept_refresh(&mut self, updated: Self) {
        self.original = updated.original;
        self.config = updated.config;
        self.metadata = updated.metadata;
        self.stats = updated.stats;
        if self.state.selected().is_none()
            || self.state.selected().unwrap_or(0) >= self.config.peers.len()
        {
            self.state
                .select(Some(self.config.peers.len().saturating_sub(1)));
        }
    }
    /// Keep terminal rendering on this thread while a bounded operation runs.
    ///
    /// A client transaction cannot be cancelled halfway through persistence or
    /// rollback. Input received while it runs is consumed rather than replayed
    /// as new commands. Scoped ownership joins the worker before returning.
    fn work<T: Send>(
        &mut self,
        terminal: &mut ratatui::DefaultTerminal,
        label: &'static str,
        operation: impl FnOnce() -> Result<T> + Send,
    ) -> Result<T> {
        self.busy = Some((label, Instant::now()));
        let outcome = std::thread::scope(|scope| {
            let worker = scope.spawn(operation);
            let mut ui_error: Option<anyhow::Error> = None;
            while !worker.is_finished() {
                if ui_error.is_some() {
                    std::thread::sleep(Duration::from_millis(50));
                    continue;
                }
                let tick = (|| -> Result<()> {
                    terminal.draw(|frame| self.draw(frame, None))?;
                    if event::poll(Duration::from_millis(80))? {
                        let _ = event::read()?;
                    }
                    Ok(())
                })();
                if let Err(error) = tick {
                    ui_error = Some(error);
                }
            }
            let result = worker
                .join()
                .map_err(|_| anyhow::anyhow!("Operation worker failed"))
                .and_then(|result| result);
            if let Some(error) = ui_error {
                return result.and_then(|_| {
                    Err(error).context("Operation finished, but the terminal failed")
                });
            }
            // Bound cleanup even if a terminal continuously supplies input.
            for _ in 0..1024 {
                if !event::poll(Duration::ZERO)? {
                    break;
                }
                let _ = event::read()?;
            }
            result
        });
        self.busy = None;
        outcome
    }
    /// Apply one peer edit and reload the list without blocking terminal updates.
    fn apply_change(
        &mut self,
        terminal: &mut ratatui::DefaultTerminal,
        config: Config,
        label: &'static str,
    ) -> Result<()> {
        let settings = self.settings.clone();
        let original = self.original.clone();
        let metadata = self.metadata.clone();
        let updated = self.work(terminal, label, move || {
            apply(&settings, &original, &config, &metadata, &metadata.data)?;
            Self::load(settings).context("Client change completed, but refreshing the list failed")
        })?;
        self.accept_refresh(updated);
        Ok(())
    }
    fn save_metadata(&mut self, data: Metadata) -> Result<()> {
        let _lock = lock()?;
        let current = Zeroizing::new(fs::read_to_string(self.settings.path())?);
        ensure!(
            current.as_str() == self.original.as_str(),
            "Config changed externally. Refresh and retry."
        );
        let path = self.settings.metadata_path();
        self.metadata.ensure_current(&path)?;
        if self.metadata.original.as_deref() != Some(data.render()?.as_str()) {
            self.metadata.write(&path, &data)?;
        }
        self.metadata = MetadataSnapshot::load(&path)?;
        Ok(())
    }
    fn draw(&mut self, frame: &mut ratatui::Frame, prompt: Option<&str>) {
        frame.render_widget(
            Block::default().style(Style::default().bg(BACKGROUND).fg(TEXT)),
            frame.area(),
        );
        let areas = Layout::vertical([
            Constraint::Length(3),
            Constraint::Min(5),
            Constraint::Length(4),
            Constraint::Length(5),
            Constraint::Length(4),
            Constraint::Length(2),
        ])
        .split(frame.area());
        let enabled = self.config.peers.iter().filter(|peer| peer.enabled).count();
        frame.render_widget(
            Paragraph::new(Line::from(vec![
                bold(" WireGuard clients ", CYAN),
                bold(format!(" {} ", self.settings.interface), TEXT),
                colored(" · ", MUTED),
                colored(format!("{enabled} enabled"), GREEN),
                colored(
                    format!(" / {} disabled", self.config.peers.len() - enabled),
                    MUTED,
                ),
                colored(" · ", MUTED),
                colored(self.settings.endpoint.clone(), BLUE),
            ]))
            .block(panel(
                &format!(
                    "Client manager · {} · {}/{}",
                    self.settings.ip_policy(),
                    self.interfaces
                        .iter()
                        .position(|entry| entry.interface == self.settings.interface)
                        .unwrap_or(0)
                        + 1,
                    self.interfaces.len()
                ),
                CYAN,
            )),
            areas[0],
        );
        let rows = self.config.peers.iter().map(|peer| {
            let stat = self.stats.get(&peer.key());
            let foreground = if peer.enabled { TEXT } else { MUTED };
            let transfer = stat.and_then(|s| s.transfer.split_once(" / "));
            Row::new(vec![
                Cell::from(bold(peer.name(), foreground)),
                Cell::from(colored(
                    peer.field("AllowedIPs").unwrap_or_default(),
                    if peer.enabled { BLUE } else { MUTED },
                )),
                Cell::from(bold(
                    if peer.enabled { "enabled" } else { "disabled" },
                    if peer.enabled { GREEN } else { MUTED },
                )),
                Cell::from(colored(
                    stat.map(|s| s.handshake.as_str()).unwrap_or("—"),
                    handshake_color(peer.enabled, stat.and_then(|s| s.handshake_age)),
                )),
                Cell::from(match transfer {
                    Some((rx, tx)) => Line::from(vec![
                        colored(rx, if peer.enabled { GREEN } else { MUTED }),
                        colored(" / ", MUTED),
                        colored(tx, if peer.enabled { CYAN } else { MUTED }),
                    ]),
                    None => Line::from(colored("—", MUTED)),
                }),
            ])
        });
        let table = Table::new(
            rows,
            [
                Constraint::Percentage(23),
                Constraint::Percentage(23),
                Constraint::Length(9),
                Constraint::Length(11),
                Constraint::Min(16),
            ],
        )
        .header(
            Row::new([
                "Client",
                "Address / routes",
                "State",
                "Handshake",
                "RX / TX",
            ])
            .style(
                Style::default()
                    .fg(CYAN)
                    .bg(SELECTED)
                    .add_modifier(Modifier::BOLD),
            ),
        )
        .block(panel("Peers · green recent handshake · yellow older", CYAN))
        .row_highlight_style(Style::default().bg(SELECTED).add_modifier(Modifier::BOLD))
        .highlight_symbol("› ");
        frame.render_stateful_widget(table, areas[1], &mut self.state);
        let selected = self.state.selected().and_then(|i| self.config.peers.get(i));
        let description = selected
            .map(|peer| self.metadata.data.description(&peer.key()))
            .unwrap_or("");
        frame.render_widget(
            Paragraph::new(if description.is_empty() {
                colored("No description · press c to add one", MUTED)
            } else {
                colored(description, TEXT)
            })
            .wrap(Wrap { trim: false })
            .block(panel("Description · c to edit", VIOLET)),
            areas[2],
        );
        let details = if let Some(peer) = selected {
            vec![
                Line::from(vec![bold("Public key  ", BLUE), colored(peer.key(), MUTED)]),
                Line::from(vec![
                    bold("Private key ", VIOLET),
                    match self.metadata.data.private_key(&peer.key()) {
                        Some(key) => colored(key, TEXT),
                        None => colored("Unavailable (not saved)", MUTED),
                    },
                ]),
                Line::from(vec![
                    bold("Endpoint    ", BLUE),
                    colored(
                        self.stats
                            .get(&peer.key())
                            .map(|s| s.endpoint.as_str())
                            .unwrap_or("—"),
                        TEXT,
                    ),
                ]),
            ]
        } else {
            vec![Line::from(colored("No client selected", MUTED))]
        };
        frame.render_widget(
            Paragraph::new(details)
                .wrap(Wrap { trim: false })
                .block(panel("Connection details", BLUE)),
            areas[3],
        );
        let status_color = if self.busy.is_some() {
            CYAN
        } else {
            self.status.color()
        };
        let status_text = if let Some((label, started)) = self.busy {
            let spinner = ["|", "/", "—", "\\"][(started.elapsed().as_millis() / 100 % 4) as usize];
            format!("{spinner} {label} · {:.1}s\nPlease wait; client changes finish atomically. Input is not queued.", started.elapsed().as_secs_f64())
        } else {
            self.status.text.clone()
        };
        frame.render_widget(
            Paragraph::new(bold(status_text, status_color))
                .wrap(Wrap { trim: false })
                .block(
                    panel(
                        if self.busy.is_some() {
                            "Working"
                        } else {
                            self.status.label()
                        },
                        status_color,
                    )
                    .border_style(Style::default().fg(status_color)),
                ),
            areas[4],
        );
        frame.render_widget(
            Paragraph::new(Line::from(vec![
                bold(" ↑↓ ", CYAN),
                colored("select  ", MUTED),
                bold("Tab ", CYAN),
                colored("config  ", TEXT),
                bold("w ", CYAN),
                colored("choose  ", TEXT),
                bold("n ", GREEN),
                colored("new  ", TEXT),
                bold("x ", CYAN),
                colored("export  ", TEXT),
                bold("r ", CYAN),
                colored("rename  ", TEXT),
                bold("c ", VIOLET),
                colored("describe  ", TEXT),
                bold("e ", AMBER),
                colored("toggle  ", TEXT),
                bold("d ", RED),
                colored("delete  ", TEXT),
                bold("F5 ", CYAN),
                colored("refresh  ", TEXT),
                bold("q ", MUTED),
                colored("quit", TEXT),
            ]))
            .wrap(Wrap { trim: false }),
            areas[5],
        );
        if let Some(prompt) = prompt {
            let screen = frame.area();
            let popup = Rect::new(
                screen.x + 1,
                screen.y + 1,
                screen.width.saturating_sub(2),
                screen.height.saturating_sub(2),
            );
            let (label, input) = prompt.split_once('\n').unwrap_or((prompt, ""));
            let (accent, title) = if label.starts_with("DELETE ") {
                (RED, "Delete client · Enter confirms · Esc cancels")
            } else if label.starts_with("DISABLE ") {
                (AMBER, "Disable client · Enter confirms · Esc cancels")
            } else if label.starts_with("ENABLE ") {
                (GREEN, "Enable client · Enter confirms · Esc cancels")
            } else if label.starts_with("Export ") {
                (
                    CYAN,
                    "Export profile · Enter continues · Esc cancels · Ctrl+U clears",
                )
            } else if label.to_lowercase().contains("description") {
                (
                    VIOLET,
                    "Description · Enter saves · Esc cancels · Ctrl+U clears",
                )
            } else if label.starts_with("WireGuard config") {
                (CYAN, "Choose interface · Enter selects · Esc cancels")
            } else if label.starts_with("Client IPv4") {
                (
                    BLUE,
                    "Client IPv4 · Enter saves · Esc cancels · Ctrl+U clears",
                )
            } else {
                (
                    CYAN,
                    "Client name · Enter saves · Esc cancels · Ctrl+U clears",
                )
            };
            let content = Text::from(vec![
                Line::from(bold(label, accent)),
                Line::default(),
                Line::from(colored(input, TEXT)),
            ]);
            frame.render_widget(Clear, popup);
            frame.render_widget(
                Paragraph::new(content)
                    .wrap(Wrap { trim: false })
                    .block(panel(title, accent).border_style(Style::default().fg(accent))),
                popup,
            );
        }
    }
    fn prompt(
        &mut self,
        terminal: &mut ratatui::DefaultTerminal,
        label: &str,
    ) -> Result<Option<String>> {
        self.prompt_prefilled(terminal, label, "", 80)
    }

    /// Prompt for a destination and send the selected peer's reconstructed
    /// profile without changing WireGuard on either host.
    fn deliver_profile(
        &mut self,
        terminal: &mut ratatui::DefaultTerminal,
        selected: usize,
    ) -> Result<()> {
        let peer = &self.config.peers[selected];
        let key = peer.key();
        ensure!(
            peer.enabled,
            "Enable this client before exporting a usable profile"
        );
        ensure!(
            self.metadata.data.private_key(&key).is_some(),
            "No private key saved for this client"
        );
        let label = format!(
            "Export {} on {}: SSH alias or user@host:",
            peer.name(),
            self.settings.interface
        );
        let Some(target) = self.prompt_prefilled(terminal, &label, "", 320)? else {
            return Ok(());
        };
        delivery::validate_target(&target)?;
        let Some(name) = self.prompt_prefilled(
            terminal,
            &format!("Export to {target}: tunnel name (Enter sends to ~/NAME.conf):"),
            "wg-client",
            32,
        )?
        else {
            return Ok(());
        };
        let file = delivery::filename(&name)?;
        let settings = self.settings.clone();
        let original = self.original.clone();
        let metadata = self.metadata.clone();
        self.work(terminal, "Sending client profile over SSH", move || {
            let profile = export_profile(&settings, &original, &metadata, &key)?;
            delivery::send(&target, &name, &profile)
        })?;
        self.status = Status::success(format!(
            "Delivered ~/{file}. On the client run:\nsudo wg-quick up ~/{file}"
        ));
        Ok(())
    }
    fn prompt_prefilled(
        &mut self,
        terminal: &mut ratatui::DefaultTerminal,
        label: &str,
        initial: &str,
        limit: usize,
    ) -> Result<Option<String>> {
        let mut input = initial.to_owned();
        loop {
            terminal.draw(|f| self.draw(f, Some(&format!("{label}\n> {input}"))))?;
            if let Event::Key(k) = event::read()? {
                if k.kind != KeyEventKind::Press {
                    continue;
                }
                if k.modifiers.contains(KeyModifiers::CONTROL) && k.code == KeyCode::Char('c') {
                    return Ok(None);
                }
                match k.code {
                    KeyCode::Esc => return Ok(None),
                    KeyCode::Enter => return Ok(Some(input.trim().to_owned())),
                    KeyCode::Backspace => {
                        input.pop();
                    }
                    KeyCode::Char('u') if k.modifiers.contains(KeyModifiers::CONTROL) => {
                        input.clear()
                    }
                    KeyCode::Char(c) if !c.is_control() && input.chars().count() < limit => {
                        input.push(c)
                    }
                    _ => (),
                }
            }
        }
    }
    fn run(
        &mut self,
        terminal: &mut ratatui::DefaultTerminal,
    ) -> Result<Option<Zeroizing<String>>> {
        let mut last_refresh = std::time::Instant::now();
        loop {
            terminal.draw(|f| self.draw(f, None))?;
            if last_refresh.elapsed() > Duration::from_secs(5) {
                match stats(&self.settings) {
                    Ok(s) => self.stats = s,
                    Err(e) => self.status = Status::error(&e),
                }
                last_refresh = std::time::Instant::now();
            }
            if !event::poll(Duration::from_millis(250))? {
                continue;
            }
            let Event::Key(key) = event::read()? else {
                continue;
            };
            if key.kind != KeyEventKind::Press {
                continue;
            }
            if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
                return Ok(None);
            }
            let selected = self.state.selected().unwrap_or(0);
            let result: Result<()> = (|| {
                match key.code {
                    KeyCode::Tab => self.switch_interface(terminal, false)?,
                    KeyCode::BackTab => self.switch_interface(terminal, true)?,
                    KeyCode::Char('w') => {
                        let names = self
                            .interfaces
                            .iter()
                            .map(|entry| entry.interface.as_str())
                            .collect::<Vec<_>>()
                            .join(", ");
                        if let Some(name) =
                            self.prompt(terminal, &format!("WireGuard config ({names}):"))?
                        {
                            let settings = self
                                .interfaces
                                .iter()
                                .find(|entry| entry.interface == name)
                                .with_context(|| {
                                    format!("Interface {name} is not listed in manager settings")
                                })?
                                .clone();
                            self.switch_to(terminal, settings)?;
                        }
                    }
                    KeyCode::Char('q') | KeyCode::Esc => (),
                    KeyCode::Down | KeyCode::Char('j') => self.state.select(Some(
                        (selected + 1).min(self.config.peers.len().saturating_sub(1)),
                    )),
                    KeyCode::Up | KeyCode::Char('k') => {
                        self.state.select(Some(selected.saturating_sub(1)))
                    }
                    KeyCode::F(5) => {
                        let settings = self.settings.clone();
                        let updated = self
                            .work(terminal, "Refreshing clients", move || Self::load(settings))?;
                        self.accept_refresh(updated);
                        self.status = Status::success("Refreshed.");
                    }
                    KeyCode::Char('c') if selected < self.config.peers.len() => {
                        let public_key = self.config.peers[selected].key();
                        let initial = self.metadata.data.description(&public_key).to_owned();
                        if let Some(description) = self.prompt_prefilled(terminal, "Client description (up to 240 characters; Ctrl+U clears; Enter saves):", &initial, 240)? {
                            validate_description(&description)?;
                            let mut data = self.metadata.data.clone();
                            data.clients.entry(public_key).or_default().description = description;
                            self.save_metadata(data)?;
                            self.status = Status::success("Description saved.");
                        }
                    }
                    KeyCode::Char('x') if selected < self.config.peers.len() => {
                        self.deliver_profile(terminal, selected)?;
                    }
                    KeyCode::Char('r') if selected < self.config.peers.len() => {
                        if let Some(name) = self.prompt(terminal, "New client name:")? {
                            validate_name(&name)?;
                            ensure!(
                                !self
                                    .config
                                    .peers
                                    .iter()
                                    .enumerate()
                                    .any(|(i, p)| i != selected && p.name() == name),
                                "That name already exists"
                            );
                            let mut config = Config::parse(&self.original)?;
                            config.peers[selected].set_name(&name);
                            self.apply_change(terminal, config, "Renaming client")?;
                            self.status = Status::success("Client renamed; WireGuard reloaded.");
                        }
                    }
                    KeyCode::Char('e') | KeyCode::Char('d')
                        if selected < self.config.peers.len() =>
                    {
                        let delete = key.code == KeyCode::Char('d');
                        let action = if delete {
                            "DELETE"
                        } else if self.config.peers[selected].enabled {
                            "DISABLE"
                        } else {
                            "ENABLE"
                        };
                        let label = format!(
                            "{action} {}? This applies immediately. Type {action} to confirm:",
                            self.config.peers[selected].name()
                        );
                        if self.prompt(terminal, &label)?.as_deref() == Some(action) {
                            let mut config = Config::parse(&self.original)?;
                            if delete {
                                config.peers.remove(selected);
                            } else {
                                config.peers[selected].toggle();
                            }
                            self.apply_change(
                                terminal,
                                config,
                                if delete {
                                    "Deleting client"
                                } else {
                                    "Updating client access"
                                },
                            )?;
                            self.status =
                                Status::success(format!("{action} completed; WireGuard reloaded."));
                        }
                    }
                    _ => (),
                }
                Ok(())
            })();
            if let Err(e) = result {
                self.status = Status::error(&e);
            }
            if matches!(key.code, KeyCode::Char('q') | KeyCode::Esc) {
                return Ok(None);
            }
            if key.code == KeyCode::Char('n') {
                let result = (|| {
                    if let Some(name) = self.prompt(terminal, "New client name:")? {
                        validate_name(&name)?;
                        let label = if self.settings.require_manual_ip {
                            "Client IPv4 (required; fixed for this client; no /prefix):"
                        } else {
                            "Client IPv4 (blank selects next free; fixed for this client; no /prefix):"
                        };
                        let Some(requested_ip) = self.prompt(terminal, label)? else {
                            return Ok(None);
                        };
                        self.settings.client_ip(&self.config, &requested_ip)?;
                        let Some(description) = self.prompt_prefilled(
                            terminal,
                            "Client description (optional, up to 240 characters):",
                            "",
                            240,
                        )?
                        else {
                            return Ok(None);
                        };
                        let settings = self.settings.clone();
                        let original = self.original.clone();
                        let metadata = self.metadata.clone();
                        return self
                            .work(terminal, "Creating client", move || {
                                create(
                                    &settings,
                                    &original,
                                    &metadata,
                                    &name,
                                    &description,
                                    &requested_ip,
                                )
                            })
                            .map(Some);
                    }
                    Ok(None)
                })();
                match result {
                    Ok(Some(credentials)) => return Ok(Some(credentials)),
                    Ok(None) => (),
                    Err(e) => self.status = Status::error(&e),
                }
            }
        }
    }
}
fn main() -> Result<()> {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!("wg-clients [--config PATH] [--interface NAME] [--check]\n\nRun with sudo. Default settings: /etc/wireguard/wg-clients.toml\n--check validates all configured interfaces without changing anything; --interface NAME limits it to one.\nUse Tab / Shift+Tab to switch configs in the TUI.\nDescriptions: /etc/wireguard/INTERFACE.clients.toml (keyed by public key).\n\nKeys: arrows/j/k select, n create, x export over SSH, r rename, c description, e enable/disable, d delete, F5 refresh, q quit.\nNew profiles are printed after activation; client private keys are retained in root-only metadata and displayed below the public key.");
        return Ok(());
    }
    let mut path = PathBuf::from("/etc/wireguard/wg-clients.toml");
    let mut check = false;
    let mut interface: Option<String> = None;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--config" => path = iter.next().context("--config needs a path")?.into(),
            "--check" => check = true,
            "--interface" => {
                interface = Some(iter.next().context("--interface needs a name")?.to_string())
            }
            _ => bail!("Unknown option: {arg}"),
        }
    }
    ensure!(
        unsafe { libc::geteuid() } == 0,
        "Run with sudo: sudo wg-clients"
    );
    unsafe {
        libc::umask(0o077);
        let limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        libc::setrlimit(libc::RLIMIT_CORE, &limit);
    }
    let manager: ManagerSettings =
        toml::from_str(&fs::read_to_string(path).context("Read manager settings")?)?;
    manager.validate()?;
    if let Some(name) = &interface {
        manager.select(name)?;
    }
    if check {
        let mut failed = false;
        for settings in manager.interfaces.iter().filter(|settings| {
            interface
                .as_ref()
                .is_none_or(|name| name == &settings.interface)
        }) {
            let result = (|| -> Result<()> {
                let app = App::load(settings.clone())?;
                ensure_runtime(&app.settings, &app.config)?;
                let allocation = if settings.require_manual_ip {
                    String::new()
                } else {
                    format!("; next free IPv4 {}", app.config.next_ip()?)
                };
                println!(
                    "{}: {} profiles; configuration and live peers match; {}{}",
                    settings.interface,
                    app.config.peers.len(),
                    settings.ip_policy(),
                    allocation
                );
                Ok(())
            })();
            if let Err(error) = result {
                eprintln!("{}: {error:#}", settings.interface);
                failed = true;
            }
        }
        ensure!(
            !failed,
            "One or more WireGuard configurations failed validation"
        );
        return Ok(());
    }
    let name = interface.as_deref().unwrap_or(&manager.default_interface);
    let mut app = App::load(manager.select(name)?.clone()).with_context(|| {
        format!("Cannot load {name}; start wg-quick@{name} or select another --interface")
    })?;
    app.interfaces = manager.interfaces;
    ensure!(
        io::stdin().is_terminal() && io::stdout().is_terminal(),
        "Interactive terminal required (ssh -t)"
    );
    app.save_metadata(app.metadata.data.clone())?;
    loop {
        let mut terminal = ratatui::init();
        let result = app.run(&mut terminal);
        ratatui::restore();
        match result? {
            None => return Ok(()),
            Some(credentials) => {
                println!("\nClient created and WireGuard reloaded. Copy this into a client .conf file.\nThe client private key is saved in root-only metadata and remains visible in the manager.\n\n{}",credentials.as_str());
                drop(credentials);
                print!("Press Enter after copying to return to the manager: ");
                io::stdout().flush()?;
                let mut line = String::new();
                if io::stdin().read_line(&mut line)? == 0 {
                    return Ok(());
                }
                app.refresh()?;
                app.status = Status::success("Client created. Credentials were printed once.");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn config() -> String {
        format!("[Interface]\nAddress = 10.77.0.1/16\nPrivateKey = {}\nMTU = 1300\n\n[Peer]\n PublicKey={}\n AllowedIPs=10.77.0.2\n PersistentKeepalive=25\n",STANDARD.encode([1;32]),STANDARD.encode([2;32]))
    }
    /// The shipped example also exercises defaults used by existing settings.
    fn settings() -> Settings {
        toml::from_str::<ManagerSettings>(include_str!("../wg-clients.toml.example"))
            .unwrap()
            .interfaces
            .remove(0)
    }
    #[test]
    fn exported_profile_contains_client_keys_and_addresses_without_server_secrets() {
        let mut settings = settings();
        settings.dns = "1.1.1.1,\n 2606:4700:4700::1111".into();
        let original = config().replace(
            "AllowedIPs=10.77.0.2",
            "AllowedIPs=10.77.0.2/32, fd00::2/128",
        );
        let config = Config::parse(&original).unwrap();
        let addresses = export_addresses(&config.peers[0]).unwrap();
        let private = STANDARD.encode([4; 32]);
        let server = STANDARD.encode([5; 32]);
        let psk = STANDARD.encode([6; 32]);
        let profile = render_profile(
            &settings,
            &config,
            &private,
            &server,
            &addresses,
            Some(&psk),
        )
        .unwrap();
        assert_eq!(profile.as_str(), format!("[Interface]\nPrivateKey = {private}\nAddress = 10.77.0.2/32, fd00::2/128\nDNS = 1.1.1.1, 2606:4700:4700::1111\nMTU = 1300\n\n[Peer]\nPublicKey = {server}\nPresharedKey = {psk}\nEndpoint = vpn.example.com:51820\nAllowedIPs = 10.77.0.0/16\nPersistentKeepalive = 25\n"));
    }

    #[test]
    fn export_rejects_routes_that_do_not_identify_one_client() {
        for routes in [
            "10.77.0.0/24",
            "10.77.0.2/32, 10.77.0.3/32",
            "fd00::2/128, fd00:1::/64",
        ] {
            let original =
                config().replace("AllowedIPs=10.77.0.2", &format!("AllowedIPs={routes}"));
            assert!(export_addresses(&Config::parse(&original).unwrap().peers[0]).is_err());
        }
    }
    #[test]
    fn multiple_interface_settings_keep_independent_policies() {
        let mut first = settings();
        first.require_manual_ip = true;
        let mut second = settings();
        second.interface = "wg1".into();
        second.endpoint = "other.example.com:51821".into();
        second.client_allowed_ips = "10.88.0.0/16".into();
        let manager = ManagerSettings {
            default_interface: "wg1".into(),
            interfaces: vec![first, second],
        };
        manager.validate().unwrap();
        assert!(manager.select("wg0").unwrap().require_manual_ip);
        assert!(!manager.select("wg1").unwrap().require_manual_ip);
        assert_ne!(
            manager.select("wg0").unwrap().metadata_path(),
            manager.select("wg1").unwrap().metadata_path()
        );
        assert_eq!(
            manager.select("wg1").unwrap().endpoint,
            "other.example.com:51821"
        );
        assert!(manager.select("not-configured").is_err());
    }
    #[test]
    fn multiple_interface_settings_reject_ambiguous_selection() {
        let mut manager = ManagerSettings {
            default_interface: "wg0".into(),
            interfaces: vec![],
        };
        assert!(manager.validate().is_err());
        manager.interfaces = vec![settings(), settings()];
        assert!(manager
            .validate()
            .unwrap_err()
            .to_string()
            .contains("Duplicate interface"));
        manager.interfaces.pop();
        manager.default_interface = "unknown".into();
        assert!(manager.validate().is_err());
        manager.default_interface = "wg0".into();
        manager.interfaces[0].interface = "../outside".into();
        assert!(manager.validate().is_err());
    }
    #[test]
    fn manual_assignment_is_required_only_by_policy() {
        let config = Config::parse(&config()).unwrap();
        let mut settings = settings();
        settings.validate().unwrap();
        assert_eq!(
            settings.client_ip(&config, "").unwrap().to_string(),
            "10.77.0.3"
        );
        settings.require_manual_ip = true;
        assert!(settings.client_ip(&config, " ").is_err());
        assert_eq!(
            settings
                .client_ip(&config, " 10.77.5.10 ")
                .unwrap()
                .to_string(),
            "10.77.5.10"
        );
        for address in ["10.77.5.10/32", "invalid", "::1"] {
            assert!(settings.client_ip(&config, address).is_err(), "{address}");
        }
    }
    #[test]
    fn manual_addresses_exclude_server_routes_and_unusable_hosts() {
        let mut config = Config::parse(&config()).unwrap();
        let settings = settings();
        for address in [
            "10.77.0.0",
            "10.77.255.255",
            "10.78.0.3",
            "10.77.0.1",
            "10.77.0.2",
        ] {
            assert!(settings.client_ip(&config, address).is_err(), "{address}");
        }
        config.peers[0].toggle();
        assert!(settings.client_ip(&config, "10.77.0.2").is_err());
        config.peers[0].set_plain(&format!(
            "[Peer]\nPublicKey = {}\nAllowedIPs = 10.77.4.0/24, fd00::/64\n",
            STANDARD.encode([2; 32])
        ));
        assert!(settings.client_ip(&config, "10.77.4.99").is_err());
        config.peers.clear();
        assert!(settings.client_ip(&config, "10.77.0.2").is_ok());
    }
    #[test]
    fn assignments_remain_fixed_and_dynamic_mode_is_rejected() {
        let mut config = Config::parse(&config()).unwrap();
        let ip = config.peers[0].field("AllowedIPs");
        config.peers[0].set_name("fixed-client");
        config.peers[0].toggle();
        config.peers[0].toggle();
        assert_eq!(config.peers[0].field("AllowedIPs"), ip);
        let minimal = "interface = 'wg0'\nendpoint = 'vpn.example.com:51820'\nclient_allowed_ips = '10.77.0.0/16'\n";
        let mut settings: Settings = toml::from_str(minimal).unwrap();
        assert!(!settings.require_manual_ip && settings.static_ip);
        settings.static_ip = false;
        assert!(settings
            .validate()
            .unwrap_err()
            .to_string()
            .contains("Dynamic IP"));
        assert!(
            toml::from_str::<Settings>(&format!("{minimal}require_manual_ip = 'yes'\n")).is_err()
        );
    }
    #[test]
    fn existing_profile_roundtrip() {
        let text = config();
        assert_eq!(Config::parse(&text).unwrap().render().as_str(), text);
    }
    #[test]
    fn toggle_roundtrip_and_reserve_disabled_address() {
        let text = config();
        let mut c = Config::parse(&text).unwrap();
        c.peers[0].toggle();
        let rendered = c.render();
        assert!(!Config::parse(&rendered).unwrap().peers[0].enabled);
        assert_eq!(c.next_ip().unwrap(), Ipv4Addr::new(10, 77, 0, 3));
        c.peers[0].toggle();
        assert_eq!(c.render().as_str(), text);
    }
    #[test]
    fn rename_preserves_options() {
        let mut c = Config::parse(&config()).unwrap();
        c.peers[0].set_name("laptop");
        assert_eq!(c.peers[0].name(), "laptop");
        assert_eq!(
            c.peers[0].field("PersistentKeepalive").as_deref(),
            Some("25")
        );
        c.peers[0].toggle();
        c.peers[0].set_name("phone");
        assert!(!Config::parse(&c.render()).unwrap().peers[0].enabled);
        assert_eq!(c.peers[0].name(), "phone");
    }
    #[test]
    fn excludes_ranges() {
        let text = config().replace(
            "AllowedIPs=10.77.0.2",
            "AllowedIPs=10.77.0.0/24, 10.77.1.0/24",
        );
        assert_eq!(
            Config::parse(&text).unwrap().next_ip().unwrap(),
            Ipv4Addr::new(10, 77, 2, 0)
        );
    }
    #[test]
    fn rejects_saveconfig_and_duplicate_keys() {
        assert!(Config::parse(&config().replace("MTU = 1300", "SaveConfig = true")).is_err());
        let c = config();
        let extra = c.split("[Peer]").nth(1).unwrap();
        assert!(Config::parse(&format!("{c}[Peer]{extra}")).is_err());
    }
    #[test]
    fn rejects_control_characters() {
        assert!(validate_name("a\n[Peer]").is_err());
        assert!(validate_name("laptop-01").is_ok());
    }
    #[test]
    fn atomic_files_private() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("wg0.conf");
        atomic_write(&path, "before").unwrap();
        atomic_write(&path, "after").unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "after");
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    #[test]
    fn description_roundtrip_tracks_identity() {
        let mut config = Config::parse(&config()).unwrap();
        let key = config.peers[0].key();
        let mut metadata = Metadata::default();
        metadata.reconcile(&config);
        assert_eq!(metadata.clients.len(), 1);
        metadata.clients.get_mut(&key).unwrap().description =
            "Work laptop · café \"desk\" \\ VPN".into();
        let private = STANDARD.encode([7; 32]);
        metadata.clients.get_mut(&key).unwrap().private_key = private.clone();
        let decoded: Metadata = toml::from_str(&metadata.render().unwrap()).unwrap();
        assert_eq!(decoded.private_key(&key), Some(private.as_str()));
        config.peers[0].set_name("renamed");
        config.peers[0].toggle();
        metadata.reconcile(&config);
        assert_eq!(metadata.description(&key), decoded.description(&key));
        assert_eq!(metadata.private_key(&key), Some(private.as_str()));
        config.peers.clear();
        metadata.reconcile(&config);
        assert!(metadata.clients.is_empty());
    }
    #[test]
    fn private_key_row_follows_public_key() {
        let original = Zeroizing::new(config());
        let config = Config::parse(&original).unwrap();
        let key = config.peers[0].key();
        let mut metadata = Metadata::default();
        metadata.reconcile(&config);
        let mut app = App {
            settings: settings(),
            interfaces: vec![settings()],
            original,
            config,
            metadata: MetadataSnapshot {
                original: None,
                data: metadata,
            },
            state: TableState::default().with_selected(Some(0)),
            stats: HashMap::new(),
            status: Status::success("Ready"),
            busy: None,
        };
        let mut terminal =
            ratatui::Terminal::new(ratatui::backend::TestBackend::new(80, 24)).unwrap();
        terminal.draw(|frame| app.draw(frame, None)).unwrap();
        let rows = |terminal: &ratatui::Terminal<ratatui::backend::TestBackend>| {
            terminal
                .backend()
                .buffer()
                .content
                .chunks(80)
                .map(|row| row.iter().map(|cell| cell.symbol()).collect::<String>())
                .collect::<Vec<_>>()
        };
        let rendered = rows(&terminal);
        let public = rendered
            .iter()
            .position(|row| row.contains("Public key"))
            .unwrap();
        assert!(rendered[public + 1].contains("Private key Unavailable (not saved)"));
        let private = STANDARD.encode([7; 32]);
        app.metadata.data.clients.get_mut(&key).unwrap().private_key = private.clone();
        terminal.draw(|frame| app.draw(frame, None)).unwrap();
        assert!(rows(&terminal)[public + 1].contains(&format!("Private key {private}")));
    }
    #[test]
    fn metadata_rejects_bad_keys_without_echoing_credentials() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("client-metadata");
        let key = STANDARD.encode([2; 32]);
        atomic_write(
            &path,
            &format!("[clients.'{key}']\nprivate_key = 'bad-private-credential'\n"),
        )
        .unwrap();
        let error = MetadataSnapshot::load(&path).err().unwrap();
        assert_eq!(error.to_string(), "Invalid private key in client metadata");
        atomic_write(&path, "private_key = 'unclosed-private-credential\n").unwrap();
        let error = MetadataSnapshot::load(&path).err().unwrap();
        assert_eq!(error.to_string(), "Invalid client metadata TOML");
    }
    #[test]
    fn descriptions_validate_unicode_and_control_characters() {
        assert!(validate_description("").is_ok());
        assert!(validate_description(&"é".repeat(240)).is_ok());
        assert!(validate_description(&"é".repeat(241)).is_err());
        assert!(validate_description("line\nbreak").is_err());
        assert!(validate_description("terminal\x1b[2J").is_err());
    }
    #[test]
    fn metadata_conflicts_and_restore_preserve_original() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("wg0.clients.toml");
        let absent = MetadataSnapshot::load(&path).unwrap();
        assert!(absent.original.is_none());
        let config = Config::parse(&config()).unwrap();
        let key = config.peers[0].key();
        let mut metadata = Metadata::default();
        metadata.reconcile(&config);
        absent.write(&path, &metadata).unwrap();
        assert!(absent.ensure_current(&path).is_err());
        let snapshot = MetadataSnapshot::load(&path).unwrap();
        snapshot.ensure_current(&path).unwrap();
        metadata.clients.get_mut(&key).unwrap().description = "updated".into();
        snapshot.write(&path, &metadata).unwrap();
        assert!(snapshot.ensure_current(&path).is_err());
        snapshot.restore(&path).unwrap();
        snapshot.ensure_current(&path).unwrap();
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            fs::read_to_string(path.with_extension("toml.bak")).unwrap(),
            snapshot.original.as_deref().unwrap()
        );
        absent.restore(&path).unwrap();
        assert!(!path.exists());
        atomic_write(&path, "not TOML").unwrap();
        assert!(MetadataSnapshot::load(&path).is_err());
    }

    /// A deliberately invalid new peer must restore both files and live peers.
    /// Requires root and a disposable interface; excluded from ordinary tests.
    #[test]
    #[ignore = "requires root and the unused wgrollbackprobe interface"]
    fn live_reload_rollback() -> Result<()> {
        ensure!(unsafe { libc::geteuid() } == 0, "Requires root");
        let settings = Settings {
            interface: "wgrollbackprobe".into(),
            endpoint: "127.0.0.1:51820".into(),
            client_allowed_ips: "198.19.242.0/24".into(),
            dns: String::new(),
            require_manual_ip: false,
            static_ip: true,
        };
        ensure!(
            !settings.path().exists()
                && !settings.metadata_path().exists()
                && !settings
                    .path()
                    .with_extension("conf.wg-clients.bak")
                    .exists()
                && !settings.metadata_path().with_extension("toml.bak").exists(),
            "Probe files already exist"
        );
        ensure!(
            !command("/usr/bin/wg", &["show", "interfaces"], None)?
                .split_whitespace()
                .any(|name| name == settings.interface),
            "Probe interface already exists"
        );
        struct Cleanup(Settings);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = command("/usr/bin/wg-quick", &["down", &self.0.interface], None);
                for path in [
                    self.0.path(),
                    self.0.path().with_extension("conf.wg-clients.bak"),
                    self.0.metadata_path(),
                    self.0.metadata_path().with_extension("toml.bak"),
                ] {
                    let _ = fs::remove_file(path);
                }
            }
        }
        let _cleanup = Cleanup(settings.clone());
        let original = Zeroizing::new(
            config()
                .replace("10.77.0.1/16", "198.19.242.1/24")
                .replace("10.77.0.2", "198.19.242.2/32"),
        );
        atomic_write(&settings.path(), &original)?;
        let mut descriptions = Metadata::default();
        descriptions.reconcile(&Config::parse(&original)?);
        atomic_write(&settings.metadata_path(), &descriptions.render()?)?;
        let metadata = MetadataSnapshot::load(&settings.metadata_path())?;
        command("/usr/bin/wg-quick", &["up", &settings.interface], None)?;
        let mut invalid = Config::parse(&original)?;
        invalid.peers.push(Peer {
            enabled: true,
            raw: format!(
                "[Peer]\nPublicKey = {}\nAllowedIPs = 198.19.242.3/32\nEndpoint = invalid\n",
                STANDARD.encode([3; 32])
            ),
        });
        descriptions
            .clients
            .values_mut()
            .next()
            .context("Missing fixture client")?
            .description = "must roll back".into();
        let error = apply(&settings, &original, &invalid, &metadata, &descriptions)
            .expect_err("Invalid peer must fail");
        ensure!(
            error.to_string().contains("rolled back"),
            "Expected successful rollback: {error:#}"
        );
        ensure!(
            fs::read_to_string(settings.path())? == original.as_str(),
            "Config was not restored"
        );
        metadata.ensure_current(&settings.metadata_path())?;
        ensure_runtime(&settings, &Config::parse(&original)?)?;
        Ok(())
    }
}
