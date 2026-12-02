use anyhow::{bail, ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use fs2::FileExt;
use ipnet::{IpNet, Ipv4Net};
use ratatui::{
    layout::{Constraint, Layout},
    style::{Color, Style},
    widgets::{Block, Paragraph, Row, Table, TableState, Wrap},
};
use serde::Deserialize;
use std::{
    collections::{HashMap, HashSet},
    fs::{self, File, OpenOptions},
    io::{self, IsTerminal, Write},
    net::{IpAddr, Ipv4Addr},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use zeroize::{Zeroize, Zeroizing};

const NAME: &str = "# wg-tui-name: ";
const OFF: &str = "# wg-tui-disabled: ";

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    interface: String,
    endpoint: String,
    client_allowed_ips: String,
    #[serde(default)]
    dns: String,
}
impl Settings {
    fn validate(&self) -> Result<()> {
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
    fn unit(&self) -> String {
        format!("wg-quick@{}.service", self.interface)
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
    STANDARD.decode(key).is_ok_and(|v| v.len() == 32)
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
            .context("Automatic allocation requires an IPv4 interface subnet")
    }
    fn next_ip(&self) -> Result<Ipv4Addr> {
        let subnet = self.subnet()?;
        ensure!(
            subnet.prefix_len() >= 12 && subnet.prefix_len() <= 30,
            "Use an IPv4 subnet between /12 and /30"
        );
        let mut reserved = networks(&field(&self.header, "Address").context("Missing Address")?)?
            .into_iter()
            .map(|n| IpNet::from(n.addr()))
            .collect::<Vec<_>>();
        for p in &self.peers {
            reserved.extend(networks(
                &p.field("AllowedIPs").context("Missing AllowedIPs")?,
            )?);
        }
        subnet
            .hosts()
            .find(|ip| !reserved.iter().any(|n| n.contains(&IpAddr::V4(*ip))))
            .context("Client subnet is full")
    }
}

fn command(program: &str, args: &[&str], input: Option<&str>) -> Result<Zeroizing<String>> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("Cannot execute {program}"))?;
    if let Some(data) = input {
        child
            .stdin
            .take()
            .context("No child stdin")?
            .write_all(data.as_bytes())?;
    }
    let mut output = child.wait_with_output()?;
    // Do not echo tool stderr: wg-quick may include key-bearing configuration lines.
    output.stderr.zeroize();
    if !output.status.success() {
        output.stdout.zeroize();
        bail!("{program} failed ({})", output.status);
    }
    let bytes = Zeroizing::new(output.stdout);
    Ok(Zeroizing::new(
        std::str::from_utf8(&bytes)?.trim_end().to_owned(),
    ))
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
        "Live peers differ from the config. Reconcile external changes before restarting."
    );
    Ok(())
}
fn restart(settings: &Settings) -> Result<()> {
    // Explicit user changes and rollback must work even after rapid restarts
    // exhaust systemd's start-rate limit.
    command(
        "/usr/bin/systemctl",
        &["reset-failed", &settings.unit()],
        None,
    )?;
    command("/usr/bin/systemctl", &["restart", &settings.unit()], None)?;
    Ok(())
}

fn apply(settings: &Settings, original: &str, new: &Config) -> Result<()> {
    let _lock = lock()?;
    let current = Zeroizing::new(fs::read_to_string(settings.path())?);
    ensure!(
        current.as_str() == original,
        "Config changed externally. Refresh and retry."
    );
    let old = Config::parse(original)?;
    ensure_runtime(settings, &old)?;
    let text = new.render();
    Config::parse(&text)?;
    // strip checks wg-quick syntax without running hooks or touching the interface.
    let dir = tempfile::tempdir_in("/etc/wireguard")?;
    let check_path = dir.path().join(format!("{}.conf", settings.interface));
    atomic_write(&check_path, &text)?;
    command(
        "/usr/bin/wg-quick",
        &["strip", check_path.to_str().context("Invalid path")?],
        None,
    )?;
    atomic_write(
        &settings.path().with_extension("conf.wg-clients.bak"),
        original,
    )?;
    atomic_write(&settings.path(), &text)?;
    let activation = restart(settings).and_then(|_| ensure_runtime(settings, new));
    if let Err(error) = activation {
        atomic_write(&settings.path(), original)
            .context("CRITICAL: cannot restore config backup")?;
        restart(settings)
            .and_then(|_| ensure_runtime(settings, &old))
            .context("CRITICAL: original config restored but service recovery failed")?;
        bail!("Change failed and was rolled back: {error}");
    }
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
fn create(settings: &Settings, original: &str, name: &str) -> Result<Zeroizing<String>> {
    validate_name(name)?;
    let mut config = Config::parse(original)?;
    ensure!(
        !config.peers.iter().any(|p| p.name() == name),
        "That client name already exists"
    );
    let ip = config.next_ip()?;
    let private = command("/usr/bin/wg", &["genkey"], None)?;
    let public = command("/usr/bin/wg", &["pubkey"], Some(&private))?;
    let server_private =
        Zeroizing::new(field(&config.header, "PrivateKey").context("Missing server PrivateKey")?);
    let server_public = command("/usr/bin/wg", &["pubkey"], Some(&server_private))?;
    let mut credentials = Zeroizing::new(format!(
        "[Interface]\nPrivateKey = {}\nAddress = {ip}/32\n",
        private.as_str()
    ));
    if !settings.dns.is_empty() {
        credentials.push_str(&format!("DNS = {}\n", settings.dns));
    }
    if let Some(mtu) = field(&config.header, "MTU") {
        let mtu: u16 = mtu.parse().context("Invalid server MTU")?;
        credentials.push_str(&format!("MTU = {mtu}\n"));
    }
    credentials.push_str(&format!(
        "\n[Peer]\nPublicKey = {}\nEndpoint = {}\nAllowedIPs = {}\nPersistentKeepalive = 25\n",
        server_public.as_str(),
        settings.endpoint,
        settings.client_allowed_ips
    ));
    config.peers.push(Peer {
        raw: format!(
            "\n[Peer]\n{NAME}{name}\nPublicKey = {}\nAllowedIPs = {ip}/32\n",
            public.as_str()
        ),
        enabled: true,
    });
    apply(settings, original, &config)?;
    Ok(credentials)
}

#[derive(Default)]
struct Stats {
    endpoint: String,
    handshake: String,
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
                    entry.handshake = if timestamp == 0 {
                        "never".into()
                    } else {
                        format!("{}s ago", now.saturating_sub(timestamp))
                    };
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
    original: Zeroizing<String>,
    config: Config,
    state: TableState,
    stats: HashMap<String, Stats>,
    status: String,
}
impl App {
    fn load(settings: Settings) -> Result<Self> {
        let original = Zeroizing::new(fs::read_to_string(settings.path())?);
        let config = Config::parse(&original)?;
        let stats = stats(&settings)?;
        Ok(Self {
            settings,
            original,
            config,
            state: TableState::default().with_selected(Some(0)),
            stats,
            status: "Ready. Changes restart WireGuard and briefly interrupt tunnels.".into(),
        })
    }
    fn refresh(&mut self) -> Result<()> {
        let original = Zeroizing::new(fs::read_to_string(self.settings.path())?);
        let config = Config::parse(&original)?;
        let stats = stats(&self.settings)?;
        self.original = original;
        self.config = config;
        self.stats = stats;
        if self.state.selected().is_none()
            || self.state.selected().unwrap_or(0) >= self.config.peers.len()
        {
            self.state
                .select(Some(self.config.peers.len().saturating_sub(1)));
        }
        Ok(())
    }
    fn draw(&mut self, frame: &mut ratatui::Frame, prompt: Option<&str>) {
        let areas = Layout::vertical([
            Constraint::Length(3),
            Constraint::Min(4),
            Constraint::Length(5),
            Constraint::Length(3),
        ])
        .split(frame.area());
        frame.render_widget(
            Paragraph::new(format!(
                "WireGuard clients · {} · {} profiles · {}",
                self.settings.interface,
                self.config.peers.len(),
                self.settings.endpoint
            ))
            .block(Block::bordered()),
            areas[0],
        );
        let rows = self.config.peers.iter().map(|p| {
            let stat = self.stats.get(&p.key());
            Row::new(vec![
                p.name(),
                p.field("AllowedIPs").unwrap_or_default(),
                if p.enabled { "enabled" } else { "disabled" }.into(),
                stat.map(|s| s.handshake.clone())
                    .unwrap_or_else(|| "—".into()),
                stat.map(|s| s.transfer.clone())
                    .unwrap_or_else(|| "—".into()),
            ])
        });
        let table = Table::new(
            rows,
            [
                Constraint::Percentage(25),
                Constraint::Percentage(25),
                Constraint::Length(10),
                Constraint::Length(15),
                Constraint::Min(12),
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
            .style(Style::default().fg(Color::Cyan)),
        )
        .block(Block::bordered())
        .row_highlight_style(Style::default().bg(Color::DarkGray))
        .highlight_symbol("› ");
        frame.render_stateful_widget(table, areas[1], &mut self.state);
        let detail = self
            .state
            .selected()
            .and_then(|i| self.config.peers.get(i))
            .map(|p| {
                format!(
                    "Public key: {}\nEndpoint: {}\n{}",
                    p.key(),
                    self.stats
                        .get(&p.key())
                        .map(|s| s.endpoint.as_str())
                        .unwrap_or("—"),
                    self.status
                )
            })
            .unwrap_or_else(|| self.status.clone());
        frame.render_widget(
            Paragraph::new(prompt.unwrap_or(&detail))
                .wrap(Wrap { trim: false })
                .block(Block::bordered().title(if prompt.is_some() {
                    "Input · Enter accepts · Esc cancels"
                } else {
                    "Details"
                })),
            areas[2],
        );
        frame.render_widget(
            Paragraph::new(
                "↑/↓ select   n new   r rename   e enable/disable   d delete   F5 refresh   q quit",
            )
            .wrap(Wrap { trim: true })
            .block(Block::bordered()),
            areas[3],
        );
    }
    fn prompt(
        &mut self,
        terminal: &mut ratatui::DefaultTerminal,
        label: &str,
    ) -> Result<Option<String>> {
        let mut input = String::new();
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
                    KeyCode::Char(c) if c.is_ascii() && !c.is_control() && input.len() < 80 => {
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
                    Err(e) => self.status = e.to_string(),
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
                    KeyCode::Char('q') | KeyCode::Esc => (),
                    KeyCode::Down | KeyCode::Char('j') => self.state.select(Some(
                        (selected + 1).min(self.config.peers.len().saturating_sub(1)),
                    )),
                    KeyCode::Up | KeyCode::Char('k') => {
                        self.state.select(Some(selected.saturating_sub(1)))
                    }
                    KeyCode::F(5) => {
                        self.refresh()?;
                        self.status = "Refreshed.".into();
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
                            apply(&self.settings, &self.original, &config)?;
                            self.refresh()?;
                            self.status = "Client renamed; WireGuard restarted.".into();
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
                            "{action} {}? This restarts WireGuard. Type {action} to confirm:",
                            self.config.peers[selected].name()
                        );
                        if self.prompt(terminal, &label)?.as_deref() == Some(action) {
                            let mut config = Config::parse(&self.original)?;
                            if delete {
                                config.peers.remove(selected);
                            } else {
                                config.peers[selected].toggle();
                            }
                            apply(&self.settings, &self.original, &config)?;
                            self.refresh()?;
                            self.status = format!("{action} completed; WireGuard restarted.");
                        }
                    }
                    _ => (),
                }
                Ok(())
            })();
            if let Err(e) = result {
                self.status = format!("Error: {e:#}");
            }
            if matches!(key.code, KeyCode::Char('q') | KeyCode::Esc) {
                return Ok(None);
            }
            if key.code == KeyCode::Char('n') {
                if let Some(name) = self.prompt(
                    terminal,
                    "New client name (next free address is assigned automatically):",
                )? {
                    match create(&self.settings, &self.original, &name) {
                        Ok(credentials) => {
                            return Ok(Some(credentials));
                        }
                        Err(e) => self.status = format!("Error: {e:#}"),
                    }
                }
            }
        }
    }
}
fn main() -> Result<()> {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!("wg-clients [--config PATH] [--check]\n\nRun with sudo. Default settings: /etc/wireguard/wg-clients.toml\n--check validates configuration and live peers without changing anything.\n\nKeys: arrows/j/k select, n create, r rename, e enable/disable, d delete, F5 refresh, q quit.\nNew credentials are printed once after successful activation; client private keys are never saved.");
        return Ok(());
    }
    let mut path = PathBuf::from("/etc/wireguard/wg-clients.toml");
    let mut check = false;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--config" => path = iter.next().context("--config needs a path")?.into(),
            "--check" => check = true,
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
    let settings: Settings =
        toml::from_str(&fs::read_to_string(path).context("Read manager settings")?)?;
    settings.validate()?;
    let mut app = App::load(settings)?;
    if check {
        ensure_runtime(&app.settings, &app.config)?;
        println!(
            "{}: {} profiles; configuration and live peers match; next free IPv4 {}",
            app.settings.interface,
            app.config.peers.len(),
            app.config.next_ip()?
        );
        return Ok(());
    }
    ensure!(
        io::stdin().is_terminal() && io::stdout().is_terminal(),
        "Interactive terminal required (ssh -t)"
    );
    loop {
        let mut terminal = ratatui::init();
        let result = app.run(&mut terminal);
        ratatui::restore();
        match result? {
            None => return Ok(()),
            Some(credentials) => {
                println!("\nClient created and WireGuard restarted. Copy this into a client .conf file.\nThis is the only display; the client private key is not saved by this program.\n\n{}",credentials.as_str());
                drop(credentials);
                print!("Press Enter after copying to return to the manager: ");
                io::stdout().flush()?;
                let mut line = String::new();
                if io::stdin().read_line(&mut line)? == 0 {
                    return Ok(());
                }
                app.refresh()?;
                app.status = "Client created. Credentials were printed once.".into();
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
}
