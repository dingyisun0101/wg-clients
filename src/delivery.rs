//! Send a complete client profile to a Linux SSH account without printing it.

use crate::commands::command;
use anyhow::{ensure, Context, Result};
use std::net::Ipv6Addr;

/// Only these validated values enter the remote shell command. Read the exact
/// profile length so an interrupted transfer cannot publish a partial file.
/// Hard-link publication is atomic and refuses files, directories, and symlinks
/// at the destination. The temporary file and final name have mode 0600.
const SAVE: &str = r#"
set -eu
umask 077
cd "$HOME"
tmp=$(mktemp .wg-clients.XXXXXXXXXX)
trap 'rm -f -- "$tmp"' EXIT
trap 'exit 1' HUP INT TERM
cat > "$tmp"
[ "$(wc -c < "$tmp")" -eq "$1" ]
# -T prevents treating an existing directory as a destination directory.
ln -T -- "$tmp" "$2"
"#;

/// Limit the destination to a hostname, address or configured SSH alias,
/// optionally preceded by a user. No flags, metacharacters, or paths.
pub(super) fn validate_target(target: &str) -> Result<()> {
    let (user, host) = target.split_once('@').unwrap_or(("", target));
    let word = |s: &str| {
        s.as_bytes()
            .first()
            .is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'_')
            && s.bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(&c))
    };
    ensure!(
        (!target.contains('@') || word(user)) && (word(host) || host.parse::<Ipv6Addr>().is_ok()),
        "Enter an SSH alias or user@host (set a custom port in SSH config)"
    );
    Ok(())
}

/// A conservative subset of names accepted by wg-quick; it is also safe as a
/// shell argument and contains no directory separator or extension.
pub(super) fn filename(name: &str) -> Result<String> {
    ensure!(
        name.len() <= 15
            && name
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_alphanumeric)
            && name
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"_-".contains(&c)),
        "Use 1–15 letters, numbers, underscores or hyphens, starting with a letter or number"
    );
    Ok(format!("{name}.conf"))
}

/// OpenSSH passes its remote command through the login shell. Quote the fixed
/// script and only append the byte count and an already validated filename.
fn save_command(size: usize, file: &str) -> String {
    format!("sh -c '{}' sh {size} {file}", SAVE.replace('\'', "'\\''"))
}

/// Send profile bytes on SSH stdin. Require a known host and noninteractive
/// authentication; never place keys in command arguments or error output.
pub(super) fn send(target: &str, name: &str, profile: &str) -> Result<()> {
    validate_target(target)?;
    let file = filename(name)?;
    let remote = save_command(profile.len(), &file);
    command(
        "/usr/bin/ssh",
        &[
            "-T",
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            "ConnectTimeout=5",
            "-o",
            "ClearAllForwardings=yes",
            "-o",
            "ForwardAgent=no",
            "-o",
            "ForwardX11=no",
            "-o",
            "ControlPath=none",
            "-o",
            "StdinNull=no",
            "--",
            target,
            &remote,
        ],
        Some(profile),
    )
    .with_context(|| {
        format!(
            "Delivery to {target} was not confirmed. Check SSH access and whether ~/{file} exists"
        )
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        io::Write,
        os::unix::fs::{symlink, PermissionsExt},
        process::{Command, Stdio},
    };

    #[test]
    fn validates_ssh_destination_and_tunnel_filename() {
        for name in ["laptop", "admin@192.0.2.5", "user@2001:db8::1"] {
            assert!(validate_target(name).is_ok());
        }
        for name in [
            "-F",
            "user@",
            "@host",
            "host;id",
            "ssh://host",
            "host:22",
            "a@b@c",
            "user@$(id)",
        ] {
            assert!(validate_target(name).is_err());
        }
        assert_eq!(filename("laptop_vpn-2").unwrap(), "laptop_vpn-2.conf");
        for name in [
            "../vpn",
            "-vpn",
            "vpn.conf",
            "vpn test",
            "1234567890123456",
            "'vpn",
        ] {
            assert!(filename(name).is_err());
        }
    }

    #[test]
    fn remote_writer_never_publishes_partial_data_or_replaces_existing_path() {
        let dir = tempfile::tempdir().unwrap();
        let save = |name: &str, size: usize, data: &[u8]| {
            let mut child = Command::new("/bin/sh")
                .args(["-c", &save_command(size, name)])
                .env("HOME", dir.path())
                .stdin(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            child.stdin.take().unwrap().write_all(data).unwrap();
            child.wait().unwrap().success()
        };
        let dest = dir.path().join("wg-client.conf");
        assert!(!save("wg-client.conf", 5, b"abcd"));
        assert!(!dest.exists());
        assert!(save("wg-client.conf", 5, b"abcd\n"));
        assert_eq!(
            fs::metadata(&dest).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(!save("wg-client.conf", 4, b"new\n"));
        assert_eq!(fs::read(&dest).unwrap(), b"abcd\n");
        symlink(&dest, dir.path().join("link.conf")).unwrap();
        assert!(!save("link.conf", 4, b"new\n"));
        fs::create_dir(dir.path().join("dir.conf")).unwrap();
        assert!(!save("dir.conf", 4, b"new\n"));
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 3);
    }
}
