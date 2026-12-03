//! Bounded execution of non-daemonizing WireGuard helper processes.
//!
//! Pipes are drained concurrently so full output buffers cannot deadlock the
//! caller. Every command owns a process group; timeout or exit terminates any
//! remaining descendants before joining readers. Key-bearing output is held in
//! zeroizing buffers and stderr is discarded without including it in errors.

use anyhow::{ensure, Context, Result};
use std::{
    io::{self, Read, Write},
    os::unix::process::CommandExt,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

/// Maximum captured configuration/output size; oversized responses fail closed.
const MAX_OUTPUT: usize = 4 * 1024 * 1024;
/// A helper may not hold a client transaction indefinitely.
const COMMAND_TIMEOUT: Duration = Duration::from_secs(10);

/// Run a helper with optional stdin and a ten-second deadline.
///
/// Returns trimmed UTF-8 stdout. Exit failures, timeouts, excessive output and
/// pipe errors are reported without exposing stdout/stderr or input key data.
pub(super) fn command(
    program: &str,
    args: &[&str],
    input: Option<&str>,
) -> Result<Zeroizing<String>> {
    run(program, args, input, COMMAND_TIMEOUT)
}

/// Capture stdout up to the configured bound without retaining unzeroized copies.
fn capture(mut stream: impl Read) -> Result<Zeroizing<Vec<u8>>> {
    let mut output = Zeroizing::new(Vec::new());
    let mut chunk = Zeroizing::new([0_u8; 8192]);
    loop {
        let count = match stream.read(chunk.as_mut()) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            result => result?,
        };
        if count == 0 {
            return Ok(output);
        }
        ensure!(
            output.len() + count <= MAX_OUTPUT,
            "Helper output exceeds the size limit"
        );
        output.extend_from_slice(&chunk[..count]);
    }
}

/// Drain stderr concurrently without storing it in diagnostics or logs.
fn discard(mut stream: impl Read) -> io::Result<()> {
    let mut chunk = Zeroizing::new([0_u8; 8192]);
    loop {
        match stream.read(chunk.as_mut()) {
            Ok(0) => return Ok(()),
            Ok(_) => (),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
}

/// Observe exit without reaping, keeping the leader PID reserved until cleanup.
/// This prevents a PID/group reuse race between exit detection and group kill.
fn exited(pid: u32) -> io::Result<bool> {
    let mut info = std::mem::MaybeUninit::<libc::siginfo_t>::zeroed();
    // SAFETY: the writable siginfo buffer is correctly sized/aligned and the
    // child is owned by this caller. WNOWAIT reserves its PID until Child::wait.
    let result = unsafe {
        libc::waitid(
            libc::P_PID,
            pid,
            info.as_mut_ptr(),
            libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
        )
    };
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the buffer was zero-initialized and waitid succeeded; si_pid is
    // zero when no exit is available, otherwise it identifies this child.
    Ok(unsafe { info.assume_init().si_pid() } != 0)
}

/// Execute and reap a single owned process group, including on timeout.
fn run(
    program: &str,
    args: &[&str],
    input: Option<&str>,
    timeout: Duration,
) -> Result<Zeroizing<String>> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .spawn()
        .with_context(|| format!("Cannot execute {program}"))?;
    let group = child.id() as i32;
    let stdout = child.stdout.take().context("Missing helper stdout")?;
    let stderr = child.stderr.take().context("Missing helper stderr")?;
    let stdin = child.stdin.take();
    thread::scope(|scope| -> Result<Zeroizing<String>> {
        let output = scope.spawn(move || capture(stdout));
        let errors = scope.spawn(move || discard(stderr));
        // Writing stdin must also be concurrent: a helper that never reads it
        // must still reach the deadline rather than blocking before the wait.
        let writer = scope.spawn(move || -> io::Result<()> {
            if let (Some(mut stream), Some(data)) = (stdin, input) {
                stream.write_all(data.as_bytes())?;
            }
            Ok(())
        });
        let started = Instant::now();
        let completion = loop {
            match exited(child.id()) {
                Ok(true) => break Ok(()),
                Ok(false) if started.elapsed() < timeout => {
                    thread::sleep(Duration::from_millis(20))
                }
                Ok(false) => {
                    break Err(anyhow::anyhow!(
                        "{program} exceeded its {:.1}s deadline",
                        timeout.as_secs_f64()
                    ))
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => break Err(error.into()),
            }
        };
        // SAFETY: process_group(0) created a new group owned by this child.
        // The negative PID addresses only that group, never the manager's group.
        // Also clean up descendants after a parent exits with inherited pipes.
        unsafe {
            libc::kill(-group, libc::SIGKILL);
        }
        let reaped = child.wait();
        let captured = output
            .join()
            .map_err(|_| anyhow::anyhow!("Helper stdout reader failed"));
        let drained = errors
            .join()
            .map_err(|_| anyhow::anyhow!("Helper stderr reader failed"));
        let written = writer
            .join()
            .map_err(|_| anyhow::anyhow!("Helper input writer failed"));
        completion?;
        let status = reaped?;
        ensure!(status.success(), "{program} failed ({status})");
        let bytes = captured??;
        drained??;
        written??;
        Ok(Zeroizing::new(
            std::str::from_utf8(&bytes)?.trim_end().to_owned(),
        ))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn captures_large_output_without_pipe_deadlock() {
        let output = run(
            "/bin/sh",
            &["-c", "head -c 131072 /dev/zero | tr '\\000' x"],
            None,
            Duration::from_secs(3),
        )
        .unwrap();
        assert_eq!(output.len(), 131072);
    }

    #[test]
    fn timeout_reaps_descendants_holding_pipes() {
        let started = Instant::now();
        let error = run(
            "/bin/sh",
            &["-c", "sleep 30 & wait"],
            None,
            Duration::from_millis(100),
        )
        .unwrap_err();
        assert!(error.to_string().contains("deadline"));
        assert!(started.elapsed() < Duration::from_secs(3));
    }

    #[test]
    fn deadline_includes_blocked_stdin() {
        let input = "x".repeat(262144);
        let error = run(
            "/bin/sh",
            &["-c", "sleep 30"],
            Some(&input),
            Duration::from_millis(100),
        )
        .unwrap_err();
        assert!(error.to_string().contains("deadline"));
    }

    #[test]
    fn failure_diagnostics_do_not_leak_output() {
        let error = run(
            "/bin/sh",
            &[
                "-c",
                "printf sensitive-fixture; printf sensitive-fixture >&2; exit 1",
            ],
            None,
            Duration::from_secs(1),
        )
        .unwrap_err();
        assert!(!format!("{error:#}").contains("sensitive-fixture"));
    }
}
