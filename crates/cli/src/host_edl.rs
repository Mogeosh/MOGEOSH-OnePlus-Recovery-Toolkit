//! Passive OS inventory only; never opens a device or determines service authorization.

use serde::Serialize;

#[derive(Serialize)]
pub(crate) struct EdlSummary {
    pub(crate) status: &'static str,
    pub(crate) device_count: u32,
    /// Number of matching USB device nodes reporting no OS PnP problem.
    pub(crate) ready_count: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) error: Option<&'static str>,
}

pub(crate) fn edl_summary() -> EdlSummary {
    #[cfg(windows)]
    {
        let output = windows::query();
        summarize(output.as_deref().map_err(|&code| code))
    }
    #[cfg(not(windows))]
    {
        EdlSummary {
            status: "unsupported",
            device_count: 0,
            ready_count: 0,
            error: None,
        }
    }
}

#[cfg(any(windows, test))]
fn summarize(output: Result<&[u8], &'static str>) -> EdlSummary {
    match output.and_then(|bytes| parse_counts(bytes).ok_or("invalid_output")) {
        Ok((device_count, ready_count)) => EdlSummary {
            status: "available",
            device_count,
            ready_count,
            error: None,
        },
        Err(code) => EdlSummary {
            status: "error",
            device_count: 0,
            ready_count: 0,
            error: Some(code),
        },
    }
}

#[cfg(any(windows, test))]
const MAX_STDOUT: usize = 64;

#[cfg(any(windows, test))]
fn parse_counts(output: &[u8]) -> Option<(u32, u32)> {
    fn count(decimal: &str) -> Option<u32> {
        if decimal.is_empty()
            || (decimal.starts_with('0') && decimal.len() > 1)
            || !decimal.bytes().all(|byte| byte.is_ascii_digit())
        {
            return None;
        }
        decimal.parse().ok()
    }

    if output.len() > MAX_STDOUT {
        return None;
    }
    let line = std::str::from_utf8(output).ok()?.strip_suffix('\n')?;
    let line = line.strip_suffix('\r').unwrap_or(line);
    let (devices, ready) = line.strip_prefix("edl-v1 ")?.split_once(' ')?;
    let (devices, ready) = (count(devices)?, count(ready)?);
    (ready <= devices).then_some((devices, ready))
}

#[cfg(windows)]
mod windows {
    use super::MAX_STDOUT;
    use std::io::Read;
    use std::os::windows::process::CommandExt;
    use std::path::{Component, PathBuf, Prefix};
    use std::process::{Child, Command, Stdio};
    use std::sync::mpsc::{self, TryRecvError};
    use std::thread;
    use std::time::{Duration, Instant};

    const TIMEOUT: Duration = Duration::from_secs(4);
    const POLL_INTERVAL: Duration = Duration::from_millis(10);
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    // Win32_PnPEntity is local PnP metadata. Count base USB nodes only, not
    // their &MI_ interface children; repeated instance IDs are folded by the
    // case-insensitive PowerShell hashtable. Zero is CM_PROB_NONE (OS only).
    const PNP_QUERY: &str = r#"
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'
try {
    Import-Module -Name (Join-Path $PSHOME 'Modules\CimCmdlets\CimCmdlets.psd1')
    $devices = @{}
    CimCmdlets\Get-CimInstance -Namespace 'root/cimv2' -ClassName Win32_PnPEntity `
        -Filter 'Present = TRUE' -Property PNPDeviceID, HardwareID, ConfigManagerErrorCode |
        ForEach-Object {
            $id = $_.PNPDeviceID
            if ($id -match '^USB\\VID_05C6&PID_9008\\[^\\\r\n]+\z' -and
                ($_.HardwareID -match '^USB\\VID_05C6&PID_9008(?:&|\z)')) {
                $ok = $null -ne $_.ConfigManagerErrorCode -and $_.ConfigManagerErrorCode -eq 0
                if ($devices.ContainsKey($id)) { $ok = $ok -and $devices[$id] }
                $devices[$id] = $ok
            }
        }
    $ready = 0
    foreach ($ok in $devices.Values) { if ($ok) { ++$ready } }
    $culture = [Globalization.CultureInfo]::InvariantCulture
    [Console]::WriteLine('edl-v1 ' + $devices.Count.ToString($culture) + ' ' + $ready.ToString($culture))
    exit 0
} catch {
    exit 1
}
"#;

    pub(super) fn query() -> Result<Vec<u8>, &'static str> {
        let root = std::env::var_os("SystemRoot").ok_or("launch_failed")?;
        let root = PathBuf::from(root);
        // Resolve against the inherited Windows system root, not PATH or CWD.
        if !root.is_absolute()
            || !matches!(root.components().next(), Some(Component::Prefix(prefix))
                if matches!(prefix.kind(), Prefix::Disk(_)))
        {
            return Err("launch_failed");
        }
        let deadline = Instant::now() + TIMEOUT;
        let mut child = Command::new(root.join(r"System32\WindowsPowerShell\v1.0\powershell.exe"))
            .args([
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                PNP_QUERY,
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| "launch_failed")?;
        let result = collect(&mut child, deadline);
        if result.is_err() {
            // No blocking wait or reader join on the caller's deadline.
            let _ = child.kill();
        }
        result
    }

    fn collect(child: &mut Child, deadline: Instant) -> Result<Vec<u8>, &'static str> {
        let stdout = child.stdout.take().ok_or("read_failed")?;
        let (send, receive) = mpsc::sync_channel(1);
        // Drain concurrently to avoid a pipe deadlock. Retain at most one
        // byte beyond the limit so oversized output cannot look valid.
        thread::Builder::new()
            .spawn(move || {
                let mut bytes = Vec::with_capacity(MAX_STDOUT + 1);
                let result = stdout
                    .take((MAX_STDOUT + 1) as u64)
                    .read_to_end(&mut bytes)
                    .map(|_| bytes)
                    .map_err(|_| "read_failed");
                let _ = send.send(result);
            })
            .map_err(|_| "read_failed")?;

        let mut output = None;
        let mut exited = false;
        loop {
            if Instant::now() >= deadline {
                return Err("timeout");
            }
            if !exited {
                if let Some(status) = child.try_wait().map_err(|_| "query_failed")? {
                    if !status.success() {
                        return Err("query_failed");
                    }
                    exited = true;
                }
            }
            if output.is_none() {
                match receive.try_recv() {
                    Ok(result) => {
                        let bytes = result?;
                        if bytes.len() > MAX_STDOUT {
                            return Err("invalid_output");
                        }
                        output = Some(bytes);
                    }
                    Err(TryRecvError::Empty) => {}
                    Err(TryRecvError::Disconnected) => return Err("read_failed"),
                }
            }
            if exited {
                if let Some(bytes) = output {
                    return Ok(bytes);
                }
            }
            thread::sleep(POLL_INTERVAL.min(deadline.saturating_duration_since(Instant::now())));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn serializes_zero_matches_as_available() {
        let summary = summarize(Ok(b"edl-v1 0 0\r\n"));
        assert_eq!(
            serde_json::to_value(summary).unwrap(),
            json!({"status": "available", "device_count": 0, "ready_count": 0})
        );
    }

    #[test]
    fn failures_serialize_only_classification_and_zero_counts() {
        for (result, code) in [
            (
                Ok(b"unexpected private output\n".as_slice()),
                "invalid_output",
            ),
            (Err("launch_failed"), "launch_failed"),
            (Err("query_failed"), "query_failed"),
            (Err("read_failed"), "read_failed"),
            (Err("timeout"), "timeout"),
        ] {
            assert_eq!(
                serde_json::to_value(summarize(result)).unwrap(),
                json!({"status": "error", "device_count": 0, "ready_count": 0, "error": code})
            );
        }
    }

    #[cfg(not(windows))]
    #[test]
    fn non_windows_is_unsupported() {
        assert_eq!(
            serde_json::to_value(edl_summary()).unwrap(),
            json!({"status": "unsupported", "device_count": 0, "ready_count": 0})
        );
    }

    #[test]
    fn accepts_complete_counts_only_record() {
        assert_eq!(parse_counts(b"edl-v1 3 2\r\n"), Some((3, 2)));
        assert_eq!(parse_counts(b"edl-v1 0 0\n"), Some((0, 0)));
        assert_eq!(
            parse_counts(b"edl-v1 4294967295 4294967295\r\n"),
            Some((u32::MAX, u32::MAX))
        );
    }

    #[test]
    fn rejects_missing_invalid_or_inconsistent_counts() {
        for invalid in [
            b"".as_slice(),
            b"edl-v1 1 0",
            b"edl-v1 1 2\n",
            b"edl-v1 +1 0\n",
            b"edl-v1 01 0\n",
            b"edl-v1 4294967296 0\n",
            b"edl-v1 1 0 \n",
            b"edl-v1 1 0\n\n",
            b"edl-v1 1 0\nextra",
            b"other 1 0\n",
            b"edl-v1 \xff 0\n",
        ] {
            assert_eq!(parse_counts(invalid), None, "{invalid:?}");
        }
        assert_eq!(parse_counts(&[b'0'; 65]), None);
    }
}
