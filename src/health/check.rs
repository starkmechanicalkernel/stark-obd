//! Check results and small helpers shared by the platform checks.

use serde::Serialize;
use std::io::Read;
use std::process::{Command, Stdio};
use std::time::Duration;
use wait_timeout::ChildExt;

#[derive(Serialize, Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Ok,
    Info,
    Skip,
    Warn,
    Fail,
}

impl Status {
    pub fn symbol(self) -> &'static str {
        match self {
            Status::Ok => "✓",
            Status::Info => "i",
            Status::Skip => "–",
            Status::Warn => "!",
            Status::Fail => "✗",
        }
    }
}

#[derive(Serialize, Debug, Clone)]
pub struct Finding {
    /// Short stable id, e.g. `disk.free`.
    pub id: &'static str,
    /// Group shown in the report: System, Security, Storage, Updates, Network, Accounts, Health.
    pub area: &'static str,
    pub title: &'static str,
    pub status: Status,
    /// What was found, in plain words.
    pub detail: String,
    /// What to do about it (empty when nothing needs doing).
    #[serde(skip_serializing_if = "String::is_empty")]
    pub fix: String,
}

impl Finding {
    pub fn new(id: &'static str, area: &'static str, title: &'static str, status: Status, detail: impl Into<String>) -> Self {
        Finding { id, area, title, status, detail: detail.into(), fix: String::new() }
    }
    pub fn fix(mut self, fix: impl Into<String>) -> Self {
        self.fix = fix.into();
        self
    }
}

/// Output of a command run with a time limit.
pub struct Out {
    pub ok: bool,
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

/// Runs a command, giving up after `secs` seconds. Never panics; a missing program gives `ok = false`.
pub fn run(program: &str, args: &[&str], secs: u64) -> Out {
    let child = Command::new(program).args(args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).env("LC_ALL", "C").spawn();
    let mut child = match child {
        Ok(c) => c,
        Err(e) => return Out { ok: false, code: None, stdout: String::new(), stderr: e.to_string() },
    };
    // Read output on threads so a chatty program cannot fill the pipe and block.
    let mut so = child.stdout.take().expect("stdout");
    let mut se = child.stderr.take().expect("stderr");
    let t1 = std::thread::spawn(move || { let mut s = String::new(); let _ = so.read_to_string(&mut s); s });
    let t2 = std::thread::spawn(move || { let mut s = String::new(); let _ = se.read_to_string(&mut s); s });
    match child.wait_timeout(Duration::from_secs(secs)) {
        Ok(Some(status)) => Out { ok: status.success(), code: status.code(), stdout: t1.join().unwrap_or_default(), stderr: t2.join().unwrap_or_default() },
        _ => {
            let _ = child.kill();
            let _ = child.wait();
            Out { ok: false, code: None, stdout: t1.join().unwrap_or_default(), stderr: format!("timed out after {secs}s") }
        }
    }
}

#[allow(dead_code)] // used by the Linux checks
pub fn exists(program: &str) -> bool {
    if program.contains('/') {
        return std::path::Path::new(program).exists();
    }
    std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).any(|d| d.join(program).is_file()))
        .unwrap_or(false)
}

/// Free and total bytes of the filesystem holding `path`, from `df -k`.
pub fn disk_usage(path: &str) -> Option<(u64, u64)> {
    let out = run("df", &["-k", path], 10);
    parse_df(&out.stdout)
}

pub fn parse_df(text: &str) -> Option<(u64, u64)> {
    // Filesystem 1024-blocks Used Available Capacity ...   (the device name may wrap onto its own line)
    let joined: Vec<&str> = text.lines().skip(1).flat_map(|l| l.split_whitespace()).collect();
    let nums: Vec<u64> = joined.iter().filter_map(|w| w.parse::<u64>().ok()).collect();
    if nums.len() >= 3 {
        let (total, avail) = (nums[0] * 1024, nums[2] * 1024);
        return Some((avail, total));
    }
    None
}

pub fn human_bytes(b: u64) -> String {
    let gb = b as f64 / 1_073_741_824.0;
    if gb >= 100.0 { format!("{gb:.0} GB") } else if gb >= 1.0 { format!("{gb:.1} GB") } else { format!("{:.0} MB", b as f64 / 1_048_576.0) }
}

pub fn human_duration(secs: u64) -> String {
    let d = secs / 86400;
    let h = (secs % 86400) / 3600;
    let m = (secs % 3600) / 60;
    if d > 0 { format!("{d} day{} {h} h", if d == 1 { "" } else { "s" }) } else if h > 0 { format!("{h} h {m} min") } else { format!("{m} min") }
}

/// Disk space finding, shared by both platforms.
pub fn disk_finding(path: &str) -> Finding {
    match disk_usage(path) {
        Some((free, total)) if total > 0 => {
            let pct = free as f64 * 100.0 / total as f64;
            let detail = format!("{} free of {} ({pct:.0}%)", human_bytes(free), human_bytes(total));
            let f = Finding::new("disk.free", "Storage", "Free disk space", if pct < 5.0 { Status::Fail } else if pct < 15.0 { Status::Warn } else { Status::Ok }, detail);
            if pct < 15.0 { f.fix("Delete or move large files, empty the bin, and clear old downloads. Below 5% the system slows down and updates fail.") } else { f }
        }
        _ => Finding::new("disk.free", "Storage", "Free disk space", Status::Skip, "Could not read disk usage."),
    }
}

/// Can we reach the internet and resolve names? Uses a plain TCP connect, nothing is sent.
pub fn network_findings() -> Vec<Finding> {
    use std::net::{TcpStream, ToSocketAddrs};
    let mut out = Vec::new();
    let ip_ok = TcpStream::connect_timeout(&"1.1.1.1:443".parse().expect("addr"), Duration::from_secs(4)).is_ok()
        || TcpStream::connect_timeout(&"8.8.8.8:443".parse().expect("addr"), Duration::from_secs(4)).is_ok();
    out.push(if ip_ok {
        Finding::new("net.internet", "Network", "Internet connection", Status::Ok, "Reaches the internet.")
    } else {
        Finding::new("net.internet", "Network", "Internet connection", Status::Fail, "Cannot reach the internet.")
            .fix("Check Wi-Fi or the network cable, then the router. If other devices work, restart this one's network.")
    });
    let dns_ok = ("example.com", 443).to_socket_addrs().map(|mut a| a.next().is_some()).unwrap_or(false);
    out.push(match (dns_ok, ip_ok) {
        (true, _) => Finding::new("net.dns", "Network", "Name lookup (DNS)", Status::Ok, "Website names resolve."),
        (false, true) => Finding::new("net.dns", "Network", "Name lookup (DNS)", Status::Fail, "The internet works but website names do not resolve.")
            .fix("The DNS server is not answering. Restart the router, or set DNS to 1.1.1.1 and 8.8.8.8 in network settings."),
        (false, false) => Finding::new("net.dns", "Network", "Name lookup (DNS)", Status::Skip, "Skipped: no internet connection."),
    });
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn df_parsing() {
        let mac = "Filesystem     1024-blocks      Used Available Capacity iused ifree %iused  Mounted on\n/dev/disk3s1s1   482797652  10935636 186468800     6%  425798 1864688000    0%   /\n";
        assert_eq!(parse_df(mac), Some((186468800 * 1024, 482797652 * 1024)));
        let wrapped = "Filesystem 1K-blocks Used Available Use% Mounted on\n/dev/mapper/very-long-volume-name\n 61255492 15000000 43000000 26% /\n";
        assert_eq!(parse_df(wrapped), Some((43000000 * 1024, 61255492 * 1024)));
    }

    #[test]
    fn formatting() {
        assert_eq!(human_bytes(186468800 * 1024), "178 GB");
        assert_eq!(human_duration(9 * 86400 + 3 * 3600), "9 days 3 h");
        assert_eq!(human_duration(125 * 60), "2 h 5 min");
    }

    #[test]
    fn run_missing_and_timeout() {
        assert!(!run("definitely-not-a-program-xyz", &[], 2).ok);
        let t = run("sleep", &["5"], 1);
        assert!(!t.ok && t.stderr.contains("timed out"));
    }
}
