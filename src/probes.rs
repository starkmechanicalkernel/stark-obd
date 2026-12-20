//! Slow, read-only probes: settings, startup items, "fault codes" (crashes and system errors)
//! and hardware. Each OS uses its own built-in tools; nothing is changed.

use serde::Serialize;
use std::io::Read;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[derive(Serialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Ok,
    Info,
    Warn,
}

#[derive(Serialize, Clone, Debug)]
pub struct Item {
    pub group: String,
    pub key: String,
    pub value: String,
    pub level: Level,
}

pub fn item(group: &str, key: &str, value: impl Into<String>, level: Level) -> Item {
    Item { group: group.into(), key: key.into(), value: value.into(), level }
}

/// Runs a program with a time limit; returns stdout (empty on failure).
pub fn run(program: &str, args: &[&str], secs: u64) -> String {
    let child = Command::new(program).args(args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).env("LC_ALL", "C").spawn();
    let Ok(mut child) = child else { return String::new() };
    let mut so = child.stdout.take().expect("stdout");
    let reader = std::thread::spawn(move || { let mut s = String::new(); let _ = so.read_to_string(&mut s); s });
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if start.elapsed() < Duration::from_secs(secs) => std::thread::sleep(Duration::from_millis(20)),
            _ => { let _ = child.kill(); let _ = child.wait(); break; }
        }
    }
    reader.join().unwrap_or_default()
}

#[allow(dead_code)]
fn on_off(b: bool) -> (&'static str, Level) {
    if b { ("on", Level::Ok) } else { ("off", Level::Warn) }
}

/// What a macOS diagnostic report file is about: (kind, program, date). Analytics files return None.
pub fn classify_report(name: &str) -> Option<(&'static str, String, String)> {
    let n = name.rsplit('/').next().unwrap_or(name);
    if n.starts_with('.') || n.starts_with("SFA-") || n.starts_with("proactive_event_tracker") || n.starts_with("Analytics") || n.contains("xp_amp") {
        return None;
    }
    let b = n.as_bytes();
    let is_date = |i: usize| i + 10 <= b.len() && b[i..i + 4].iter().all(u8::is_ascii_digit) && b[i + 4] == b'-' && b[i + 5..i + 7].iter().all(u8::is_ascii_digit) && b[i + 7] == b'-' && b[i + 8..i + 10].iter().all(u8::is_ascii_digit);
    let pos = (1..b.len()).find(|&i| (b[i - 1] == b'_' || b[i - 1] == b'-') && is_date(i))?;
    let app = n[..pos - 1].to_string();
    let date = n[pos..pos + 10].to_string();
    let lower = n.to_lowercase();
    let kind = if app.starts_with("panic") || app.starts_with("Kernel") || lower.ends_with(".panic") {
        "Kernel panics (the whole computer restarted)"
    } else if app == "JetsamEvent" {
        "Out of memory (macOS closed apps to free memory)"
    } else if lower.contains("resource") || app == "disk writes" || lower.ends_with(".diag") {
        "Resource warnings (heavy CPU or disk use)"
    } else if lower.ends_with(".hang") || lower.ends_with(".spin") {
        "Hangs (app stopped responding)"
    } else {
        "Crashes"
    };
    Some((kind, app, date))
}

/// Reports grouped by (kind, program): (kind, program, count, newest date), newest first.
pub fn group_reports(names: &[String]) -> Vec<(&'static str, String, usize, String)> {
    let mut map: std::collections::BTreeMap<(&'static str, String), (usize, String)> = Default::default();
    for n in names {
        if let Some((kind, app, date)) = classify_report(n) {
            let e = map.entry((kind, app)).or_insert((0, String::new()));
            e.0 += 1;
            if date > e.1 { e.1 = date; }
        }
    }
    let mut v: Vec<_> = map.into_iter().map(|((k, a), (c, d))| (k, a, c, d)).collect();
    v.sort_by(|a, b| a.0.cmp(b.0).then(b.3.cmp(&a.3)).then(b.2.cmp(&a.2)));
    v
}

// ───────────────────────────── macOS ─────────────────────────────
#[cfg(target_os = "macos")]
mod os {
    use super::*;

    fn defaults(domain: &str, key: &str) -> Option<String> {
        let v = run("defaults", &["read", domain, key], 5);
        let v = v.trim();
        (!v.is_empty()).then(|| v.to_string())
    }

    pub fn settings() -> Vec<Item> {
        let mut v = Vec::new();
        let g = "Security";
        let fv = run("fdesetup", &["status"], 10);
        v.push(item(g, "Disk encryption (FileVault)", fv.lines().next().unwrap_or("unknown").trim_end_matches('.'), if fv.contains("is On") { Level::Ok } else { Level::Warn }));
        let fw = run("/usr/libexec/ApplicationFirewall/socketfilterfw", &["--getglobalstate"], 10);
        v.push(item(g, "Firewall", if fw.contains("enabled") { "on" } else { "off" }, if fw.contains("enabled") { Level::Ok } else { Level::Warn }));
        let st = run("/usr/libexec/ApplicationFirewall/socketfilterfw", &["--getstealthmode"], 10);
        v.push(item(g, "Stealth mode (ignore pings)", if st.contains("enabled") || st.contains(" on") { "on" } else { "off" }, Level::Info));
        let gk = run("spctl", &["--status"], 10);
        v.push(item(g, "Gatekeeper (app checks)", if gk.contains("enabled") { "on" } else { "off" }, if gk.contains("enabled") { Level::Ok } else { Level::Warn }));
        let sip = run("csrutil", &["status"], 10);
        v.push(item(g, "System Integrity Protection", if sip.contains("enabled") { "on" } else { "off" }, if sip.contains("enabled") { Level::Ok } else { Level::Warn }));
        let mdm = run("profiles", &["status", "-type", "enrollment"], 10);
        let managed = mdm.lines().find(|l| l.contains("MDM enrollment")).map(|l| l.split(':').nth(1).unwrap_or("").trim().to_string()).unwrap_or_else(|| "unknown".into());
        v.push(item(g, "Managed by MDM", managed, Level::Info));
        if let Some(server) = mdm.lines().find(|l| l.contains("MDM server")).and_then(|l| l.split_once(':')).map(|x| x.1.trim().to_string()) {
            v.push(item(g, "MDM server", server, Level::Info));
        }

        let g = "Updates";
        let su = "/Library/Preferences/com.apple.SoftwareUpdate";
        for (k, label) in [("AutomaticCheckEnabled", "Check for updates automatically"), ("AutomaticDownload", "Download updates automatically"), ("CriticalUpdateInstall", "Install security responses automatically"), ("AutomaticallyInstallMacOSUpdates", "Install macOS updates automatically")] {
            let val = defaults(su, k).map(|x| if x == "1" { "on" } else { "off" }.to_string()).unwrap_or_else(|| "default".into());
            v.push(item(g, label, val.clone(), if val == "off" { Level::Warn } else { Level::Info }));
        }

        let g = "Power";
        let pm = run("pmset", &["-g"], 10);
        for (k, label, unit) in [("sleep", "Computer sleeps after", " min"), ("displaysleep", "Display sleeps after", " min"), ("disksleep", "Disks sleep after", " min"), ("powernap", "Power Nap", ""), ("lowpowermode", "Low Power Mode", ""), ("hibernatemode", "Hibernate mode", ""), ("womp", "Wake for network access", "")] {
            if let Some(val) = pm.lines().find_map(|l| { let mut p = l.split_whitespace(); (p.next() == Some(k)).then(|| p.next().map(String::from)).flatten() }) {
                let shown = match (unit, val.as_str()) { ("", "1") => "on".into(), ("", "0") => "off".into(), (u, "0") if !u.is_empty() => "never".into(), (u, x) => format!("{x}{u}") };
                v.push(item(g, label, shown, Level::Info));
            }
        }
        let batt = run("pmset", &["-g", "batt"], 5);
        if let Some(src) = batt.lines().next().and_then(|l| l.split('\'').nth(1)) {
            v.push(item(g, "Power source", src, Level::Info));
        }

        let g = "Backup";
        let tm = run("tmutil", &["destinationinfo"], 10);
        v.push(item(g, "Time Machine", if tm.contains("No destinations") || tm.trim().is_empty() { "not set up".to_string() } else { tm.lines().find(|l| l.trim_start().starts_with("Name")).and_then(|l| l.split(':').nth(1)).map(|s| format!("to {}", s.trim())).unwrap_or_else(|| "set up".into()) }, if tm.contains("No destinations") { Level::Warn } else { Level::Ok }));

        let g = "Finder & look";
        for (dom, k, label) in [("com.apple.finder", "AppleShowAllFiles", "Show hidden files"), ("NSGlobalDomain", "AppleShowAllExtensions", "Show all file extensions"), ("NSGlobalDomain", "AppleInterfaceStyle", "Appearance")] {
            let val = defaults(dom, k).map(|x| match x.as_str() { "1" | "true" | "YES" => "on".to_string(), "0" | "false" | "NO" => "off".to_string(), other => other.to_string() }).unwrap_or_else(|| if k == "AppleInterfaceStyle" { "Light".into() } else { "off".into() });
            v.push(item(g, label, val, Level::Info));
        }

        v.extend(listening_ports(&run("netstat", &["-anv", "-p", "tcp"], 10)));
        v
    }

    pub fn listening_ports(netstat: &str) -> Vec<Item> {
        let mut ports: Vec<String> = netstat
            .lines()
            .filter(|l| l.contains("LISTEN"))
            .filter_map(|l| l.split_whitespace().nth(3))
            .filter_map(|a| a.rsplit('.').next().map(String::from))
            .collect();
        ports.sort_by_key(|p| p.parse::<u32>().unwrap_or(0));
        ports.dedup();
        vec![item("Network", "Listening TCP ports", if ports.is_empty() { "none".into() } else { ports.join(", ") }, Level::Info)]
    }

    pub fn startup() -> Vec<Item> {
        let mut v = Vec::new();
        let home = std::env::var("HOME").unwrap_or_default();
        for (dir, label) in [(format!("{home}/Library/LaunchAgents"), "Your login agents"), ("/Library/LaunchAgents".to_string(), "Login agents (all users)"), ("/Library/LaunchDaemons".to_string(), "Background daemons (system)")] {
            let mut names: Vec<String> = std::fs::read_dir(&dir).into_iter().flatten().flatten().map(|e| e.file_name().to_string_lossy().trim_end_matches(".plist").to_string()).filter(|n| !n.starts_with('.')).collect();
            names.sort();
            if names.is_empty() {
                v.push(item(label, "(none)", "", Level::Info));
            }
            for n in names {
                let vendor = n.split('.').take(2).collect::<Vec<_>>().join(".");
                v.push(item(label, &n, vendor, Level::Info));
            }
        }
        v
    }

    pub fn codes() -> Vec<Item> {
        let home = std::env::var("HOME").unwrap_or_default();
        let mut names = Vec::new();
        for dir in [format!("{home}/Library/Logs/DiagnosticReports"), "/Library/Logs/DiagnosticReports".into(), format!("{home}/Library/Logs/DiagnosticReports/Retired")] {
            names.extend(std::fs::read_dir(&dir).into_iter().flatten().flatten().map(|e| e.file_name().to_string_lossy().to_string()).filter(|n| n.ends_with(".ips") || n.ends_with(".crash") || n.ends_with(".panic") || n.ends_with(".diag") || n.ends_with(".spin") || n.ends_with(".hang")));
        }
        let mut v = Vec::new();
        for (kind, app, n, date) in group_reports(&names) {
            let level = if kind.starts_with("Kernel") || kind.starts_with("Out of memory") || n >= 3 { Level::Warn } else { Level::Info };
            v.push(item(kind, &app, format!("{n}× · last {date}"), level));
        }
        if v.is_empty() {
            v.push(item("Crash reports", "None", "No crash, hang or panic reports on this Mac.", Level::Ok));
        }
        v
    }

    pub fn hardware_extra() -> Vec<Item> {
        let mut v = Vec::new();
        let model = run("sysctl", &["-n", "hw.model"], 5);
        v.push(item("Computer", "Model", model.trim(), Level::Info));
        let gpu = run("system_profiler", &["SPDisplaysDataType"], 20);
        for l in gpu.lines().filter(|l| l.trim_start().starts_with("Chipset Model:")) {
            v.push(item("Computer", "Graphics", l.split(':').nth(1).unwrap_or("").trim(), Level::Info));
        }
        v
    }
}

// ───────────────────────────── Linux ─────────────────────────────
#[cfg(target_os = "linux")]
mod os {
    use super::*;

    fn read(p: &str) -> String {
        std::fs::read_to_string(p).unwrap_or_default().trim().to_string()
    }
    fn has(p: &str) -> bool {
        std::env::var_os("PATH").map(|path| std::env::split_paths(&path).any(|d| d.join(p).is_file())).unwrap_or(false)
    }

    pub fn settings() -> Vec<Item> {
        let mut v = Vec::new();
        let g = "Security";
        if has("ufw") {
            let s = run("ufw", &["status"], 10);
            v.push(item(g, "Firewall (ufw)", if s.contains("active") && !s.contains("inactive") { "on" } else if s.is_empty() { "needs sudo to read" } else { "off" }, if s.contains("inactive") { Level::Warn } else { Level::Info }));
        }
        if has("firewall-cmd") {
            let s = run("firewall-cmd", &["--state"], 10);
            v.push(item(g, "Firewall (firewalld)", s.trim(), if s.trim() == "running" { Level::Ok } else { Level::Warn }));
        }
        if has("getenforce") {
            v.push(item(g, "SELinux", run("getenforce", &[], 5).trim(), Level::Info));
        }
        let aa = read("/sys/module/apparmor/parameters/enabled");
        if !aa.is_empty() {
            v.push(item(g, "AppArmor", if aa == "Y" { "on" } else { "off" }, Level::Info));
        }
        let ssh = read("/etc/ssh/sshd_config");
        if !ssh.is_empty() {
            for key in ["PasswordAuthentication", "PermitRootLogin"] {
                let val = ssh.lines().map(str::trim).filter(|l| !l.starts_with('#')).find_map(|l| { let mut p = l.split_whitespace(); p.next().filter(|k| k.eq_ignore_ascii_case(key)).and(p.next()).map(String::from) }).unwrap_or_else(|| "default".into());
                v.push(item(g, &format!("SSH {key}"), val.clone(), if val == "yes" { Level::Warn } else { Level::Info }));
            }
        }
        let g = "Kernel";
        for (k, label) in [("kernel.randomize_va_space", "Address space randomisation"), ("vm.swappiness", "Swappiness"), ("net.ipv4.ip_forward", "IP forwarding (router mode)"), ("kernel.unprivileged_bpf_disabled", "Unprivileged BPF disabled")] {
            let val = read(&format!("/proc/sys/{}", k.replace('.', "/")));
            if !val.is_empty() {
                v.push(item(g, label, val, Level::Info));
            }
        }
        let g = "Power";
        let gov = read("/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor");
        if !gov.is_empty() {
            v.push(item(g, "CPU governor", gov, Level::Info));
        }
        let g = "System";
        if has("timedatectl") {
            v.push(item(g, "Clock synchronised", run("timedatectl", &["show", "-p", "NTPSynchronized", "--value"], 5).trim(), Level::Info));
            v.push(item(g, "Time zone", run("timedatectl", &["show", "-p", "Timezone", "--value"], 5).trim(), Level::Info));
        }
        if std::path::Path::new("/etc/apt/apt.conf.d/20auto-upgrades").exists() {
            v.push(item("Updates", "Automatic security updates", if read("/etc/apt/apt.conf.d/20auto-upgrades").contains("Unattended-Upgrade \"1\"") { "on" } else { "off" }, Level::Info));
        }
        let ss = run("ss", &["-tlnH"], 10);
        let mut ports: Vec<String> = ss.lines().filter_map(|l| l.split_whitespace().nth(3)).filter_map(|a| a.rsplit(':').next().map(String::from)).collect();
        ports.sort_by_key(|p| p.parse::<u32>().unwrap_or(0));
        ports.dedup();
        v.push(item("Network", "Listening TCP ports", if ports.is_empty() { "none".into() } else { ports.join(", ") }, Level::Info));
        v
    }

    pub fn startup() -> Vec<Item> {
        let mut v = Vec::new();
        for l in run("systemctl", &["list-unit-files", "--type=service", "--state=enabled", "--no-legend", "--no-pager"], 10).lines() {
            if let Some(u) = l.split_whitespace().next() {
                v.push(item("Services started at boot", u.trim_end_matches(".service"), "", Level::Info));
            }
        }
        let home = std::env::var("HOME").unwrap_or_default();
        for dir in [format!("{home}/.config/autostart"), "/etc/xdg/autostart".into()] {
            for e in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
                v.push(item("Desktop autostart", &e.file_name().to_string_lossy().trim_end_matches(".desktop").to_string(), dir.clone(), Level::Info));
            }
        }
        for l in run("crontab", &["-l"], 5).lines().filter(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#')) {
            v.push(item("Your scheduled jobs (cron)", l.trim(), "", Level::Info));
        }
        v
    }

    pub fn codes() -> Vec<Item> {
        let mut v = Vec::new();
        for l in run("systemctl", &["--failed", "--no-legend", "--plain", "--no-pager"], 10).lines() {
            if let Some(u) = l.split_whitespace().next() {
                v.push(item("Failed services", u, "failed", Level::Warn));
            }
        }
        let journal = run("journalctl", &["-p", "3", "-b", "--no-pager", "-o", "cat", "--output-fields=SYSLOG_IDENTIFIER", "-n", "500", "-o", "json"], 20);
        let mut by: std::collections::BTreeMap<String, (usize, String)> = Default::default();
        for l in journal.lines() {
            let j: serde_json::Value = serde_json::from_str(l).unwrap_or_default();
            let who = j["SYSLOG_IDENTIFIER"].as_str().or(j["_COMM"].as_str()).unwrap_or("kernel").to_string();
            let msg = j["MESSAGE"].as_str().unwrap_or("").chars().take(90).collect::<String>();
            let e = by.entry(who).or_insert((0, String::new()));
            e.0 += 1;
            e.1 = msg;
        }
        let mut list: Vec<_> = by.into_iter().collect();
        list.sort_by(|a, b| b.1 .0.cmp(&a.1 .0));
        for (who, (n, last)) in list.into_iter().take(40) {
            v.push(item("Errors since boot (journal)", &who, format!("{n}× · {last}"), if n >= 5 { Level::Warn } else { Level::Info }));
        }
        if has("coredumpctl") {
            for l in run("coredumpctl", &["list", "--no-pager", "--no-legend"], 10).lines().rev().take(15) {
                let parts: Vec<&str> = l.split_whitespace().collect();
                if let Some(exe) = parts.last() {
                    v.push(item("Program crashes (core dumps)", exe, parts.iter().take(3).cloned().collect::<Vec<_>>().join(" "), Level::Warn));
                }
            }
        }
        if v.is_empty() {
            v.push(item("Errors", "None", "No failed services or logged errors since boot (or no permission to read the journal).", Level::Ok));
        }
        v
    }

    pub fn hardware_extra() -> Vec<Item> {
        let mut v = Vec::new();
        let model = format!("{} {}", read("/sys/class/dmi/id/sys_vendor"), read("/sys/class/dmi/id/product_name"));
        if !model.trim().is_empty() {
            v.push(item("Computer", "Model", model.trim(), Level::Info));
        }
        for l in run("lspci", &[], 10).lines().filter(|l| l.contains("VGA") || l.contains("3D controller")) {
            v.push(item("Computer", "Graphics", l.splitn(2, ": ").nth(1).unwrap_or(l), Level::Info));
        }
        v
    }
}

// ───────────────────────────── Windows ─────────────────────────────
#[cfg(target_os = "windows")]
mod os {
    use super::*;

    fn ps(cmd: &str) -> String {
        run("powershell", &["-NoProfile", "-NonInteractive", "-Command", cmd], 25)
    }
    fn reg(key: &str, value: &str) -> Option<String> {
        let out = run("reg", &["query", key, "/v", value], 10);
        out.lines().find(|l| l.trim_start().starts_with(value)).and_then(|l| l.split_whitespace().last()).map(String::from)
    }

    pub fn settings() -> Vec<Item> {
        let mut v = Vec::new();
        let g = "Security";
        let fw = run("netsh", &["advfirewall", "show", "allprofiles", "state"], 10);
        let on = fw.matches("ON").count();
        v.push(item(g, "Firewall profiles on", format!("{on} of 3"), if on == 3 { Level::Ok } else { Level::Warn }));
        let def = ps("$s=Get-MpComputerStatus; \"$($s.AntivirusEnabled)|$($s.RealTimeProtectionEnabled)|$($s.AntivirusSignatureLastUpdated)\"");
        let parts: Vec<&str> = def.trim().split('|').collect();
        if parts.len() == 3 {
            v.push(item(g, "Microsoft Defender antivirus", if parts[0] == "True" { "on" } else { "off" }, if parts[0] == "True" { Level::Ok } else { Level::Warn }));
            v.push(item(g, "Real-time protection", if parts[1] == "True" { "on" } else { "off" }, if parts[1] == "True" { Level::Ok } else { Level::Warn }));
            v.push(item(g, "Virus definitions updated", parts[2], Level::Info));
        }
        let uac = reg(r"HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System", "EnableLUA");
        v.push(item(g, "User Account Control", if uac.as_deref() == Some("0x1") { "on" } else { "off" }, if uac.as_deref() == Some("0x1") { Level::Ok } else { Level::Warn }));
        let bl = ps("(Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction SilentlyContinue).ProtectionStatus");
        v.push(item(g, "BitLocker (system drive)", match bl.trim() { "On" => "on", "Off" => "off", _ => "needs admin to read" }, if bl.trim() == "Off" { Level::Warn } else { Level::Info }));
        let rdp = reg(r"HKLM\System\CurrentControlSet\Control\Terminal Server", "fDenyTSConnections");
        v.push(item(g, "Remote Desktop", if rdp.as_deref() == Some("0x0") { "allowed" } else { "off" }, Level::Info));
        let g = "Power";
        let plan = run("powercfg", &["/getactivescheme"], 10);
        v.push(item(g, "Power plan", plan.split('(').nth(1).map(|s| s.trim_end_matches([')', '\r', '\n']).to_string()).unwrap_or_else(|| plan.trim().to_string()), Level::Info));
        let g = "Updates";
        let wu = run("sc", &["query", "wuauserv"], 10);
        v.push(item(g, "Windows Update service", if wu.contains("RUNNING") { "running" } else { "stopped (starts when needed)" }, Level::Info));
        let net = run("netstat", &["-ano", "-p", "tcp"], 10);
        let mut ports: Vec<String> = net.lines().filter(|l| l.contains("LISTENING")).filter_map(|l| l.split_whitespace().nth(1)).filter_map(|a| a.rsplit(':').next().map(String::from)).collect();
        ports.sort_by_key(|p| p.parse::<u32>().unwrap_or(0));
        ports.dedup();
        v.push(item("Network", "Listening TCP ports", ports.join(", "), Level::Info));
        v
    }

    pub fn startup() -> Vec<Item> {
        let mut v = Vec::new();
        for (key, label) in [(r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", "Your startup programs"), (r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run", "Startup programs (all users)")] {
            for l in run("reg", &["query", key], 10).lines().filter(|l| l.contains("REG_")) {
                let mut p = l.trim().splitn(3, "    ");
                let name = p.next().unwrap_or("").trim().to_string();
                let cmd = p.nth(1).unwrap_or("").trim().to_string();
                v.push(item(label, &name, cmd, Level::Info));
            }
        }
        for dir in [std::env::var("APPDATA").map(|a| format!(r"{a}\Microsoft\Windows\Start Menu\Programs\Startup")), Ok(r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp".to_string())].into_iter().flatten() {
            for e in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
                let n = e.file_name().to_string_lossy().to_string();
                if !n.eq_ignore_ascii_case("desktop.ini") {
                    v.push(item("Startup folder", &n, dir.clone(), Level::Info));
                }
            }
        }
        v
    }

    pub fn codes() -> Vec<Item> {
        let mut v = Vec::new();
        for log in ["System", "Application"] {
            let out = run("wevtutil", &["qe", log, "/q:*[System[(Level=1 or Level=2)]]", "/c:200", "/rd:true", "/f:text"], 25);
            let mut by: std::collections::BTreeMap<String, (usize, String)> = Default::default();
            let (mut src, mut id, mut date) = (String::new(), String::new(), String::new());
            for l in out.lines().map(str::trim) {
                if let Some(x) = l.strip_prefix("Source:") { src = x.trim().into(); }
                if let Some(x) = l.strip_prefix("Date:") { date = x.trim().chars().take(10).collect(); }
                if let Some(x) = l.strip_prefix("Event ID:") {
                    id = x.trim().into();
                    let e = by.entry(format!("{src} #{id}")).or_insert((0, String::new()));
                    e.0 += 1;
                    if date > e.1 { e.1 = date.clone(); }
                }
            }
            let mut list: Vec<_> = by.into_iter().collect();
            list.sort_by(|a, b| b.1 .1.cmp(&a.1 .1).then(b.1 .0.cmp(&a.1 .0)));
            for (k, (n, d)) in list.into_iter().take(30) {
                v.push(item(&format!("{log} log errors"), &k, format!("{n}× · last {d}"), if n >= 5 { Level::Warn } else { Level::Info }));
            }
        }
        if v.is_empty() {
            v.push(item("Errors", "None", "No critical or error events found.", Level::Ok));
        }
        v
    }

    pub fn hardware_extra() -> Vec<Item> {
        let mut v = Vec::new();
        let m = ps("$c=Get-CimInstance Win32_ComputerSystem; \"$($c.Manufacturer) $($c.Model)\"");
        v.push(item("Computer", "Model", m.trim(), Level::Info));
        for g in ps("(Get-CimInstance Win32_VideoController).Name").lines().filter(|l| !l.trim().is_empty()) {
            v.push(item("Computer", "Graphics", g.trim(), Level::Info));
        }
        v
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
mod os {
    use super::*;
    pub fn settings() -> Vec<Item> { vec![item("System", "Settings", "not supported on this system", Level::Info)] }
    pub fn startup() -> Vec<Item> { vec![] }
    pub fn codes() -> Vec<Item> { vec![] }
    pub fn hardware_extra() -> Vec<Item> { vec![] }
}

pub use os::{codes, hardware_extra, settings, startup};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reports_grouped() {
        let names: Vec<String> = [
            "Safari_2026-12-20-021524_MacBook-Air.ips", "Safari-2026-12-18-101500.ips", "panic-full-2026-12-01-120000.panic",
            "JetsamEvent-2026-12-20-101010.ips", "spotlightknowledged_2026-12-18-185321_Mac.cpu_resource.diag", "disk writes_2026-12-18-175348_Mac.diag",
            "SFA-ckks.json_2026-12-18-175343_Mac", "proactive_event_tracker-x_2026-12-18-175346_Mac", ".contents", "Spotify.hang_2026-12-16-064151_Mac.ips",
        ].iter().map(|s| s.to_string()).collect();
        let g = group_reports(&names);
        let safari = g.iter().find(|x| x.1 == "Safari").unwrap();
        assert_eq!((safari.0, safari.2, safari.3.as_str()), ("Crashes", 2, "2026-12-20"));
        assert!(g.iter().any(|x| x.0.starts_with("Kernel")));
        assert!(g.iter().any(|x| x.0.starts_with("Out of memory")));
        assert!(g.iter().any(|x| x.1 == "spotlightknowledged" && x.0.starts_with("Resource")));
        assert!(!g.iter().any(|x| x.1.starts_with("SFA") || x.1.starts_with("proactive") || x.1.starts_with('.')), "analytics skipped");
    }

    #[test]
    fn run_is_safe() {
        assert_eq!(run("definitely-not-a-program-xyz", &[], 1), "");
    }
}
