//! macOS checks. Each uses built-in tools only and needs no admin rights
//! (a few give more detail when run with sudo).

use super::check::*;

pub fn checks(quick: bool) -> Vec<Box<dyn FnOnce() -> Vec<Finding> + Send>> {
    let mut v: Vec<Box<dyn FnOnce() -> Vec<Finding> + Send>> = vec![
        Box::new(|| vec![system()]),
        Box::new(|| vec![uptime()]),
        Box::new(|| vec![disk_finding("/")]),
        Box::new(|| vec![filevault()]),
        Box::new(|| vec![firewall()]),
        Box::new(|| vec![gatekeeper()]),
        Box::new(|| vec![sip()]),
        Box::new(|| vec![admins()]),
        Box::new(|| vec![autologin()]),
        Box::new(|| vec![mdm()]),
        Box::new(|| vec![backup()]),
        Box::new(|| battery()),
        Box::new(network_findings),
    ];
    if !quick {
        v.push(Box::new(|| vec![updates()]));
    }
    v
}

fn system() -> Finding {
    let o = run("sw_vers", &[], 5);
    let get = |k: &str| o.stdout.lines().find(|l| l.starts_with(k)).and_then(|l| l.split(':').nth(1)).map(|s| s.trim().to_string()).unwrap_or_default();
    let model = run("sysctl", &["-n", "hw.model"], 5).stdout.trim().to_string();
    let mem = run("sysctl", &["-n", "hw.memsize"], 5).stdout.trim().parse::<u64>().ok().map(human_bytes).unwrap_or_default();
    Finding::new("system.os", "System", "Computer", Status::Info, format!("macOS {} ({}) · {model} · {mem} memory", get("ProductVersion"), get("BuildVersion")))
}

pub fn parse_boottime(text: &str) -> Option<u64> {
    let start = text.find("sec = ")? + 6;
    text[start..].split(|c: char| !c.is_ascii_digit()).next()?.parse().ok()
}

fn uptime() -> Finding {
    let boot = parse_boottime(&run("sysctl", &["-n", "kern.boottime"], 5).stdout);
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    match boot {
        Some(b) if now > b => {
            let up = now - b;
            let f = Finding::new("system.uptime", "Health", "Time since restart", if up > 30 * 86400 { Status::Warn } else { Status::Ok }, human_duration(up));
            if up > 30 * 86400 { f.fix("Restart the Mac. Many updates and fixes only take effect after a restart.") } else { f }
        }
        _ => Finding::new("system.uptime", "Health", "Time since restart", Status::Skip, "Unknown."),
    }
}

fn filevault() -> Finding {
    let o = run("fdesetup", &["status"], 10);
    if o.stdout.contains("FileVault is On") {
        Finding::new("security.filevault", "Security", "Disk encryption (FileVault)", Status::Ok, "On. A lost or stolen Mac cannot be read.")
    } else if o.stdout.contains("Encryption in progress") {
        Finding::new("security.filevault", "Security", "Disk encryption (FileVault)", Status::Info, "Turning on (encryption in progress).")
    } else if o.stdout.contains("FileVault is Off") {
        Finding::new("security.filevault", "Security", "Disk encryption (FileVault)", Status::Fail, "Off. Anyone with this Mac can read its files.")
            .fix("System Settings → Privacy & Security → FileVault → Turn On. Keep the recovery key somewhere safe.")
    } else {
        Finding::new("security.filevault", "Security", "Disk encryption (FileVault)", Status::Skip, "Could not read the status.")
    }
}

fn firewall() -> Finding {
    let o = run("/usr/libexec/ApplicationFirewall/socketfilterfw", &["--getglobalstate"], 10);
    if o.stdout.contains("enabled") {
        Finding::new("security.firewall", "Security", "Firewall", Status::Ok, "On.")
    } else if o.stdout.contains("disabled") {
        Finding::new("security.firewall", "Security", "Firewall", Status::Warn, "Off.").fix("System Settings → Network → Firewall → turn it on.")
    } else {
        Finding::new("security.firewall", "Security", "Firewall", Status::Skip, "Could not read the status.")
    }
}

fn gatekeeper() -> Finding {
    let o = run("spctl", &["--status"], 10);
    if o.stdout.contains("assessments enabled") {
        Finding::new("security.gatekeeper", "Security", "App checks (Gatekeeper)", Status::Ok, "On: apps are checked before they open.")
    } else if o.stdout.contains("disabled") {
        Finding::new("security.gatekeeper", "Security", "App checks (Gatekeeper)", Status::Fail, "Off: any app can run without being checked.")
            .fix("Run `sudo spctl --global-enable` in Terminal.")
    } else {
        Finding::new("security.gatekeeper", "Security", "App checks (Gatekeeper)", Status::Skip, "Could not read the status.")
    }
}

fn sip() -> Finding {
    let o = run("csrutil", &["status"], 10);
    if o.stdout.contains("status: enabled") {
        Finding::new("security.sip", "Security", "System Integrity Protection", Status::Ok, "On: system files are protected.")
    } else if o.stdout.contains("disabled") {
        Finding::new("security.sip", "Security", "System Integrity Protection", Status::Fail, "Off: malware could change system files.")
            .fix("Start up in Recovery (hold the power button), open Terminal and run `csrutil enable`, then restart.")
    } else {
        Finding::new("security.sip", "Security", "System Integrity Protection", Status::Skip, "Could not read the status.")
    }
}

pub fn parse_admins(text: &str) -> Vec<String> {
    text.split_whitespace()
        .skip_while(|w| !w.starts_with("GroupMembership"))
        .skip(1)
        .filter(|u| !u.starts_with('_') && *u != "root")
        .map(String::from)
        .collect()
}

fn admins() -> Finding {
    let users = parse_admins(&run("dscl", &[".", "-read", "/Groups/admin", "GroupMembership"], 10).stdout);
    let me = std::env::var("USER").unwrap_or_default();
    let detail = if users.is_empty() { "None found.".to_string() } else { users.join(", ") };
    if users.len() > 2 {
        Finding::new("accounts.admins", "Accounts", "Admin accounts", Status::Warn, format!("{} admin accounts: {detail}", users.len()))
            .fix("Keep admin rights to as few accounts as possible. Make daily-use accounts standard in System Settings → Users & Groups.")
    } else if users.iter().any(|u| *u == me) {
        Finding::new("accounts.admins", "Accounts", "Admin accounts", Status::Info, format!("{detail} (you are an admin)"))
    } else {
        Finding::new("accounts.admins", "Accounts", "Admin accounts", Status::Ok, detail)
    }
}

fn autologin() -> Finding {
    let o = run("defaults", &["read", "/Library/Preferences/com.apple.loginwindow", "autoLoginUser"], 5);
    if o.ok && !o.stdout.trim().is_empty() {
        Finding::new("accounts.autologin", "Accounts", "Automatic login", Status::Warn, format!("On for {}: anyone who starts the Mac is signed in.", o.stdout.trim()))
            .fix("System Settings → Users & Groups → Automatically log in as → Off.")
    } else {
        Finding::new("accounts.autologin", "Accounts", "Automatic login", Status::Ok, "Off: a password is needed at start-up.")
    }
}

fn mdm() -> Finding {
    let o = run("profiles", &["status", "-type", "enrollment"], 10);
    let line = |k: &str| o.stdout.lines().find(|l| l.contains(k)).and_then(|l| l.split_once(':')).map(|(_, v)| v.trim().to_string());
    match line("MDM enrollment") {
        Some(v) if v.starts_with("Yes") => {
            let server = line("MDM server").unwrap_or_default();
            Finding::new("system.mdm", "System", "Device management (MDM)", Status::Info, {
                let host = server.split("://").nth(1).and_then(|h| h.split('/').next()).unwrap_or(&server).to_string();
                let how = v.trim_start_matches("Yes").trim().trim_matches(|c| c == '(' || c == ')').to_lowercase();
                format!("Managed by {}{}", if host.is_empty() { "an organisation".into() } else { host }, if how.is_empty() { String::new() } else { format!(" ({how})") })
            })
        }
        Some(_) => Finding::new("system.mdm", "System", "Device management (MDM)", Status::Info, "Not managed by an organisation."),
        None => Finding::new("system.mdm", "System", "Device management (MDM)", Status::Skip, "Could not read the status."),
    }
}

fn backup() -> Finding {
    let dest = run("tmutil", &["destinationinfo"], 10);
    if dest.stdout.contains("No destinations configured") {
        return Finding::new("storage.backup", "Storage", "Backup (Time Machine)", Status::Warn, "No Time Machine backup is set up.")
            .fix("Set up Time Machine with an external disk or network drive, or make sure files are backed up another way (for example a cloud drive).");
    }
    let latest = run("tmutil", &["latestbackup"], 15);
    let path = latest.stdout.trim();
    // Backup names end in a date: …/2026-12-18-101500(.backup)
    let date = path.rsplit('/').next().unwrap_or("").get(..10).unwrap_or("");
    if latest.ok && date.len() == 10 && date.as_bytes()[4] == b'-' {
        Finding::new("storage.backup", "Storage", "Backup (Time Machine)", Status::Ok, format!("Last backup {date}."))
    } else {
        Finding::new("storage.backup", "Storage", "Backup (Time Machine)", Status::Info, "Time Machine is set up, but the last backup could not be read (the disk may not be connected).")
            .fix("Connect the backup disk now and then. Give Terminal Full Disk Access to see backup dates.")
    }
}

/// Update names from `softwareupdate --list` ("Title: macOS Tahoe 26.7.4, Version: …" → "macOS Tahoe 26.7.4").
pub fn parse_updates(text: &str) -> Vec<String> {
    text.lines()
        .filter_map(|l| l.trim().strip_prefix("Title: "))
        .map(|t| t.split(", Version").next().unwrap_or(t).trim().to_string())
        .collect()
}

pub fn parse_battery(text: &str) -> Option<(u32, Option<String>, Option<u32>)> {
    // system_profiler SPPowerDataType: "Cycle Count: 123", "Condition: Normal", "Maximum Capacity: 87%"
    let get = |k: &str| text.lines().find(|l| l.trim_start().starts_with(k)).and_then(|l| l.split_once(':')).map(|(_, v)| v.trim().to_string());
    let cycles = get("Cycle Count")?.parse().ok()?;
    let max = get("Maximum Capacity").and_then(|v| v.trim_end_matches('%').parse().ok());
    Some((cycles, get("Condition"), max))
}

fn battery() -> Vec<Finding> {
    let o = run("system_profiler", &["SPPowerDataType"], 20);
    let Some((cycles, condition, max)) = parse_battery(&o.stdout) else { return vec![] }; // desktop Mac: no battery
    let cond = condition.unwrap_or_else(|| "Unknown".into());
    let max_txt = max.map(|m| format!(", {m}% of original capacity")).unwrap_or_default();
    let detail = format!("{cond}{max_txt}, {cycles} charge cycles");
    let bad = cond.contains("Service") || cond.contains("Replace") || max.map(|m| m < 80).unwrap_or(false);
    let f = Finding::new("health.battery", "Health", "Battery", if bad { Status::Warn } else { Status::Ok }, detail);
    vec![if bad { f.fix("The battery is worn. Plan a battery replacement with Apple or an authorised repair shop.") } else { f }]
}

fn updates() -> Finding {
    let o = run("softwareupdate", &["--list"], 90);
    let text = format!("{}{}", o.stdout, o.stderr);
    if !o.ok && o.code.is_none() {
        return Finding::new("updates.macos", "Updates", "macOS and app updates", Status::Skip, "Checking for updates took too long.");
    }
    let items = parse_updates(&text);
    if text.contains("No new software available") || items.is_empty() {
        Finding::new("updates.macos", "Updates", "macOS and app updates", Status::Ok, "Up to date.")
    } else {
        Finding::new("updates.macos", "Updates", "macOS and app updates", Status::Warn, format!("{} update(s) waiting: {}", items.len(), items.join("; ")))
            .fix("System Settings → General → Software Update → Update Now. Security updates matter most.")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parsers() {
        assert_eq!(parse_boottime("{ sec = 1796893221, usec = 884803 } Thu Dec 10"), Some(1796893221));
        assert_eq!(parse_admins("GroupMembership: root _mbsetupuser ada ola"), vec!["ada", "ola"]);
        let batt = "      Health Information:\n          Cycle Count: 312\n          Condition: Normal\n          Maximum Capacity: 86%\n";
        assert_eq!(parse_battery(batt), Some((312, Some("Normal".into()), Some(86))));
        assert_eq!(parse_battery("Power:\n  AC Charger Information:\n"), None);
        let upd = "* Label: macOS Tahoe 26.7.4-25G429\n\tTitle: macOS Tahoe 26.7.4, Version: 26.7.4, Size: 1KiB\n";
        assert_eq!(parse_updates(upd), vec!["macOS Tahoe 26.7.4"]);
    }
}
