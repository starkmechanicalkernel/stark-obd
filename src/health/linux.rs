//! Linux checks (Debian/Ubuntu, Fedora/RHEL, Arch and others). Built-in tools only;
//! a few give more detail when run with sudo.

use super::check::*;

pub fn checks(quick: bool) -> Vec<Box<dyn FnOnce() -> Vec<Finding> + Send>> {
    let mut v: Vec<Box<dyn FnOnce() -> Vec<Finding> + Send>> = vec![
        Box::new(|| vec![system()]),
        Box::new(|| vec![uptime()]),
        Box::new(|| vec![disk_finding("/")]),
        Box::new(|| memory()),
        Box::new(|| vec![load()]),
        Box::new(|| vec![failed_services()]),
        Box::new(|| vec![reboot_required()]),
        Box::new(|| vec![firewall()]),
        Box::new(|| vec![encryption()]),
        Box::new(|| ssh()),
        Box::new(|| vec![admins()]),
        Box::new(|| vec![time_sync()]),
        Box::new(network_findings),
    ];
    if !quick {
        v.push(Box::new(|| vec![updates()]));
    }
    v
}

fn read(path: &str) -> String {
    std::fs::read_to_string(path).unwrap_or_default()
}

pub fn os_release_name(text: &str) -> Option<String> {
    text.lines().find_map(|l| l.strip_prefix("PRETTY_NAME=")).map(|v| v.trim_matches('"').to_string())
}

fn system() -> Finding {
    let name = os_release_name(&read("/etc/os-release")).unwrap_or_else(|| "Linux".into());
    let kernel = run("uname", &["-r"], 5).stdout.trim().to_string();
    let cpus = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1);
    Finding::new("system.os", "System", "Computer", Status::Info, format!("{name} · kernel {kernel} · {cpus} CPU cores"))
}

fn uptime() -> Finding {
    let secs = read("/proc/uptime").split_whitespace().next().and_then(|s| s.parse::<f64>().ok()).map(|s| s as u64);
    match secs {
        Some(up) => {
            let f = Finding::new("system.uptime", "Health", "Time since restart", if up > 60 * 86400 { Status::Warn } else { Status::Ok }, human_duration(up));
            if up > 60 * 86400 { f.fix("Plan a restart: kernel and library updates only take effect after one.") } else { f }
        }
        None => Finding::new("system.uptime", "Health", "Time since restart", Status::Skip, "Unknown."),
    }
}

/// (total, available, swap_total, swap_free) in bytes from /proc/meminfo.
pub fn parse_meminfo(text: &str) -> Option<(u64, u64, u64, u64)> {
    let get = |k: &str| text.lines().find(|l| l.starts_with(k)).and_then(|l| l.split_whitespace().nth(1)).and_then(|v| v.parse::<u64>().ok()).map(|kb| kb * 1024);
    Some((get("MemTotal:")?, get("MemAvailable:")?, get("SwapTotal:").unwrap_or(0), get("SwapFree:").unwrap_or(0)))
}

fn memory() -> Vec<Finding> {
    let Some((total, avail, swap_total, swap_free)) = parse_meminfo(&read("/proc/meminfo")) else { return vec![] };
    let pct = avail as f64 * 100.0 / total.max(1) as f64;
    let mut detail = format!("{} available of {} ({pct:.0}%)", human_bytes(avail), human_bytes(total));
    let swap_used = swap_total.saturating_sub(swap_free);
    if swap_total > 0 {
        detail.push_str(&format!(", swap {} used of {}", human_bytes(swap_used), human_bytes(swap_total)));
    }
    let status = if pct < 5.0 { Status::Fail } else if pct < 15.0 { Status::Warn } else { Status::Ok };
    let f = Finding::new("health.memory", "Health", "Memory", status, detail);
    vec![if status != Status::Ok { f.fix("Find what uses the most memory with `top` (press M), restart it, or add memory or swap.") } else { f }]
}

fn load() -> Finding {
    let l1 = read("/proc/loadavg").split_whitespace().nth(1).and_then(|v| v.parse::<f64>().ok());
    let cpus = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1) as f64;
    match l1 {
        Some(l) => {
            let busy = l / cpus;
            let f = Finding::new("health.load", "Health", "CPU load (5 min)", if busy > 2.0 { Status::Warn } else { Status::Ok }, format!("{l:.2} on {cpus:.0} cores"));
            if busy > 2.0 { f.fix("The machine is overloaded. Check `top` for the busiest processes.") } else { f }
        }
        None => Finding::new("health.load", "Health", "CPU load (5 min)", Status::Skip, "Unknown."),
    }
}

fn failed_services() -> Finding {
    if !exists("systemctl") {
        return Finding::new("services.failed", "Health", "Services", Status::Skip, "systemd not found.");
    }
    let o = run("systemctl", &["--failed", "--no-legend", "--plain"], 10);
    let failed: Vec<String> = o.stdout.lines().filter_map(|l| l.split_whitespace().next()).map(String::from).collect();
    if failed.is_empty() {
        Finding::new("services.failed", "Health", "Services", Status::Ok, "No failed services.")
    } else {
        Finding::new("services.failed", "Health", "Services", Status::Fail, format!("Failed: {}", failed.join(", ")))
            .fix(format!("See why with `journalctl -u {} -n 50`, fix it, then `sudo systemctl restart {}`.", failed[0], failed[0]))
    }
}

fn reboot_required() -> Finding {
    if std::path::Path::new("/var/run/reboot-required").exists() {
        let pkgs = read("/var/run/reboot-required.pkgs").lines().take(5).collect::<Vec<_>>().join(", ");
        Finding::new("updates.reboot", "Updates", "Restart needed", Status::Warn, if pkgs.is_empty() { "Updates need a restart.".into() } else { format!("Updates need a restart ({pkgs}).") })
            .fix("Restart when convenient: `sudo reboot`.")
    } else {
        Finding::new("updates.reboot", "Updates", "Restart needed", Status::Ok, "No restart pending.")
    }
}

fn firewall() -> Finding {
    if exists("ufw") {
        let o = run("ufw", &["status"], 10);
        if o.stdout.contains("Status: active") {
            return Finding::new("security.firewall", "Security", "Firewall", Status::Ok, "ufw is active.");
        }
        if o.stdout.contains("inactive") {
            return Finding::new("security.firewall", "Security", "Firewall", Status::Warn, "ufw is installed but off.")
                .fix("Allow what you need, then turn it on: `sudo ufw allow OpenSSH && sudo ufw enable`.");
        }
    }
    if exists("firewall-cmd") {
        let o = run("firewall-cmd", &["--state"], 10);
        if o.stdout.trim() == "running" {
            return Finding::new("security.firewall", "Security", "Firewall", Status::Ok, "firewalld is running.");
        }
    }
    if exists("nft") {
        let o = run("nft", &["list", "ruleset"], 10);
        if o.ok && o.stdout.contains("chain") {
            return Finding::new("security.firewall", "Security", "Firewall", Status::Ok, "nftables rules are loaded.");
        }
        if !o.ok && o.stderr.contains("Operation not permitted") {
            return Finding::new("security.firewall", "Security", "Firewall", Status::Skip, "Run with sudo to check nftables rules.");
        }
    }
    Finding::new("security.firewall", "Security", "Firewall", Status::Warn, "No active firewall found.")
        .fix("Install and enable one, e.g. `sudo apt install ufw && sudo ufw allow OpenSSH && sudo ufw enable`. On a cloud server, a provider firewall (security group) also counts.")
}

fn encryption() -> Finding {
    let o = run("lsblk", &["-n", "-o", "TYPE"], 10);
    if !o.ok {
        return Finding::new("security.encryption", "Security", "Disk encryption", Status::Skip, "Could not list disks.");
    }
    if o.stdout.lines().any(|l| l.trim() == "crypt") {
        Finding::new("security.encryption", "Security", "Disk encryption", Status::Ok, "An encrypted (LUKS) volume is in use.")
    } else {
        Finding::new("security.encryption", "Security", "Disk encryption", Status::Info, "No encrypted volume found. Fine for a cloud server with encrypted storage; for laptops, use full-disk encryption.")
    }
}

/// Effective sshd setting from config text (first match wins, like sshd).
pub fn sshd_setting(text: &str, key: &str) -> Option<String> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.starts_with('#'))
        .find_map(|l| {
            let mut p = l.split_whitespace();
            (p.next()?.eq_ignore_ascii_case(key)).then(|| p.next().map(|v| v.to_ascii_lowercase()))?
        })
}

fn ssh() -> Vec<Finding> {
    if !std::path::Path::new("/etc/ssh/sshd_config").exists() {
        return vec![];
    }
    // Drop-ins are read first by sshd, so they win over the main file.
    let mut text = String::new();
    if let Ok(dir) = std::fs::read_dir("/etc/ssh/sshd_config.d") {
        let mut files: Vec<_> = dir.flatten().map(|e| e.path()).filter(|p| p.extension().map(|e| e == "conf").unwrap_or(false)).collect();
        files.sort();
        for f in files {
            text.push_str(&std::fs::read_to_string(f).unwrap_or_default());
            text.push('\n');
        }
    }
    text.push_str(&read("/etc/ssh/sshd_config"));
    let mut out = Vec::new();
    let pw = sshd_setting(&text, "PasswordAuthentication").unwrap_or_else(|| "yes".into());
    out.push(if pw == "no" {
        Finding::new("security.ssh_password", "Security", "SSH passwords", Status::Ok, "Password logins are off (keys only).")
    } else {
        Finding::new("security.ssh_password", "Security", "SSH passwords", Status::Warn, "Password logins over SSH are allowed, so they can be guessed.")
            .fix("Set up SSH keys, then put `PasswordAuthentication no` in /etc/ssh/sshd_config and run `sudo systemctl reload ssh`.")
    });
    let root = sshd_setting(&text, "PermitRootLogin").unwrap_or_else(|| "prohibit-password".into());
    out.push(if root == "yes" {
        Finding::new("security.ssh_root", "Security", "SSH root login", Status::Fail, "root can log in over SSH with a password.")
            .fix("Set `PermitRootLogin no` in /etc/ssh/sshd_config and reload ssh. Log in as a normal user and use sudo.")
    } else {
        Finding::new("security.ssh_root", "Security", "SSH root login", Status::Ok, format!("PermitRootLogin {root}."))
    });
    out
}

pub fn group_members(group_line: &str) -> Vec<String> {
    group_line.trim().rsplit(':').next().unwrap_or("").split(',').filter(|s| !s.is_empty()).map(String::from).collect()
}

fn admins() -> Finding {
    let mut users = Vec::new();
    for g in ["sudo", "wheel", "admin"] {
        let o = run("getent", &["group", g], 5);
        if o.ok {
            users.extend(group_members(&o.stdout));
        }
    }
    users.sort();
    users.dedup();
    let detail = if users.is_empty() { "Only root.".to_string() } else { users.join(", ") };
    if users.len() > 3 {
        Finding::new("accounts.admins", "Accounts", "Admin (sudo) accounts", Status::Warn, format!("{} accounts can use sudo: {detail}", users.len()))
            .fix("Remove sudo from accounts that do not need it: `sudo gpasswd -d USER sudo`.")
    } else {
        Finding::new("accounts.admins", "Accounts", "Admin (sudo) accounts", Status::Info, detail)
    }
}

fn time_sync() -> Finding {
    if !exists("timedatectl") {
        return Finding::new("system.time", "System", "Clock sync", Status::Skip, "timedatectl not found.");
    }
    let o = run("timedatectl", &["show", "-p", "NTPSynchronized", "--value"], 5);
    match o.stdout.trim() {
        "yes" => Finding::new("system.time", "System", "Clock sync", Status::Ok, "The clock is synchronised."),
        "no" => Finding::new("system.time", "System", "Clock sync", Status::Warn, "The clock is not synchronised. Wrong time breaks certificates and logins.")
            .fix("Turn on time sync: `sudo timedatectl set-ntp true`."),
        _ => Finding::new("system.time", "System", "Clock sync", Status::Skip, "Unknown."),
    }
}

fn updates() -> Finding {
    if exists("apt") {
        let o = run("apt", &["list", "--upgradable"], 60);
        let pkgs: Vec<&str> = o.stdout.lines().filter(|l| l.contains("upgradable")).collect();
        let security = pkgs.iter().filter(|l| l.contains("-security")).count();
        return if pkgs.is_empty() {
            Finding::new("updates.packages", "Updates", "Package updates", Status::Ok, "Up to date (as of the last `apt update`).")
        } else {
            Finding::new("updates.packages", "Updates", "Package updates", if security > 0 { Status::Fail } else { Status::Warn }, format!("{} update(s) waiting, {security} of them security updates.", pkgs.len()))
                .fix("Run `sudo apt update && sudo apt upgrade`. Consider `unattended-upgrades` for automatic security updates.")
        };
    }
    if exists("dnf") {
        let o = run("dnf", &["check-update", "-q"], 90);
        return match o.code {
            Some(100) => Finding::new("updates.packages", "Updates", "Package updates", Status::Warn, format!("{} update(s) waiting.", o.stdout.lines().filter(|l| !l.trim().is_empty()).count()))
                .fix("Run `sudo dnf upgrade`."),
            Some(0) => Finding::new("updates.packages", "Updates", "Package updates", Status::Ok, "Up to date."),
            _ => Finding::new("updates.packages", "Updates", "Package updates", Status::Skip, "Could not check for updates."),
        };
    }
    if exists("checkupdates") {
        let o = run("checkupdates", &[], 90);
        let n = o.stdout.lines().count();
        return if n == 0 { Finding::new("updates.packages", "Updates", "Package updates", Status::Ok, "Up to date.") } else {
            Finding::new("updates.packages", "Updates", "Package updates", Status::Warn, format!("{n} update(s) waiting.")).fix("Run `sudo pacman -Syu`.")
        };
    }
    Finding::new("updates.packages", "Updates", "Package updates", Status::Skip, "No supported package manager found.")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parsers() {
        assert_eq!(os_release_name("NAME=\"Ubuntu\"\nPRETTY_NAME=\"Ubuntu 24.04.1 LTS\"\n").as_deref(), Some("Ubuntu 24.04.1 LTS"));
        let mi = "MemTotal:        2000000 kB\nMemFree: 1 kB\nMemAvailable:    500000 kB\nSwapTotal: 1000 kB\nSwapFree: 400 kB\n";
        assert_eq!(parse_meminfo(mi), Some((2000000 * 1024, 500000 * 1024, 1000 * 1024, 400 * 1024)));
        let cfg = "# PasswordAuthentication yes\nPasswordAuthentication no\nPermitRootLogin yes\nPermitRootLogin no\n";
        assert_eq!(sshd_setting(cfg, "passwordauthentication").as_deref(), Some("no"));
        assert_eq!(sshd_setting(cfg, "PermitRootLogin").as_deref(), Some("yes"), "first match wins");
        assert_eq!(group_members("sudo:x:27:ada,bob\n"), vec!["ada", "bob"]);
        assert!(group_members("wheel:x:10:").is_empty());
    }
}
