//! Windows health checks (built-in tools only; a few need an administrator terminal to read).

use super::check::*;
use sysinfo::{Disks, System};

pub fn checks(quick: bool) -> Vec<Box<dyn FnOnce() -> Vec<Finding> + Send>> {
    let _ = quick;
    vec![
        Box::new(|| vec![system()]),
        Box::new(|| vec![uptime()]),
        Box::new(|| vec![disk()]),
        Box::new(|| vec![firewall()]),
        Box::new(|| defender()),
        Box::new(|| vec![bitlocker()]),
        Box::new(|| vec![uac()]),
        Box::new(|| vec![reboot_pending()]),
        Box::new(|| vec![admins()]),
        Box::new(network_findings),
    ]
}

fn ps(cmd: &str) -> String {
    run("powershell", &["-NoProfile", "-NonInteractive", "-Command", cmd], 25).stdout
}

fn system() -> Finding {
    Finding::new("system.os", "System", "Computer", Status::Info, format!("{} · {}", System::long_os_version().unwrap_or_default(), System::host_name().unwrap_or_default()))
}

fn uptime() -> Finding {
    let up = System::uptime();
    let f = Finding::new("system.uptime", "Health", "Time since restart", if up > 30 * 86400 { Status::Warn } else { Status::Ok }, human_duration(up));
    if up > 30 * 86400 { f.fix("Restart Windows. Updates and many fixes only take effect after a restart.") } else { f }
}

fn disk() -> Finding {
    let disks = Disks::new_with_refreshed_list();
    let sys = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
    match disks.iter().find(|d| d.mount_point().to_string_lossy().to_uppercase().starts_with(&sys.to_uppercase())) {
        Some(d) if d.total_space() > 0 => {
            let (free, total) = (d.available_space(), d.total_space());
            let pct = free as f64 * 100.0 / total as f64;
            let f = Finding::new("disk.free", "Storage", "Free disk space", if pct < 5.0 { Status::Fail } else if pct < 15.0 { Status::Warn } else { Status::Ok }, format!("{} free of {} ({pct:.0}%) on {sys}", human_bytes(free), human_bytes(total)));
            if pct < 15.0 { f.fix("Run Disk Cleanup (cleanmgr) or Settings → System → Storage → Temporary files, and move large files elsewhere.") } else { f }
        }
        _ => Finding::new("disk.free", "Storage", "Free disk space", Status::Skip, "Could not read the system drive."),
    }
}

fn firewall() -> Finding {
    let out = run("netsh", &["advfirewall", "show", "allprofiles", "state"], 10).stdout;
    let on = out.matches("ON").count();
    if out.is_empty() {
        return Finding::new("security.firewall", "Security", "Firewall", Status::Skip, "Could not read the status.");
    }
    if on >= 3 {
        Finding::new("security.firewall", "Security", "Firewall", Status::Ok, "On for all network types.")
    } else {
        Finding::new("security.firewall", "Security", "Firewall", Status::Warn, format!("On for {on} of 3 network types."))
            .fix("Windows Security → Firewall & network protection → turn it on for Domain, Private and Public networks.")
    }
}

fn defender() -> Vec<Finding> {
    let out = ps("$s=Get-MpComputerStatus; \"$($s.AntivirusEnabled)|$($s.RealTimeProtectionEnabled)|$($s.AntivirusSignatureAge)\"");
    let p: Vec<&str> = out.trim().split('|').collect();
    if p.len() != 3 {
        return vec![Finding::new("security.antivirus", "Security", "Antivirus (Defender)", Status::Skip, "Could not read Microsoft Defender (another antivirus may be in charge).")];
    }
    let mut v = Vec::new();
    v.push(if p[0] == "True" && p[1] == "True" {
        Finding::new("security.antivirus", "Security", "Antivirus (Defender)", Status::Ok, "On, with real-time protection.")
    } else {
        Finding::new("security.antivirus", "Security", "Antivirus (Defender)", Status::Fail, "Off or real-time protection disabled.")
            .fix("Windows Security → Virus & threat protection → turn on Real-time protection.")
    });
    if let Ok(age) = p[2].trim().parse::<u32>() {
        v.push(if age > 7 {
            Finding::new("security.av_updates", "Updates", "Virus definitions", Status::Warn, format!("{age} days old.")).fix("Windows Security → Virus & threat protection → Check for updates.")
        } else {
            Finding::new("security.av_updates", "Updates", "Virus definitions", Status::Ok, format!("{age} day(s) old."))
        });
    }
    v
}

fn bitlocker() -> Finding {
    let s = ps("(Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction SilentlyContinue).ProtectionStatus");
    match s.trim() {
        "On" => Finding::new("security.encryption", "Security", "Disk encryption (BitLocker)", Status::Ok, "On. A lost or stolen PC cannot be read."),
        "Off" => Finding::new("security.encryption", "Security", "Disk encryption (BitLocker)", Status::Warn, "Off. Anyone with this PC can read its files.")
            .fix("Settings → Privacy & security → Device encryption (or Control Panel → BitLocker) → turn on. Save the recovery key somewhere safe."),
        _ => Finding::new("security.encryption", "Security", "Disk encryption (BitLocker)", Status::Skip, "Run the terminal as administrator to check."),
    }
}

fn uac() -> Finding {
    let out = run("reg", &["query", r"HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System", "/v", "EnableLUA"], 10).stdout;
    if out.contains("0x1") {
        Finding::new("security.uac", "Security", "User Account Control", Status::Ok, "On: changes need approval.")
    } else if out.contains("0x0") {
        Finding::new("security.uac", "Security", "User Account Control", Status::Fail, "Off: programs can change the system without asking.")
            .fix("Control Panel → User Accounts → Change User Account Control settings → move the slider up, then restart.")
    } else {
        Finding::new("security.uac", "Security", "User Account Control", Status::Skip, "Could not read the setting.")
    }
}

fn reboot_pending() -> Finding {
    let r = run("reg", &["query", r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired"], 10);
    if r.ok {
        Finding::new("updates.reboot", "Updates", "Restart needed", Status::Warn, "Windows Update is waiting for a restart.").fix("Restart when convenient to finish installing updates.")
    } else {
        Finding::new("updates.reboot", "Updates", "Restart needed", Status::Ok, "No restart pending.")
    }
}

pub fn parse_net_localgroup(text: &str) -> Vec<String> {
    let mut on = false;
    let mut out = Vec::new();
    for l in text.lines() {
        let t = l.trim();
        if t.starts_with("---") { on = true; continue; }
        if on {
            if t.is_empty() || t.starts_with("The command completed") { break; }
            out.push(t.to_string());
        }
    }
    out
}

fn admins() -> Finding {
    let users = parse_net_localgroup(&run("net", &["localgroup", "Administrators"], 10).stdout);
    if users.is_empty() {
        return Finding::new("accounts.admins", "Accounts", "Administrator accounts", Status::Skip, "Could not list them.");
    }
    let f = Finding::new("accounts.admins", "Accounts", "Administrator accounts", if users.len() > 3 { Status::Warn } else { Status::Info }, users.join(", "));
    if users.len() > 3 { f.fix("Use a standard account for daily work and keep administrator rights to as few accounts as possible.") } else { f }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn localgroup() {
        let t = "Alias name     Administrators\nComment        Administrators have complete access\n\nMembers\n\n-------------------------------------------------------------------------------\nAdministrator\nAda\nThe command completed successfully.\n";
        assert_eq!(parse_net_localgroup(t), vec!["Administrator", "Ada"]);
    }
}
