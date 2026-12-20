//! Fast live data, sampled about once a second: CPU, memory, disks, network, battery,
//! temperatures and processes.

use serde::Serialize;
use std::collections::VecDeque;
use std::time::Instant;
use sysinfo::{Components, Disks, Networks, ProcessesToUpdate, System};

pub const HISTORY: usize = 120;

#[derive(Serialize, Clone, Debug, Default)]
pub struct Battery {
    pub percent: f32,
    pub state: String,
    pub health_percent: Option<f32>,
    pub cycles: Option<u32>,
    pub minutes_left: Option<u32>,
    pub watts: Option<f32>,
}

#[derive(Serialize, Clone, Debug)]
pub struct Proc {
    pub pid: u32,
    pub name: String,
    pub cpu: f32,
    pub memory: u64,
}

#[derive(Serialize, Clone, Debug)]
pub struct DiskInfo {
    pub name: String,
    pub mount: String,
    pub fs: String,
    pub total: u64,
    pub available: u64,
    pub kind: String,
    pub removable: bool,
}

#[derive(Serialize, Clone, Debug)]
pub struct NetIf {
    pub name: String,
    pub mac: String,
    pub addresses: Vec<String>,
    pub rx_total: u64,
    pub tx_total: u64,
}

pub struct Live {
    sys: System,
    disks: Disks,
    nets: Networks,
    comps: Components,
    battery: Option<starship_battery::Manager>,
    last: Instant,
    pub cpu: f32,
    pub cores: Vec<f32>,
    pub cpu_hist: VecDeque<u64>,
    pub mem_used: u64,
    pub mem_total: u64,
    pub swap_used: u64,
    pub swap_total: u64,
    pub rx_rate: f64,
    pub tx_rate: f64,
    pub rx_hist: VecDeque<u64>,
    pub tx_hist: VecDeque<u64>,
    pub temps: Vec<(String, f32)>,
    pub batt: Option<Battery>,
    pub procs: Vec<Proc>,
}

impl Live {
    pub fn new() -> Live {
        let mut l = Live {
            sys: System::new_all(),
            disks: Disks::new_with_refreshed_list(),
            nets: Networks::new_with_refreshed_list(),
            comps: Components::new_with_refreshed_list(),
            battery: starship_battery::Manager::new().ok(),
            last: Instant::now(),
            cpu: 0.0,
            cores: vec![],
            cpu_hist: VecDeque::new(),
            mem_used: 0,
            mem_total: 0,
            swap_used: 0,
            swap_total: 0,
            rx_rate: 0.0,
            tx_rate: 0.0,
            rx_hist: VecDeque::new(),
            tx_hist: VecDeque::new(),
            temps: vec![],
            batt: None,
            procs: vec![],
        };
        l.refresh();
        l
    }

    fn push(h: &mut VecDeque<u64>, v: u64) {
        h.push_back(v);
        while h.len() > HISTORY {
            h.pop_front();
        }
    }

    pub fn refresh(&mut self) {
        let dt = self.last.elapsed().as_secs_f64().max(0.001);
        self.last = Instant::now();
        self.sys.refresh_cpu_usage();
        self.sys.refresh_memory();
        self.sys.refresh_processes(ProcessesToUpdate::All, true);
        self.nets.refresh(true);
        self.disks.refresh(true);
        self.comps.refresh(true);

        self.cpu = self.sys.global_cpu_usage();
        self.cores = self.sys.cpus().iter().map(|c| c.cpu_usage()).collect();
        Self::push(&mut self.cpu_hist, self.cpu.round() as u64);
        self.mem_used = self.sys.used_memory();
        self.mem_total = self.sys.total_memory();
        self.swap_used = self.sys.used_swap();
        self.swap_total = self.sys.total_swap();

        let (rx, tx) = self.nets.iter().filter(|(n, _)| !n.starts_with("lo")).fold((0u64, 0u64), |a, (_, d)| (a.0 + d.received(), a.1 + d.transmitted()));
        self.rx_rate = rx as f64 / dt;
        self.tx_rate = tx as f64 / dt;
        Self::push(&mut self.rx_hist, self.rx_rate as u64);
        Self::push(&mut self.tx_hist, self.tx_rate as u64);

        let mut temps: Vec<(String, f32)> = self.comps.iter().filter_map(|c| c.temperature().filter(|t| *t > 0.0 && *t < 150.0).map(|t| (c.label().to_string(), t))).collect();
        temps.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
        temps.dedup_by(|a, b| a.0 == b.0);
        self.temps = temps;

        self.batt = self.read_battery();

        let cores = self.sys.cpus().len().max(1) as f32;
        self.procs = self
            .sys
            .processes()
            .values()
            .map(|p| Proc { pid: p.pid().as_u32(), name: p.name().to_string_lossy().to_string(), cpu: p.cpu_usage() / cores, memory: p.memory() })
            .collect();
    }

    fn read_battery(&self) -> Option<Battery> {
        use starship_battery::units::{power::watt, ratio::percent, time::minute};
        let m = self.battery.as_ref()?;
        let b = m.batteries().ok()?.flatten().next()?;
        Some(Battery {
            percent: b.state_of_charge().get::<percent>(),
            state: format!("{:?}", b.state()).to_lowercase(),
            health_percent: Some(b.state_of_health().get::<percent>()).filter(|h| *h > 0.0),
            cycles: b.cycle_count(),
            minutes_left: b.time_to_empty().or(b.time_to_full()).map(|t| t.get::<minute>() as u32),
            watts: Some(b.energy_rate().get::<watt>()).filter(|w| *w > 0.0),
        })
    }

    pub fn disks(&self) -> Vec<DiskInfo> {
        let mut v: Vec<DiskInfo> = self
            .disks
            .iter()
            .filter(|d| d.total_space() > 1_000_000_000)
            .map(|d| DiskInfo {
                name: d.name().to_string_lossy().to_string(),
                mount: d.mount_point().to_string_lossy().to_string(),
                fs: d.file_system().to_string_lossy().to_string(),
                total: d.total_space(),
                available: d.available_space(),
                kind: format!("{:?}", d.kind()),
                removable: d.is_removable(),
            })
            .filter(|d| !d.mount.starts_with("/System/Volumes/") || d.mount == "/System/Volumes/Data")
            .collect();
        v.sort_by(|a, b| a.mount.cmp(&b.mount));
        v.dedup_by(|a, b| a.name == b.name && a.total == b.total);
        v
    }

    pub fn interfaces(&self) -> Vec<NetIf> {
        let mut v: Vec<NetIf> = self
            .nets
            .iter()
            .map(|(n, d)| NetIf {
                name: n.clone(),
                mac: d.mac_address().to_string(),
                addresses: d.ip_networks().iter().map(|ip| format!("{}/{}", ip.addr, ip.prefix)).collect(),
                rx_total: d.total_received(),
                tx_total: d.total_transmitted(),
            })
            .filter(|i| !i.addresses.is_empty() || i.rx_total > 0)
            .collect();
        v.sort_by(|a, b| b.rx_total.cmp(&a.rx_total));
        v
    }

    /// Host facts without sampling anything.
    pub fn host_only() -> (String, String, String, u64) {
        let os = System::long_os_version().unwrap_or_else(|| System::name().unwrap_or_default());
        (System::host_name().unwrap_or_default(), os, System::kernel_version().unwrap_or_default(), System::uptime())
    }

    pub fn host(&self) -> (String, String, String, u64) {
        let os = System::long_os_version().unwrap_or_else(|| System::name().unwrap_or_default());
        (System::host_name().unwrap_or_default(), os, System::kernel_version().unwrap_or_default(), System::uptime())
    }

    pub fn cpu_info(&self) -> (String, usize, Option<usize>, u64) {
        let c = self.sys.cpus().first();
        (c.map(|c| c.brand().trim().to_string()).unwrap_or_default(), self.sys.cpus().len(), System::physical_core_count(), c.map(|c| c.frequency()).unwrap_or(0))
    }

    pub fn load(&self) -> (f64, f64, f64) {
        let l = System::load_average();
        (l.one, l.five, l.fifteen)
    }
}

pub fn bytes(b: u64) -> String {
    let b = b as f64;
    if b >= 1e12 { format!("{:.1} TB", b / 1e12) } else if b >= 1e9 { format!("{:.1} GB", b / 1e9) } else if b >= 1e6 { format!("{:.0} MB", b / 1e6) } else if b >= 1e3 { format!("{:.0} kB", b / 1e3) } else { format!("{b:.0} B") }
}

pub fn rate(bps: f64) -> String {
    format!("{}/s", bytes(bps as u64))
}

pub fn duration(secs: u64) -> String {
    let (d, h, m) = (secs / 86400, (secs % 86400) / 3600, (secs % 3600) / 60);
    if d > 0 { format!("{d}d {h}h") } else if h > 0 { format!("{h}h {m}m") } else { format!("{m}m") }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formatting() {
        assert_eq!(bytes(1_500_000_000), "1.5 GB");
        assert_eq!(rate(2_000.0), "2 kB/s");
        assert_eq!(duration(90_061), "1d 1h");
        assert_eq!(duration(3_900), "1h 5m");
    }

    #[test]
    fn samples_this_machine() {
        let mut l = Live::new();
        std::thread::sleep(std::time::Duration::from_millis(300));
        l.refresh();
        assert!(l.mem_total > 0 && !l.cores.is_empty() && !l.procs.is_empty());
        assert!(!l.disks().is_empty());
    }
}
