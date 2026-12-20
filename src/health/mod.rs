//! Health check (formerly Stark Doctor): plain-English findings with a fix for every problem.

pub mod check;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "windows")]
mod windows;

pub use check::{Finding, Status};
use serde::Serialize;

const AREAS: [&str; 7] = ["System", "Security", "Storage", "Updates", "Network", "Accounts", "Health"];

fn platform_checks(quick: bool) -> Vec<Box<dyn FnOnce() -> Vec<Finding> + Send>> {
    #[cfg(target_os = "macos")]
    return macos::checks(quick);
    #[cfg(target_os = "linux")]
    return linux::checks(quick);
    #[cfg(target_os = "windows")]
    return windows::checks(quick);
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        let _ = quick;
        vec![Box::new(|| vec![Finding::new("system.os", "System", "Computer", Status::Skip, "Health checks support macOS, Linux and Windows.")])]
    }
}

/// Runs every check in parallel; slow ones (looking for updates) do not hold up the rest.
pub fn run_all(quick: bool) -> Vec<Finding> {
    let handles: Vec<_> = platform_checks(quick).into_iter().map(std::thread::spawn).collect();
    let mut findings: Vec<Finding> = handles.into_iter().flat_map(|h| h.join().unwrap_or_default()).collect();
    findings.sort_by_key(|f| AREAS.iter().position(|a| *a == f.area).unwrap_or(99)); // stable: keeps check order within an area
    findings
}

#[derive(Serialize, Default, Clone)]
pub struct Summary {
    pub ok: usize,
    pub warn: usize,
    pub fail: usize,
    pub info: usize,
    pub skip: usize,
    pub verdict: &'static str,
}

pub fn summarize(findings: &[Finding]) -> Summary {
    let mut s = Summary::default();
    for f in findings {
        match f.status {
            Status::Ok => s.ok += 1,
            Status::Warn => s.warn += 1,
            Status::Fail => s.fail += 1,
            Status::Info => s.info += 1,
            Status::Skip => s.skip += 1,
        }
    }
    s.verdict = if s.fail > 0 { "needs attention" } else if s.warn > 0 { "mostly fine" } else { "healthy" };
    s
}

/// 0 healthy, 1 warnings, 2 problems.
pub fn exit_code(s: &Summary) -> i32 {
    if s.fail > 0 { 2 } else if s.warn > 0 { 1 } else { 0 }
}
