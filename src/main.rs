//! Stark OBD — on-board diagnostics for your computer. A live terminal dashboard to see and dig
//! into what your OS is doing: like plugging a scanner into a car, for your laptop.
//! macOS, Linux and Windows. Read-only: it never changes anything.
//! Copyright 2026 Stark Mechanical Kernel (StarkMK). Apache License 2.0; see LICENSE and NOTICE.

mod health;
mod live;
mod probes;

use anyhow::Result;
use clap::{Parser, Subcommand};
use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use live::{bytes, duration, rate, Live};
use probes::{Item, Level};
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Cell, Gauge, Paragraph, Row, Sparkline, Table, Tabs, Wrap};
use ratatui::Frame;
use serde_json::json;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Parser)]
#[command(name = "stark-obd", version, about = "On-board diagnostics for your computer: a live dashboard to see and dig into what your OS is doing. By StarkMK.")]
struct Cli {
    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Open the live dashboard (the default).
    Live,
    /// Print everything once (for tickets and scripts).
    Snapshot {
        #[arg(long)]
        json: bool,
    },
    /// Health check: what is wrong and how to fix it, in plain English (formerly Stark Doctor).
    #[command(alias = "doctor")]
    Check {
        /// Machine-readable report.
        #[arg(long)]
        json: bool,
        /// Skip slow checks (looking for updates).
        #[arg(long)]
        quick: bool,
        /// Only warnings and problems.
        #[arg(long)]
        problems: bool,
        /// No colours.
        #[arg(long)]
        no_color: bool,
    },
}

#[derive(Default, Clone)]
struct Probes {
    settings: Vec<Item>,
    startup: Vec<Item>,
    codes: Vec<Item>,
    hardware: Vec<Item>,
    done: bool,
    health: Vec<health::Finding>,
    health_done: bool,
}

fn gather(live_hw: Vec<Item>) -> Probes {
    let s = std::thread::spawn(probes::settings);
    let st = std::thread::spawn(probes::startup);
    let c = std::thread::spawn(probes::codes);
    let h = std::thread::spawn(probes::hardware_extra);
    let mut hardware = h.join().unwrap_or_default();
    hardware.extend(live_hw);
    Probes { settings: s.join().unwrap_or_default(), startup: st.join().unwrap_or_default(), codes: c.join().unwrap_or_default(), hardware, done: true, health: vec![], health_done: false }
}

/// Hardware facts that come from the live sampler (CPU, memory, disks, interfaces, battery).
fn hardware_from_live(l: &Live) -> Vec<Item> {
    let mut v = Vec::new();
    let (host, os, kernel, up) = l.host();
    v.push(probes::item("Computer", "Name", host, Level::Info));
    v.push(probes::item("Computer", "Operating system", os, Level::Info));
    v.push(probes::item("Computer", "Kernel", kernel, Level::Info));
    v.push(probes::item("Computer", "Running for", duration(up), Level::Info));
    let (brand, logical, physical, mhz) = l.cpu_info();
    v.push(probes::item("Processor", "Model", brand, Level::Info));
    v.push(probes::item("Processor", "Cores", format!("{} ({} threads)", physical.map(|p| p.to_string()).unwrap_or_else(|| "?".into()), logical), Level::Info));
    if mhz > 0 {
        v.push(probes::item("Processor", "Speed", format!("{mhz} MHz"), Level::Info));
    }
    v.push(probes::item("Memory", "Installed", bytes(l.mem_total), Level::Info));
    v.push(probes::item("Memory", "Swap", format!("{} used of {}", bytes(l.swap_used), bytes(l.swap_total)), Level::Info));
    for d in l.disks() {
        let pct = 100.0 - d.available as f64 * 100.0 / d.total.max(1) as f64;
        v.push(probes::item("Disks", &d.mount, format!("{} {} · {} free of {} ({pct:.0}% used) · {}{}", d.fs, d.kind, bytes(d.available), bytes(d.total), d.name, if d.removable { " · removable" } else { "" }), if pct > 90.0 { Level::Warn } else { Level::Info }));
    }
    for n in l.interfaces() {
        v.push(probes::item("Network adapters", &n.name, format!("{} · {} · in {} / out {}", n.mac, if n.addresses.is_empty() { "no address".into() } else { n.addresses.join(", ") }, bytes(n.rx_total), bytes(n.tx_total)), Level::Info));
    }
    if let Some(b) = &l.batt {
        v.push(probes::item("Battery", "Charge", format!("{:.0}% ({})", b.percent, b.state), Level::Info));
        if let Some(h) = b.health_percent {
            v.push(probes::item("Battery", "Health (capacity left)", format!("{h:.0}%"), if h < 80.0 { Level::Warn } else { Level::Ok }));
        }
        if let Some(c) = b.cycles {
            v.push(probes::item("Battery", "Charge cycles", c.to_string(), Level::Info));
        }
    }
    v
}

const TABS: [&str; 7] = ["Live", "Health", "Processes", "Codes", "Settings", "Startup", "Hardware"];

#[derive(PartialEq, Clone, Copy)]
enum Sort {
    Cpu,
    Mem,
    Name,
}

struct App {
    live: Live,
    probes: Arc<Mutex<Probes>>,
    tab: usize,
    scroll: usize,
    sort: Sort,
    filter: String,
    typing: bool,
    started: Instant,
}

fn level_style(l: Level) -> Style {
    match l {
        Level::Ok => Style::default().fg(Color::Green),
        Level::Warn => Style::default().fg(Color::Yellow),
        Level::Info => Style::default(),
    }
}

fn pct_color(p: f64) -> Color {
    if p >= 90.0 { Color::Red } else if p >= 70.0 { Color::Yellow } else { Color::Cyan }
}

impl App {
    fn start_probes(&mut self) {
        let hw = hardware_from_live(&self.live);
        let p = self.probes.clone();
        *p.lock().unwrap() = Probes::default();
        let p2 = p.clone();
        std::thread::spawn(move || {
            let r = gather(hw);
            let mut g = p.lock().unwrap();
            let (health, health_done) = (std::mem::take(&mut g.health), g.health_done);
            *g = Probes { health, health_done, ..r };
        });
        std::thread::spawn(move || {
            let findings = health::run_all(false);
            let mut g = p2.lock().unwrap();
            g.health = findings;
            g.health_done = true;
        });
    }

    fn draw(&self, f: &mut Frame) {
        let area = f.area();
        let rows = Layout::default().direction(Direction::Vertical).constraints([Constraint::Length(3), Constraint::Min(5), Constraint::Length(1)]).split(area);
        let (host, os, _, up) = self.live.host();
        let title = Line::from(vec![
            Span::styled(" STARK OBD ", Style::default().add_modifier(Modifier::BOLD | Modifier::REVERSED)),
            Span::raw(format!("  {host} · {os} · up {}", duration(up))),
        ]);
        let tabs = Tabs::new(TABS.iter().enumerate().map(|(i, t)| Line::from(format!("{} {t}", i + 1))).collect::<Vec<_>>())
            .select(self.tab)
            .highlight_style(Style::default().add_modifier(Modifier::BOLD).fg(Color::Cyan))
            .block(Block::default().borders(Borders::BOTTOM).title(title));
        f.render_widget(tabs, rows[0]);
        match self.tab {
            0 => self.draw_live(f, rows[1]),
            1 => self.draw_health(f, rows[1]),
            2 => self.draw_procs(f, rows[1]),
            n => self.draw_items(f, rows[1], n),
        }
        let help = if self.typing {
            format!(" filter: {}▏  Enter done · Esc clear", self.filter)
        } else {
            let extra = match self.tab { 2 => " · c/m/n sort", 0 => "", _ => " · r rescan" };
            format!(" 1-7/Tab switch · ↑↓ PgUp/PgDn scroll · / filter{extra} · q quit{}", if self.filter.is_empty() { String::new() } else { format!(" · filter \"{}\"", self.filter) })
        };
        f.render_widget(Paragraph::new(help).style(Style::default().fg(Color::DarkGray)), rows[2]);
    }

    fn draw_live(&self, f: &mut Frame, area: Rect) {
        let l = &self.live;
        let cols = Layout::default().direction(Direction::Horizontal).constraints([Constraint::Percentage(50), Constraint::Percentage(50)]).split(area);
        let left = Layout::default().direction(Direction::Vertical).constraints([Constraint::Length(3), Constraint::Length(5), Constraint::Length(3), Constraint::Length(3), Constraint::Length(3), Constraint::Min(3)]).split(cols[0]);
        let (l1, l5, l15) = l.load();
        f.render_widget(Gauge::default().block(Block::default().borders(Borders::ALL).title(format!(" CPU · load {l1:.2} {l5:.2} {l15:.2} "))).gauge_style(Style::default().fg(pct_color(l.cpu as f64))).percent(l.cpu.clamp(0.0, 100.0) as u16).label(format!("{:.0}%", l.cpu)), left[0]);
        let hist: Vec<u64> = l.cpu_hist.iter().copied().collect();
        f.render_widget(Sparkline::default().block(Block::default().borders(Borders::ALL).title(" CPU history ")).data(&hist).max(100).style(Style::default().fg(Color::Cyan)), left[1]);
        let mem_pct = l.mem_used as f64 * 100.0 / l.mem_total.max(1) as f64;
        f.render_widget(Gauge::default().block(Block::default().borders(Borders::ALL).title(" Memory ")).gauge_style(Style::default().fg(pct_color(mem_pct))).percent(mem_pct.clamp(0.0, 100.0) as u16).label(format!("{} of {}", bytes(l.mem_used), bytes(l.mem_total))), left[2]);
        let swap_pct = if l.swap_total > 0 { l.swap_used as f64 * 100.0 / l.swap_total as f64 } else { 0.0 };
        f.render_widget(Gauge::default().block(Block::default().borders(Borders::ALL).title(" Swap ")).gauge_style(Style::default().fg(pct_color(swap_pct))).percent(swap_pct.clamp(0.0, 100.0) as u16).label(format!("{} of {}", bytes(l.swap_used), bytes(l.swap_total))), left[3]);
        match &l.batt {
            Some(b) => {
                let mut label = format!("{:.0}% · {}", b.percent, b.state);
                if let Some(m) = b.minutes_left { label.push_str(&format!(" · {}h{:02}m", m / 60, m % 60)); }
                if let Some(h) = b.health_percent { label.push_str(&format!(" · health {h:.0}%")); }
                if let Some(c) = b.cycles { label.push_str(&format!(" · {c} cycles")); }
                f.render_widget(Gauge::default().block(Block::default().borders(Borders::ALL).title(" Battery ")).gauge_style(Style::default().fg(if b.percent < 20.0 { Color::Red } else { Color::Green })).percent(b.percent.clamp(0.0, 100.0) as u16).label(label), left[4]);
            }
            None => f.render_widget(Paragraph::new(" No battery (desktop or not readable)").block(Block::default().borders(Borders::ALL).title(" Battery ")), left[4]),
        }
        let core_lines: Vec<Line> = l.cores.chunks(2).enumerate().map(|(i, pair)| {
            let bar = |n: usize, v: f32| { let w = (v / 10.0).round().clamp(0.0, 10.0) as usize; format!("{n:>2} {:<10} {:>3.0}%", "█".repeat(w), v) };
            let mut s = bar(i * 2, pair[0]);
            if let Some(v) = pair.get(1) { s.push_str(&format!("   {}", bar(i * 2 + 1, *v))); }
            Line::from(s)
        }).collect();
        f.render_widget(Paragraph::new(core_lines).block(Block::default().borders(Borders::ALL).title(" Cores ")), left[5]);

        let right = Layout::default().direction(Direction::Vertical).constraints([Constraint::Length(6), Constraint::Min(4), Constraint::Length(8)]).split(cols[1]);
        let net_rows = Layout::default().direction(Direction::Horizontal).constraints([Constraint::Percentage(50), Constraint::Percentage(50)]).split(right[0]);
        let rx: Vec<u64> = l.rx_hist.iter().copied().collect();
        let tx: Vec<u64> = l.tx_hist.iter().copied().collect();
        f.render_widget(Sparkline::default().block(Block::default().borders(Borders::ALL).title(format!(" ↓ {} ", rate(l.rx_rate)))).data(&rx).style(Style::default().fg(Color::Green)), net_rows[0]);
        f.render_widget(Sparkline::default().block(Block::default().borders(Borders::ALL).title(format!(" ↑ {} ", rate(l.tx_rate)))).data(&tx).style(Style::default().fg(Color::Magenta)), net_rows[1]);
        let mut disk_lines: Vec<Line> = l.disks().iter().map(|d| {
            let used = 100.0 - d.available as f64 * 100.0 / d.total.max(1) as f64;
            let w = (used / 10.0).round().clamp(0.0, 10.0) as usize;
            Line::from(vec![Span::raw(format!("{:<18} ", d.mount.chars().take(18).collect::<String>())), Span::styled("█".repeat(w), Style::default().fg(pct_color(used))), Span::raw(format!("{} {:>3.0}%  {} free", "░".repeat(10 - w), used, bytes(d.available)))])
        }).collect();
        if !l.temps.is_empty() {
            disk_lines.push(Line::from(""));
            disk_lines.push(Line::from(Span::styled("Temperatures", Style::default().add_modifier(Modifier::BOLD))));
            for (name, t) in l.temps.iter().take(6) {
                disk_lines.push(Line::from(vec![Span::raw(format!("{:<28}", name.chars().take(28).collect::<String>())), Span::styled(format!("{t:>5.1} °C"), Style::default().fg(if *t > 90.0 { Color::Red } else if *t > 75.0 { Color::Yellow } else { Color::Reset }))]));
            }
        }
        f.render_widget(Paragraph::new(disk_lines).block(Block::default().borders(Borders::ALL).title(" Disks ")), right[1]);
        let mut top = l.procs.clone();
        top.sort_by(|a, b| b.cpu.partial_cmp(&a.cpu).unwrap_or(std::cmp::Ordering::Equal));
        let rows: Vec<Row> = top.iter().take(6).map(|p| Row::new(vec![Cell::from(p.name.chars().take(26).collect::<String>()), Cell::from(format!("{:>5.1}%", p.cpu)), Cell::from(bytes(p.memory))])).collect();
        f.render_widget(Table::new(rows, [Constraint::Min(16), Constraint::Length(7), Constraint::Length(9)]).header(Row::new(vec!["Busiest programs", "CPU", "Memory"]).style(Style::default().add_modifier(Modifier::BOLD))).block(Block::default().borders(Borders::ALL)), right[2]);
    }

    fn draw_health(&self, f: &mut Frame, area: Rect) {
        let probes = self.probes.lock().unwrap();
        if !probes.health_done {
            let dots = ".".repeat((self.started.elapsed().as_millis() / 400 % 4) as usize);
            f.render_widget(Paragraph::new(format!("\n  Checking this computer{dots}\n  (looking for updates can take a minute)")).block(Block::default().borders(Borders::ALL).title(" Health ")), area);
            return;
        }
        let s = health::summarize(&probes.health);
        let verdict = match health::exit_code(&s) {
            0 => Span::styled("Healthy.", Style::default().fg(Color::Green).add_modifier(Modifier::BOLD)),
            1 => Span::styled(format!("Mostly fine: {} thing(s) to look at.", s.warn), Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)),
            _ => Span::styled(format!("Needs attention: {} problem(s), {} warning(s).", s.fail, s.warn), Style::default().fg(Color::Red).add_modifier(Modifier::BOLD)),
        };
        let mut lines = vec![Line::from(vec![verdict, Span::styled(format!("   {} ok · {} warnings · {} problems", s.ok, s.warn, s.fail), Style::default().fg(Color::DarkGray))])];
        let q = self.filter.to_lowercase();
        let mut area_name = "";
        for f in probes.health.iter().filter(|f| q.is_empty() || format!("{} {} {}", f.area, f.title, f.detail).to_lowercase().contains(&q)) {
            if f.area != area_name {
                area_name = f.area;
                lines.push(Line::from(""));
                lines.push(Line::from(Span::styled(area_name, Style::default().add_modifier(Modifier::BOLD).fg(Color::Cyan))));
            }
            let (sym, st) = match f.status {
                health::Status::Ok => ("✓", Style::default().fg(Color::Green)),
                health::Status::Warn => ("!", Style::default().fg(Color::Yellow)),
                health::Status::Fail => ("✗", Style::default().fg(Color::Red)),
                _ => ("·", Style::default().fg(Color::DarkGray)),
            };
            lines.push(Line::from(vec![Span::styled(format!(" {sym} "), st), Span::raw(format!("{:<32}", f.title)), Span::raw(f.detail.clone())]));
            if !f.fix.is_empty() && f.status >= health::Status::Warn {
                lines.push(Line::from(Span::styled(format!("     → {}", f.fix), Style::default().fg(Color::DarkGray))));
            }
        }
        let visible = area.height.saturating_sub(2) as usize;
        let start = self.scroll.min(lines.len().saturating_sub(visible));
        f.render_widget(Paragraph::new(lines.into_iter().skip(start).collect::<Vec<_>>()).wrap(Wrap { trim: false }).block(Block::default().borders(Borders::ALL).title(" Health ")), area);
    }

    fn draw_procs(&self, f: &mut Frame, area: Rect) {
        let q = self.filter.to_lowercase();
        let mut p: Vec<_> = self.live.procs.iter().filter(|p| q.is_empty() || p.name.to_lowercase().contains(&q)).cloned().collect();
        match self.sort {
            Sort::Cpu => p.sort_by(|a, b| b.cpu.partial_cmp(&a.cpu).unwrap_or(std::cmp::Ordering::Equal)),
            Sort::Mem => p.sort_by(|a, b| b.memory.cmp(&a.memory)),
            Sort::Name => p.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase())),
        }
        let visible = area.height.saturating_sub(3) as usize;
        let start = self.scroll.min(p.len().saturating_sub(visible));
        let rows: Vec<Row> = p.iter().skip(start).take(visible).map(|p| Row::new(vec![Cell::from(p.pid.to_string()), Cell::from(p.name.clone()), Cell::from(format!("{:>5.1}%", p.cpu)), Cell::from(bytes(p.memory))])).collect();
        let s = |name: &str, on: bool| if on { format!("{name} ▼") } else { name.to_string() };
        let header = Row::new(vec![s("PID", false), s("Name (n)", self.sort == Sort::Name), s("CPU (c)", self.sort == Sort::Cpu), s("Memory (m)", self.sort == Sort::Mem)]).style(Style::default().add_modifier(Modifier::BOLD));
        f.render_widget(Table::new(rows, [Constraint::Length(8), Constraint::Min(20), Constraint::Length(10), Constraint::Length(12)]).header(header).block(Block::default().borders(Borders::ALL).title(format!(" {} processes ", p.len()))), area);
    }

    fn draw_items(&self, f: &mut Frame, area: Rect, tab: usize) {
        let probes = self.probes.lock().unwrap().clone();
        let (items, intro) = match tab {
            3 => (&probes.codes, "The computer's own \"fault codes\": crash reports, kernel panics, failed services and logged errors."),
            4 => (&probes.settings, "Security, update, power, sharing and hidden settings. Yellow = worth a look."),
            5 => (&probes.startup, "Everything that starts by itself at login or boot."),
            _ => (&probes.hardware, "What is inside this computer."),
        };
        if !probes.done {
            let dots = ".".repeat((self.started.elapsed().as_millis() / 400 % 4) as usize);
            f.render_widget(Paragraph::new(format!("\n  Reading the system{dots}")).block(Block::default().borders(Borders::ALL)), area);
            return;
        }
        let q = self.filter.to_lowercase();
        let mut lines: Vec<Line> = vec![Line::from(Span::styled(intro, Style::default().fg(Color::DarkGray))), Line::from("")];
        let mut group = String::new();
        let keyw = items.iter().map(|i| i.key.chars().count()).max().unwrap_or(10).min(42);
        for it in items.iter().filter(|i| q.is_empty() || format!("{} {} {}", i.group, i.key, i.value).to_lowercase().contains(&q)) {
            if it.group != group {
                group = it.group.clone();
                lines.push(Line::from(""));
                lines.push(Line::from(Span::styled(group.clone(), Style::default().add_modifier(Modifier::BOLD).fg(Color::Cyan))));
            }
            let mark = match it.level { Level::Warn => "! ", Level::Ok => "✓ ", Level::Info => "  " };
            lines.push(Line::from(vec![Span::styled(mark, level_style(it.level)), Span::raw(format!("{:<keyw$}  ", it.key.chars().take(keyw).collect::<String>())), Span::styled(it.value.clone(), level_style(it.level))]));
        }
        let visible = area.height.saturating_sub(2) as usize;
        let start = self.scroll.min(lines.len().saturating_sub(visible));
        let shown: Vec<Line> = lines.into_iter().skip(start).collect();
        f.render_widget(Paragraph::new(shown).wrap(Wrap { trim: false }).block(Block::default().borders(Borders::ALL).title(format!(" {} ", TABS[tab]))), area);
    }

    /// Returns false to quit.
    fn key(&mut self, code: KeyCode, mods: KeyModifiers) -> bool {
        if self.typing {
            match code {
                KeyCode::Enter => self.typing = false,
                KeyCode::Esc => { self.typing = false; self.filter.clear(); }
                KeyCode::Backspace => { self.filter.pop(); }
                KeyCode::Char(c) => self.filter.push(c),
                _ => {}
            }
            self.scroll = 0;
            return true;
        }
        match code {
            KeyCode::Char('q') | KeyCode::Esc => return false,
            KeyCode::Char('c') if mods.contains(KeyModifiers::CONTROL) => return false,
            KeyCode::Char(d @ '1'..='7') => { self.tab = d as usize - '1' as usize; self.scroll = 0; self.filter.clear(); }
            KeyCode::Tab | KeyCode::Right => { self.tab = (self.tab + 1) % TABS.len(); self.scroll = 0; self.filter.clear(); }
            KeyCode::BackTab | KeyCode::Left => { self.tab = (self.tab + TABS.len() - 1) % TABS.len(); self.scroll = 0; self.filter.clear(); }
            KeyCode::Down | KeyCode::Char('j') => self.scroll += 1,
            KeyCode::Up | KeyCode::Char('k') => self.scroll = self.scroll.saturating_sub(1),
            KeyCode::PageDown => self.scroll += 15,
            KeyCode::PageUp => self.scroll = self.scroll.saturating_sub(15),
            KeyCode::Home => self.scroll = 0,
            KeyCode::Char('/') => { self.typing = true; self.filter.clear(); }
            KeyCode::Char('c') if self.tab == 2 => self.sort = Sort::Cpu,
            KeyCode::Char('m') if self.tab == 2 => self.sort = Sort::Mem,
            KeyCode::Char('n') if self.tab == 2 => self.sort = Sort::Name,
            KeyCode::Char('r') if self.tab == 1 || self.tab >= 3 => { self.started = Instant::now(); self.start_probes(); }
            _ => {}
        }
        true
    }
}

fn dashboard() -> Result<()> {
    let mut app = App { live: Live::new(), probes: Arc::new(Mutex::new(Probes::default())), tab: 0, scroll: 0, sort: Sort::Cpu, filter: String::new(), typing: false, started: Instant::now() };
    std::thread::sleep(Duration::from_millis(250));
    app.live.refresh();
    app.start_probes();
    let mut terminal = ratatui::init();
    let mut last = Instant::now();
    let result = (|| -> Result<()> {
        loop {
            terminal.draw(|f| app.draw(f))?;
            if event::poll(Duration::from_millis(200))? {
                if let Event::Key(k) = event::read()? {
                    if k.kind == KeyEventKind::Press && !app.key(k.code, k.modifiers) {
                        return Ok(());
                    }
                }
            }
            if last.elapsed() >= Duration::from_secs(1) {
                app.live.refresh();
                last = Instant::now();
            }
        }
    })();
    ratatui::restore();
    result
}

fn snapshot(as_json: bool) -> Result<()> {
    let mut l = Live::new();
    std::thread::sleep(Duration::from_millis(1000));
    l.refresh();
    let p = gather(hardware_from_live(&l));
    let checks = health::run_all(true);
    let mut top = l.procs.clone();
    top.sort_by(|a, b| b.cpu.partial_cmp(&a.cpu).unwrap_or(std::cmp::Ordering::Equal));
    top.truncate(10);
    if as_json {
        let (host, os, kernel, up) = l.host();
        println!("{}", serde_json::to_string_pretty(&json!({
            "tool": "stark-obd", "version": env!("CARGO_PKG_VERSION"),
            "host": host, "os": os, "kernel": kernel, "uptime_s": up,
            "live": { "cpu_percent": l.cpu, "load": l.load(), "memory_used": l.mem_used, "memory_total": l.mem_total, "swap_used": l.swap_used, "swap_total": l.swap_total,
                      "net_rx_per_s": l.rx_rate, "net_tx_per_s": l.tx_rate, "battery": l.batt, "temperatures_c": l.temps, "top_processes": top },
            "health": { "summary": health::summarize(&checks), "findings": checks }, "disks": l.disks(), "codes": p.codes, "settings": p.settings, "startup": p.startup, "hardware": p.hardware,
        }))?);
        return Ok(());
    }
    let (host, os, _, up) = l.host();
    println!("Stark OBD snapshot · {host} · {os} · up {}\n", duration(up));
    println!("CPU {:.0}% · memory {} of {} · swap {} · ↓ {} ↑ {}", l.cpu, bytes(l.mem_used), bytes(l.mem_total), bytes(l.swap_used), rate(l.rx_rate), rate(l.tx_rate));
    if let Some(b) = &l.batt {
        println!("Battery {:.0}% ({}){}{}", b.percent, b.state, b.health_percent.map(|h| format!(" · health {h:.0}%")).unwrap_or_default(), b.cycles.map(|c| format!(" · {c} cycles")).unwrap_or_default());
    }
    println!("Busiest: {}", top.iter().take(5).map(|p| format!("{} {:.0}%", p.name, p.cpu)).collect::<Vec<_>>().join(", "));
    println!("\n== HEALTH");
    for f in &checks {
        println!("  {} {:<32} {}", f.status.symbol(), f.title, f.detail);
        if !f.fix.is_empty() && f.status >= health::Status::Warn { println!("      → {}", f.fix); }
    }
    for (title, items) in [("CODES", &p.codes), ("SETTINGS", &p.settings), ("STARTUP", &p.startup), ("HARDWARE", &p.hardware)] {
        println!("\n== {title}");
        let mut g = String::new();
        for it in items {
            if it.group != g { g = it.group.clone(); println!("\n{g}"); }
            let mark = match it.level { Level::Warn => "!", Level::Ok => "✓", Level::Info => " " };
            println!("  {mark} {:<36} {}", it.key, it.value);
        }
    }
    Ok(())
}

fn check(as_json: bool, quick: bool, problems: bool, no_color: bool) -> Result<()> {
    let color = !no_color && !as_json && std::io::IsTerminal::is_terminal(&std::io::stdout()) && std::env::var_os("NO_COLOR").is_none();
    if !as_json && std::io::IsTerminal::is_terminal(&std::io::stderr()) {
        eprintln!("Checking this computer{}…", if quick { "" } else { " (looking for updates can take a minute; --quick skips it)" });
    }
    let findings = health::run_all(quick);
    let s = health::summarize(&findings);
    let code = health::exit_code(&s);
    let (host, _, _, _) = Live::host_only();
    let shown: Vec<_> = findings.into_iter().filter(|f| !problems || f.status >= health::Status::Warn).collect();
    if as_json {
        println!("{}", serde_json::to_string_pretty(&json!({ "tool": "stark-obd check", "version": env!("CARGO_PKG_VERSION"), "host": host, "summary": s, "findings": shown }))?);
        std::process::exit(code);
    }
    let paint = |c: &str, t: &str| if color { format!("\x1b[{c}m{t}\x1b[0m") } else { t.to_string() };
    println!("\n{}  {}", paint("1", "Stark OBD · health check"), paint("2", &host));
    let mut area = "";
    for f in &shown {
        if f.area != area { area = f.area; println!("\n{}", paint("1", area)); }
        let sym = match f.status { health::Status::Ok => paint("32", "✓"), health::Status::Warn => paint("33", "!"), health::Status::Fail => paint("31", "✗"), _ => paint("2", f.status.symbol()) };
        println!("  {sym} {:<30} {}", f.title, f.detail);
        if !f.fix.is_empty() && f.status >= health::Status::Warn { println!("    {} {}", paint("2", "→"), f.fix); }
    }
    let verdict = match code { 0 => paint("32", "Healthy."), 1 => paint("33", &format!("Mostly fine: {} thing(s) to look at.", s.warn)), _ => paint("31", &format!("Needs attention: {} problem(s), {} warning(s).", s.fail, s.warn)) };
    println!("\n{verdict}  {}\n", paint("2", &format!("{} ok · {} warnings · {} problems", s.ok, s.warn, s.fail)));
    std::process::exit(code);
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.cmd {
        None | Some(Cmd::Live) => {
            if !std::io::IsTerminal::is_terminal(&std::io::stdout()) {
                return snapshot(false);
            }
            dashboard()
        }
        Some(Cmd::Snapshot { json }) => snapshot(json),
        Some(Cmd::Check { json, quick, problems, no_color }) => check(json, quick, problems, no_color),
    }
}
