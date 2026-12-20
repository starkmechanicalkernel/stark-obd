# Stark OBD

**On-board diagnostics for your computer.**

A car has an OBD port: plug in a scanner and you see live engine data, fault codes and settings. Stark OBD is that scanner for your laptop. One command opens a live dashboard in your terminal that shows what your operating system is really doing, and lets you dig deeper.

```
 STARK OBD   office-mac · macOS 26.5 · up 10d 3h
 1 Live   2 Processes   3 Codes   4 Settings   5 Startup   6 Hardware
┌ CPU · load 1.92 1.75 1.60 ──────────────┐┌ ↓ 1.2 MB/s ──────┐┌ ↑ 84 kB/s ───────┐
│████████████          31%                ││ ▂▃▅▇▅▃▂▁▂▃▅▆▇▆▅▃ ││ ▁▁▂▁▁▃▁▁▁▂▁▁▁▁▂▁ │
└─────────────────────────────────────────┘└──────────────────┘└──────────────────┘
┌ Memory ─────────────────────────────────┐┌ Disks ──────────────────────────────┐
│███████████████████  11.8 GB of 17.2 GB  ││ /         ████████░░  89%  25 GB free│
└─────────────────────────────────────────┘│ Temperatures                        │
┌ Battery ────────────────────────────────┐│ CPU die                     52.0 °C │
│██████████████████████ 100% · full · health 100% · 84 cycles                   │
```

| Tab | What you see |
|---|---|
| **1 Live** | CPU (total, per core and history), load, memory, swap, battery (charge, health, cycles, time left), network up/down, disks, temperatures and the busiest programs, updating every second |
| **2 Processes** | Every running program, sortable by CPU, memory or name, searchable |
| **3 Codes** | The computer's own "fault codes": crashes, hangs, kernel panics, out-of-memory events, heavy CPU or disk use, failed services and logged errors |
| **4 Settings** | Security (disk encryption, firewall, app checks, MDM), updates, power and sleep, backups, hidden Finder settings and open network ports, in one list. Yellow means worth a look |
| **5 Startup** | Everything that starts by itself: login agents, background daemons, services, startup programs |
| **6 Hardware** | Model, processor, memory, graphics, disks, network adapters (MAC and IP) and battery |

- **macOS, Linux and Windows.** One small program, nothing to install.
- **Read-only.** It looks and never changes anything. No admin rights needed; a few settings show more with `sudo` or as administrator.
- **Private.** Nothing leaves your computer.

Made by [Stark Mechanical Kernel (StarkMK)](https://starkmk.com). Free and open source under the Apache License 2.0; see [Credit and licence](#credit-and-licence).

## Install

```sh
curl -fsSL https://raw.githubusercontent.com/starkmechanicalkernel/stark-obd/main/install.sh | sh
```

**Windows:** download the `.zip` from the [releases page](https://github.com/starkmechanicalkernel/stark-obd/releases), unpack it and run `stark-obd.exe` in Windows Terminal.

## Use

```sh
stark-obd                     # the live dashboard
stark-obd snapshot            # everything once, as text (for an email or ticket)
stark-obd snapshot --json     # everything once, as JSON (for scripts and monitoring)
```

**Keys in the dashboard**

| Key | Does |
|---|---|
| `1`–`6`, `Tab`, `←` `→` | Switch tabs |
| `↑` `↓`, `PgUp` `PgDn`, `Home` | Scroll |
| `/` | Filter the current tab (type, then `Enter`; `Esc` clears) |
| `c` `m` `n` | Sort processes by CPU, memory or name |
| `r` | Read settings, startup items and codes again |
| `q` | Quit |

## Where the codes come from

| System | Sources |
|---|---|
| macOS | Diagnostic reports in `~/Library/Logs/DiagnosticReports` and `/Library/Logs/DiagnosticReports`: crashes, hangs, kernel panics, Jetsam (out-of-memory) events and CPU/disk resource reports. Apple's analytics files are skipped. |
| Linux | Failed systemd services, errors in the journal since boot (`journalctl -p err`), core dumps (`coredumpctl`) |
| Windows | Critical and error events in the System and Application event logs |

## Credit and licence

Stark OBD is free and open source under the **[Apache License 2.0](LICENSE)**.
Copyright © 2026 Stark Mechanical Kernel (StarkMK).

You may use it, change it and ship it, also commercially. In return, **you must credit StarkMK**: keep the [`NOTICE`](NOTICE) file and the copyright lines with every copy you share, changed or not, and say so in files you change (Apache License 2.0, section 4). If you build it into your own product, we ask you to show "Stark OBD by StarkMK — https://starkmk.com" in its about or credits screen.

Questions, bugs and ideas: open an issue on [GitHub](https://github.com/starkmechanicalkernel/stark-obd/issues) or write through [starkmk.com/contact](https://starkmk.com/contact/).
