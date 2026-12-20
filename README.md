# Stark OBD

**On-board diagnostics for your computer.**

A car has an OBD port: plug in a scanner and you see live engine data, fault codes and settings. Stark OBD is that scanner for your laptop. One command opens a live dashboard in your terminal that shows what your operating system is really doing, and lets you dig deeper. It also runs a plain-English health check that says what is wrong and how to fix it (this was Stark Doctor, now built in).

```
 STARK OBD   office-mac · macOS 26.5 · up 10d 3h
 1 Live  2 Health  3 Processes  4 Codes  5 Settings  6 Startup  7 Hardware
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
| **2 Health** | A health check with a verdict and a one-line fix for every warning: disk encryption, firewall, app checks, free space, backups, updates, network, admin accounts, battery and more |
| **3 Processes** | Every running program, sortable by CPU, memory or name, searchable |
| **4 Codes** | The computer's own "fault codes": crashes, hangs, kernel panics, out-of-memory events, heavy CPU or disk use, failed services and logged errors |
| **5 Settings** | Security (disk encryption, firewall, app checks, MDM), updates, power and sleep, backups, hidden Finder settings and open network ports, in one list. Yellow means worth a look |
| **6 Startup** | Everything that starts by itself: login agents, background daemons, services, startup programs |
| **7 Hardware** | Model, processor, memory, graphics, disks, network adapters (MAC and IP) and battery |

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
stark-obd check               # health check: what is wrong and how to fix it
stark-obd check --problems    # …only the warnings and problems
stark-obd check --quick       # …without looking for updates (that can take a minute)
stark-obd snapshot            # everything once, as text (for an email or ticket)
stark-obd snapshot --json     # everything once, as JSON (for scripts and monitoring)
```

`stark-obd check` exits with `0` when healthy, `1` with warnings and `2` with problems, so it fits in scripts and monitoring. Add `--json` for a machine-readable report with a stable `id` per check (for example `security.filevault`). `stark-obd doctor` does the same.

**What the health check covers**

| Area | macOS | Linux | Windows |
|---|---|---|---|
| Security | FileVault, firewall, Gatekeeper, System Integrity Protection | Firewall, disk encryption, SSH password and root login | Firewall, Defender, BitLocker, User Account Control |
| Storage | Free space, Time Machine | Free space | Free space |
| Updates | Waiting macOS and app updates | Waiting packages and security updates, restart needed | Virus definitions, restart needed |
| Accounts | Admin accounts, automatic login | Accounts with sudo | Administrator accounts |
| Health | Battery condition, time since restart | Memory, CPU load, failed services, time since restart | Time since restart |
| Network | Internet connection and name lookup (DNS) on every system | | |

**Keys in the dashboard**

| Key | Does |
|---|---|
| `1`–`7`, `Tab`, `←` `→` | Switch tabs |
| `↑` `↓`, `PgUp` `PgDn`, `Home` | Scroll |
| `/` | Filter the current tab (type, then `Enter`; `Esc` clears) |
| `c` `m` `n` | Sort processes by CPU, memory or name |
| `r` | Run the health check and read settings, startup items and codes again |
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
