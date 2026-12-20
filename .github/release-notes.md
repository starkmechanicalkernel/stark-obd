**Stark OBD** — on-board diagnostics for your computer: a live terminal dashboard to see and dig into what your OS is doing (CPU, memory, battery, disks, network, processes, fault codes, settings, startup items and hardware) plus a plain-English health check with fixes (formerly Stark Doctor). macOS, Linux and Windows. By [StarkMK](https://starkmk.com).

### Install (macOS and Linux)

```sh
curl -fsSL https://raw.githubusercontent.com/starkmechanicalkernel/stark-obd/main/install.sh | sh
```

**Windows:** download the `.zip` below, unpack it and run `stark-obd.exe` in Windows Terminal.

Then run `stark-obd`. Health check: `stark-obd check`. One-off report: `stark-obd snapshot` (or `--json`).

Every download is listed with its SHA-256 checksum in `SHA256SUMS.txt`; the installer checks it for you.
