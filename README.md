# Disk Enclosure Monitor

Terminal dashboard for Linux SES disk enclosures. It auto-discovers the
enclosure with the most slots, maps each bay through sysfs, and reads SMART
health, firmware, self-test history, lifetime workload, link diagnostics,
temperature, media errors, ZFS state, and SES enclosure sensors.

## Build and run

```sh
make
sudo ./enclosure-monitor
```

Press `i` and enter a bay number to display detailed drive identity, SMART
counters, and a plain-language assessment below the enclosure. The selection
remains visible across refreshes and terminal resizes. Press `r` to refresh
immediately or `q` to quit. The default automatic refresh interval is 30
seconds:

```sh
sudo ./enclosure-monitor --interval 60
```

For a non-interactive snapshot:

```sh
sudo ./enclosure-monitor --once
```

Display the installed application version:

```sh
enclosure-monitor --version
```

Validate daemon configuration without scanning hardware or sending mail:

```sh
sudo enclosure-monitor --check-config
```

## Daemon and email alerts

Daemon mode runs in the foreground for systemd, checks every populated
enclosure, and logs lifecycle events to the journal:

```sh
sudo ./enclosure-monitor --daemon
```

The daemon sends a consolidated email when a configured condition is first
detected, changes severity or monitored counters, or recovers. Unresolved
alerts are repeated after
`reminder_interval`; set it to `0` to disable reminders. Alert state is
persisted in `/var/lib/enclosure-monitor/daemon-state.tsv`, so restarting the
service does not resend unchanged problems. `mail_timeout` bounds delivery so
a stuck transport cannot stop health checks or delay service shutdown
indefinitely.

This host's existing SMART mail route is reused. Mail is submitted directly to
the sendmail-compatible interface without a shell:

```ini
mail_to=root
sendmail_path=/usr/local/sbin/m365-sendmail
```

This is the same Microsoft 365 wrapper used by `smartd` through
`/usr/bin/mail`; it maps `root` to the configured administrator address. Test
delivery after configuring the service:

```sh
sudo ./enclosure-monitor --test-email
```

Install and start the supplied systemd unit:

```sh
sudo install -m 0755 enclosure-monitor /usr/local/sbin/enclosure-monitor
sudo install -m 0644 enclosure-monitor.service \
  /etc/systemd/system/enclosure-monitor.service
sudo install -m 0644 enclosure-monitor.conf.example \
  /etc/enclosure-monitor.conf
sudo install -D -m 0644 README.md \
  /usr/local/share/doc/enclosure-monitor/README.md
sudo systemctl daemon-reload
sudo systemctl enable --now enclosure-monitor.service
```

The service remains in the foreground, handles `SIGTERM` cleanly, monitors all
discovered populated enclosures, and writes operational messages to
`journalctl -u enclosure-monitor.service`.

Only one daemon instance can hold the state lock. The service reports readiness
and watchdog heartbeats to systemd, reloads configuration on `SIGHUP` or
`systemctl reload enclosure-monitor`, and immediately rescans after relevant
kernel block, SCSI, enclosure, or SAS hot-plug events.

### Debian package

Install a locally built package, review the conffile, test mail, and then
explicitly enable the service:

```sh
sudo apt install ./enclosure-monitor_1.1.1_amd64.deb
sudo editor /etc/enclosure-monitor.conf
sudo enclosure-monitor --test-email
sudo systemctl enable --now enclosure-monitor.service
```

Package installation intentionally does not enable or start the daemon.

## Controls

| Key | Action |
|---|---|
| Arrow keys | Select a bay and show its details |
| `i` | Select a bay by number |
| `d` | Toggle the selected drive's details |
| `a` | Toggle the alert summary, hidden by default |
| `l` | Toggle the selected bay's locate LED after confirmation |
| `p` | Toggle the selected bay's slot power after confirmation |
| `t` | Start a short or long SMART test after confirmation |
| `h` | Switch between the drive view and hardware-only view |
| `e` | Toggle matching journal events from the last 24 hours |
| `w` | Toggle the guided ZFS replacement workflow |
| `f` | Toggle all drives or problems-only filtering |
| `s` | Sort by bay, severity, or temperature |
| `n` | Switch to the next populated enclosure |
| `r` | Refresh disk information immediately |
| `q` | Quit |

The dashboard correlates drive WWNs with ZFS pool and vdev membership. Detailed
views include ZFS state and error counters, SMART test status, enclosure state,
drive interface, and 24-hour temperature and media-error trends. ATA/SATA
drives report native ATA SMART attributes; SAS drives report VPD identity,
grown defects, power-on time, start/stop cycles, and SCSI read/write/verify
error counters. Both interfaces report firmware, sector geometry, form factor,
rotation rate, provisioning, workload statistics, temperature limits and
retained peaks, and self-test history. Firmware revisions are compared across
matching drive models and mismatches appear as alerts.

Slot power control uses the kernel SES driver's per-slot `power_status`
interface and verifies the enclosure-reported state after each write. Powering
off a drive makes it immediately unavailable; an ONLINE ZFS member receives an
explicit high-risk confirmation because the operation immediately degrades its
pool. Power-on remains available for an empty or currently powered-off bay.

The hardware panel reports enclosure and HBA firmware, HBA chip and driver
identity, SAS address, PCI location and IDs, negotiated and maximum PCIe link
width/speed, queue resources, controller resets/recovery, PCIe AER counters,
SES page-level status flags, enclosure identity, and component fault counts.
Power supplies include serial, part and firmware inventory; controllers
include serial, part, firmware and bootloader inventory. Individual fans,
voltage/current sensors, alarms and SFF-8088 connectors include their
standards-based status and fault indicators. Each SES SAS module is
listed with its Linux expander name, vendor/product identity, revision, active
path, SES status, PHY count, and SAS address. These module records are also
included in JSON exports. A reduced PCIe link width is shown explicitly.
Installed temperature sensors are listed individually
with their SES names, values, configured low/high warning and critical
thresholds, status, and over/under-temperature flags; the same records are
included in JSON exports and enclosure-fault emails. Native SAS drive details
show each target port, local and attached expander addresses, attached PHY,
link rate and counters, plus background media-scan progress/count and power
condition transitions. SAS details also include negotiated link rate, invalid
DWORDs, disparity errors, synchronization losses, and PHY resets.
Hardware mode hides the drive cards and all drive-related panels so the full
hardware inventory has the terminal to itself. Press `h` again to restore the
drive view without changing its selection, filters, or panel visibility.
HBA width, reset, and PCIe AER samples are retained in
`/var/lib/enclosure-monitor/hba-history.csv`; the panel shows 24-hour deltas.

## History and alerts

Samples are written every five minutes to
`/var/lib/enclosure-monitor/history.csv` and retained for 90 days. Health-state
changes are displayed in the dashboard and written to the system journal.
Daemon mode additionally sends stateful email notifications.

## Export

Produce snapshots for scripts and monitoring systems:

```sh
sudo ./enclosure-monitor --export json
sudo ./enclosure-monitor --export csv
```

## Threshold configuration

The optional `/etc/enclosure-monitor.conf` supports:

```ini
warn_reallocated=1
crit_pending=1
warn_uncorrectable=1
warn_temperature=45
crit_temperature=55

daemon_interval=300
reminder_interval=86400
mail_timeout=30
notify_warning=true
notify_critical=true
notify_unknown=false
notify_firmware_mismatch=true
notify_enclosure_fault=true
notify_hba_fault=true
notify_self_test=true
expected_hba_pcie_width=0
short_test_interval_days=0
long_test_interval_days=0
self_test_hour=2
mail_to=root
sendmail_path=/usr/local/sbin/m365-sendmail
```

Use another file with `--config PATH`. An example is included as
`enclosure-monitor.conf.example`. `--interval` overrides `daemon_interval`
when explicitly supplied.

Warning and critical drive states use the configured numeric thresholds plus
SMART overall health, SES slot status, and ZFS state/error counters. Firmware
and enclosure-component alerts can be enabled independently. Unknown SMART
states are disabled by default to avoid noisy notifications for unsupported
devices.

An expected HBA PCIe width of `0` disables width alerts. Automatic SMART tests
are also disabled by default. When enabled, the daemon starts at most one due
test per scan during `self_test_hour`, skips unhealthy or already-testing
drives, remembers schedules across restarts, and reports changed completion
results.

The dashboard immediately responds to terminal resize events. It uses up to six
columns of bay cards, reflows to fewer columns as the terminal narrows, and
falls back to a table when only one card would fit. Resizing redraws cached
information without rereading every disk. Bay numbers shown on screen are the
one-based front-panel equivalents of the enclosure's zero-based SES slot
numbers.

## Requirements

- Linux with SES enclosure support exposed under `/sys/class/enclosure`
- Root access for complete SMART information
- Runtime libraries: `libatasmart`, `libzfs`, and `libsystemd`
- Build tools: a C11 compiler, Make, and pkg-config
- Build headers: `libatasmart-dev`, `libzfslinux-dev`, and `libsystemd-dev`

Run hardware-free parser and daemon-support tests with `make test`. Protocol
decoding is separated into reusable drive and SES parser modules, while daemon
locking, systemd notification, watchdog, and uevent handling live in the
daemon-support module.

SMART, ZFS, journal, SES, locate-LED, and slot-power access use library or kernel
interfaces directly. Interactive and export modes do not execute command-line
monitoring tools. Daemon email delivery executes only the configured
sendmail-compatible transport directly, without invoking a shell; on this
system that reuses the existing Microsoft 365 wrapper used by `smartd`.
Undocumented vendor-specific SES pages are deliberately not decoded.
