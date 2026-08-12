# AGENTS.md

## Scope

These instructions apply to the entire repository.

## Project overview

`enclosure-monitor` is a Linux C11 application for monitoring SES disk
enclosures. It provides:

- A responsive interactive terminal dashboard.
- ATA/SATA SMART and native SAS/SCSI health reporting.
- Physical enclosure bay mapping and SES sensor status.
- ZFS pool and vdev correlation.
- JSON and CSV snapshot exports.
- A foreground daemon for systemd with stateful email notifications.
- Debian packaging.

The application normally requires root privileges for complete drive and
enclosure data.

## Architecture and dependencies

- Read SMART data through `libatasmart` and direct kernel `SG_IO`.
- Read ZFS state through `libzfs`.
- Read journal events through `libsystemd`.
- Read enclosure mappings and hardware identity through sysfs and SES.
- Support both ATA/SATA and native SAS drives.
- Do not replace native interfaces with calls to tools such as `smartctl`,
  `zpool`, `journalctl`, or `sg_*`.
- Interactive and export modes must not launch external processes.
- Daemon email delivery may execute only the configured
  sendmail-compatible transport directly, without a shell.
- On the deployment host, mail uses
  `/usr/local/sbin/m365-sendmail`, the same Microsoft 365 wrapper used by
  `smartd`.

Required development libraries are `libatasmart`, `libsystemd`, and `libzfs`.

## Build and validation

Build with warnings treated as errors:

```sh
make clean
make CFLAGS='-O2 -std=c11 -Wall -Wextra -Wpedantic -Werror'
```

Use the smallest relevant checks for a change. Common checks include:

```sh
./enclosure-monitor --version
./enclosure-monitor --help
sudo ./enclosure-monitor --export json | jq .
sudo ./enclosure-monitor --export csv
sudo ./enclosure-monitor --test-email
sudo ./enclosure-monitor --check-config
make test
```

Do not send a real test email unless mail delivery is part of the requested
change. Use a non-delivering test transport when validating argument handling
or alert lifecycle behavior.

When changing daemon behavior, cover:

- First detection.
- Severity changes.
- Recovery.
- Reminder timing.
- State persistence across restarts.
- Mail transport failure and timeout.
- Clean `SIGTERM` handling.
- Transient enclosure scan failure without false recoveries.
- SIGHUP reload, watchdog heartbeat, lock contention, and hot-plug rescans.

## Behavioral requirements

- Preserve terminal resize responsiveness in both growth and shrinkage.
- Keep bay cards aligned at every supported terminal width.
- Treat front-panel bay numbers as one-based and SES slot numbers as
  zero-based.
- Preserve ATA and SAS-specific identity and health handling.
- Keep operational actions, including locate LEDs and self-tests, behind
  explicit user confirmation.
- Keep daemon notification state in
  `/var/lib/enclosure-monitor/daemon-state.tsv`.
- Keep retained samples in `/var/lib/enclosure-monitor/history.csv`.
- Never auto-enable or auto-start the packaged systemd service.
- Do not weaken the systemd sandbox without a concrete runtime requirement.
- Do not log credentials, OAuth tokens, or message contents containing
  sensitive information.

## Configuration

The installed conffile is `/etc/enclosure-monitor.conf`; the source template
is `enclosure-monitor.conf.example`.

- Parse settings strictly and reject unknown or malformed values.
- Existing configuration keys must remain backward compatible.
- New notification conditions must be independently configurable.
- Configuration defaults should avoid noisy alerts and unsafe actions.
- `mail_to` contains comma-separated envelope recipients without display
  names.

## Versioning

`VERSION` is the application version used by the Makefile and `--version`.
For a release, update all of:

1. `VERSION`
2. `debian/changelog`
3. The version in `enclosure-monitor.8`
4. Package filenames documented in `README.md`

Use semantic patch releases for fixes and small additions unless a change
warrants a minor or major release.

## Debian packaging

Build and lint a package with:

```sh
dpkg-buildpackage --no-sign -b
lintian --display-info --pedantic ../enclosure-monitor_*_amd64.changes
```

The package must:

- Install the binary as `/usr/sbin/enclosure-monitor`.
- Install `/etc/enclosure-monitor.conf` as a conffile.
- Install the service under `/usr/lib/systemd/system`.
- Install the manual page and README.
- Generate runtime library dependencies with `dpkg-shlibdeps`.
- Preserve configuration during upgrades.
- Remain disabled and stopped after a fresh installation.

After installing an updated package on the deployment host, restart the
already-enabled service so it runs the new binary.

## Code style

- Use C11 and retain clean `-Wall -Wextra -Wpedantic -Werror` builds.
- Prefer small, explicit helpers and bounded buffers.
- Check truncation, allocation, I/O, subprocess, and protocol errors.
- Avoid broad recovery paths or silent fallbacks.
- Keep signal handlers async-signal-safe.
- Do not introduce unnecessary dependencies.
- Keep comments limited to non-obvious protocol or hardware behavior.

## Repository hygiene

- Do not commit compiled binaries, Debian build directories, packages,
  build information, or debug packages.
- Never commit credentials or host OAuth configuration.
- Keep documentation synchronized with behavior and command-line options.
- Include the Copilot co-author trailer in commits created with Copilot:

```text
Co-authored-by: Copilot <223556219+Copilot@users.noreply.github.com>
```
