# OpenSCAP content for Arch Linux

The [SCAP Security Guide](https://github.com/ComplianceAsCode/content) has no
content for Arch Linux, so PatchMon's OpenSCAP scans fail on Arch hosts with
"Some compliance tools failed to install". This folder builds an Arch datastream,
`ssg-arch-ds.xml`, with CIS-style rules adapted from the SSG CIS Server profiles
for Debian 13 and Ubuntu 24.04. The PatchMon server serves it to Arch agents the
same way it serves upstream content to other distributions.

| Profile (shown in PatchMon) | Rules | Based on |
| --- | --- | --- |
| `level1_server` - CIS-style Arch Linux Level 1 - Server (adapted) | 154 | CIS Debian/Ubuntu Level 1 Server |
| `level2_server` - CIS-style Arch Linux Level 2 - Server (adapted) | 172 | Level 1 plus Level 2 rules |

Rule groups: filesystem and kernel modules, pacman and boot, sysctl, banners,
services, network, SSH server, sudo/PAM/accounts, file permissions, journald
and auditd, and known vulnerabilities from [arch-audit](https://gitlab.com/ilpianista/arch-audit).

## Files

| File | Purpose |
| --- | --- |
| `rules/arch.yml` | Rule definitions: the file you edit. |
| `build.py` | Generates the XCCDF and OVAL files and wraps them in `ssg-arch-ds.xml`. |
| `ssg-arch-ds.xml` | Built datastream, mounted into the server by `docker-compose.yml`. Committed. |
| `NOTICE` | ComplianceAsCode license and attribution, and the CIS trademark notice. |
| `arch-audit/` | Script, systemd service/timer and pacman hook that write arch-audit reports for the vulnerability rules. |

`ssg-arch-xccdf.xml` and `ssg-arch-oval.xml` are intermediate build output and
are git-ignored.

## Set up an Arch host

1. Install the OpenSCAP scanner and the Python module that `oscap-docker` needs:

   ```bash
   sudo pacman -S --needed openscap python-docker
   ```

2. Install the arch-audit report service (it also installs `arch-audit`):

   ```bash
   sudo ./scap/arch-audit/install.sh
   ```

   This writes `/var/lib/arch-audit/report.txt` and `upgradable.txt`. The reports
   are refreshed daily by `arch-audit-report.timer` and after every pacman transaction.

3. In PatchMon, turn on compliance (OpenSCAP) for the host. The agent downloads
   `ssg-arch-ds.xml` from the server, reports the status as **ready**, and runs
   the `level1_server` scan on its schedule. You can pick `level2_server` for an
   on-demand scan.

## Change the rules

1. Edit `rules/arch.yml`. The header comment lists the check types, and
   `build.py` implements them.
2. Build and validate (needs `python-yaml` and `openscap`):

   ```bash
   python3 scap/build.py
   ```

   ```text
   rules: 172  profiles: {'level1_server': 154, 'level2_server': 172}
   ...
   wrote .../scap/ssg-arch-ds.xml
   ```

3. Optionally, test locally before deploying:

   ```bash
   sudo oscap xccdf eval --profile xccdf_org.patchmon.cis-arch_profile_level1_server \
     --report /tmp/arch-report.html scap/ssg-arch-ds.xml
   ```

4. Restart the server so it serves the new file: `docker compose restart server`.
5. Make each Arch agent download it again. The agent only re-downloads when the
   upstream SSG version changes, so remove its copy and re-run its setup:

   ```bash
   sudo rm /usr/share/xml/scap/ssg/content/ssg-arch-ds.xml /usr/share/xml/scap/ssg/content/.ssg-version
   ```

   Then turn compliance off and on again for the host in PatchMon.

## How it fits PatchMon (agent 2.1.6)

- The agent looks for `ssg-<os-id>*-ds.xml`. Arch's `ID=arch` has no
  `VERSION_ID`, so the file is `ssg-arch-ds.xml`.
- The server serves any file in `/app/ssg-content/`, so the compose file mounts
  this one there.
- PatchMon has no built-in profile mapping for Arch. The agent matches the text
  after `_profile_` in each profile ID with the requested profile, and its scheduled
  scan requests `level1_server`. That is why the profile IDs are
  `xccdf_org.patchmon.cis-arch_profile_level1_server`. The `cis` in the
  namespace makes PatchMon show them as CIS profiles.
- Rule IDs keep the `xccdf_org.ssgproject.content_rule_` prefix that the
  agent's result parser expects. Where a rule is a direct adaptation, it keeps the
  SSG rule name.

## Differences from the Debian/Ubuntu CIS profiles

- **Packages:** OpenSCAP has no pacman probe. Package checks look for
  `/var/lib/pacman/local/<name>-<ver>-<rel>/desc`.
- **Not applicable:** rules for openssh, sudo, cronie and GRUB report
  *not applicable* when that package is not installed.
- **Moved to Level 2 on Arch:** removing the telnet client or the `telnetd`
  binary, because Arch's inetutils also provides `hostname`. Level 1 checks
  that no telnet service or socket is active. Also IPv4/IPv6 forwarding, which
  Docker, libvirt and VPN hosts need, and AIDE, which is only in the AUR.
- **sysctl:** the runtime value must be correct, and no `sysctl.d` file may set a
  different value. Unlike SSG, an explicit persistent setting is not required
  when the kernel default is already compliant.
- **Not included:** rsyslog, ufw-specific, GNOME/dconf, AppArmor profile
  enforcement, audit rule sets and filesystem-wide searches (world-writable or
  unowned files).
- **No automatic fixes:** rules have fix text but no fix scripts, so PatchMon's
  remediation does not change Arch hosts.

## License and attribution

The rules are adapted from [ComplianceAsCode](https://github.com/ComplianceAsCode/content)
(BSD-3-Clause). Its copyright notice and license are in [NOTICE](NOTICE).

This content is not a CIS Benchmark and is not affiliated with, endorsed by or
certified by the Center for Internet Security (CIS). CIS and CIS Benchmarks are
trademarks of CIS. The profile names describe which ComplianceAsCode profiles
the rules come from.
