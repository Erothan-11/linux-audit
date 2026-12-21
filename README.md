# Linux Security Audit

![Bash](https://img.shields.io/badge/Bash-4EAA25?style=flat-square&logo=gnubash&logoColor=white)
![Linux](https://img.shields.io/badge/Linux-FCC624?style=flat-square&logo=linux&logoColor=black)
![License](https://img.shields.io/badge/License-GPL_3.0-blue?style=flat-square)

Automated security audit script for Linux systems. Performs comprehensive checks across 10 categories and generates a detailed report with color-coded findings.

## What it checks

| # | Category | Checks |
|---|---|---|
| 1 | System Info | Hostname, kernel, OS, uptime, arch |
| 2 | Users & Auth | UID 0 users, empty passwords, login shells, password policy, sudo/NOPASSWD |
| 3 | SSH | Root login, password auth, port, MaxAuthTries, empty passwords, X11, authorized_keys |
| 4 | Network | Listening ports, established connections, firewall (UFW/firewalld/iptables), IP forwarding |
| 5 | File Permissions | SUID/SGID binaries, world-writable files, /etc/passwd & shadow perms, unowned files |
| 6 | Services | Enabled services, root processes, insecure services (telnet, rsh, rlogin) |
| 7 | Cron | System crontab, user crontabs, cron directories |
| 8 | Kernel | ASLR, SYN cookies, ICMP redirects, source routing, martian logging, broadcast ICMP, SUID core dumps |
| 9 | Logging | journald, rsyslog/syslog-ng, auditd status & rules, log file permissions |
| 10 | Updates | Available updates (apt/dnf/yum), automatic security updates |

## Usage

```bash
# Run audit (requires root)
sudo ./audit.sh

# Run and save report to file
sudo ./audit.sh --report
```

## Output

Findings are color-coded:
- `[OK]` — Check passed
- `[WARN]` — Non-critical issue, review recommended
- `[CRIT]` — Critical issue, immediate action required
- `[INFO]` — Informational

The summary shows total findings, criticals and warnings at the end.

## Requirements

- Linux (Debian/Ubuntu, RHEL/Rocky/CentOS, Fedora)
- Bash 4+
- Root privileges
- Standard tools: `awk`, `sed`, `grep`, `find`, `stat`, `getent`, `ps`, `date`
- Used when present (checks adapt if missing): `ss` or `netstat`, `ufw`/`firewall-cmd`/`iptables`, `systemctl`, `journalctl`, `sysctl`, `sshd`, `crontab`, `auditctl`, `apt`/`dnf`/`yum`

## Notes

- SSH settings are read from `sshd -T` (effective configuration) when available, otherwise parsed from `/etc/ssh/sshd_config` and its `sshd_config.d/*.conf` includes.
- `/etc/shadow` and `/etc/gshadow` permissions are accepted as `000` (RHEL/Fedora) or `600`/`640 root:shadow` (Debian/Ubuntu).
- The missing-syslog warning is suppressed when `journald` is configured for persistent storage.
- Installed telnet/rsh/rlogin/rexec *clients* are reported as warnings; only active *servers* are critical.
- Filesystem scans use `find -xdev` to stay on the root filesystem.

## License

This project is licensed under the [GNU General Public License v3.0](https://www.gnu.org/licenses/gpl-3.0.html) (see the `LICENSE` file).

```
Copyright (c) 2025-2026 Fran Rudes (@Erothan-11)
SPDX-License-Identifier: GPL-3.0-or-later
```
