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
| 8 | Kernel | ASLR, SYN cookies, ICMP redirects, source routing, martian logging, exec-shield |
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
- Root privileges
- No external dependencies (pure Bash)

## License

MIT
