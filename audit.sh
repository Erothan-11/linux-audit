#!/bin/bash
# Copyright (c) 2025-2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
#====================================================================
# Linux Security Audit Script
# Author: Fran Rudes (@Erothan-11)
# Description: Automated security audit for Linux systems
#              Checks users, SSH, services, permissions, network,
#              kernel params, crontabs, SUID/SGID and more
# Usage: sudo ./audit.sh [--report]
#====================================================================

set -euo pipefail

# --- Colors ---
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'

# --- Config ---
REPORT_FILE=""
FINDINGS=0
WARNINGS=0
CRITICALS=0

usage() {
    echo "Usage: sudo $0 [--report]"
    echo "  --report    Save output to audit_report_<date>.txt"
    echo "  -h, --help  Show this help"
    exit "${1:-0}"
}

# Parse args
while [[ $# -gt 0 ]]; do
    case "$1" in
        --report)
            REPORT_FILE="audit_report_$(date +%Y%m%d_%H%M%S).txt"
            shift
            ;;
        -h|--help)
            usage 0
            ;;
        *)
            echo "Unknown option: $1" >&2
            usage 2 >&2
            ;;
    esac
done

# Check root
if [[ $EUID -ne 0 ]]; then
    echo -e "${RED}[!] This script must be run as root${NC}" >&2
    exit 1
fi

# --- Output helpers ---
# Colors on screen; the report file gets plain text without ANSI codes.
log() {
    printf '%b\n' "$*"
    if [[ -n "$REPORT_FILE" ]]; then
        printf '%b\n' "$*" | sed 's/\x1b\[[0-9;]*m//g' >> "$REPORT_FILE"
    fi
}

header() {
    log ""
    log "${CYAN}╔══════════════════════════════════════════════════════════════╗${NC}"
    log "${CYAN}║${NC} ${BOLD}$1${NC}"
    log "${CYAN}╚══════════════════════════════════════════════════════════════╝${NC}"
}

ok()   { log "  ${GREEN}[OK]${NC} $1"; }
warn() { log "  ${YELLOW}[WARN]${NC} $1"; WARNINGS=$((WARNINGS + 1)); FINDINGS=$((FINDINGS + 1)); }
crit() { log "  ${RED}[CRIT]${NC} $1"; CRITICALS=$((CRITICALS + 1)); FINDINGS=$((FINDINGS + 1)); }
info() { log "  ${CYAN}[INFO]${NC} $1"; }

# ===================================================================
# START AUDIT
# ===================================================================
log ""
log "${BOLD}========================================${NC}"
log "${BOLD}  LINUX SECURITY AUDIT${NC}"
log "${BOLD}  $(date '+%Y-%m-%d %H:%M:%S')${NC}"
log "${BOLD}========================================${NC}"

# -------------------------------------------------------------------
header "1. SYSTEM INFORMATION"
# -------------------------------------------------------------------
info "Hostname: $(hostname)"
info "Kernel: $(uname -r)"
info "OS: $(cat /etc/os-release 2>/dev/null | grep PRETTY_NAME | cut -d'"' -f2 || echo 'Unknown')"
info "Uptime: $(uptime -p 2>/dev/null || uptime)"
info "Architecture: $(uname -m)"
info "Date: $(date)"

# -------------------------------------------------------------------
header "2. USER & AUTHENTICATION AUDIT"
# -------------------------------------------------------------------

# Users with UID 0
uid0_users=$(awk -F: '$3 == 0 {print $1}' /etc/passwd)
uid0_count=$(echo "$uid0_users" | wc -w)
if [[ $uid0_count -gt 1 ]]; then
    crit "Multiple users with UID 0: $uid0_users"
else
    ok "Only root has UID 0"
fi

# Users with empty passwords
if [[ -f /etc/shadow ]]; then
    # Only an empty field 2 means "no password". "!", "*" or "!..." are locked.
    empty_pass=$(awk -F: '$1 != "" && $2 == "" {print $1}' /etc/shadow 2>/dev/null | tr '\n' ' ' || true)
    empty_pass="${empty_pass% }"
    if [[ -n "$empty_pass" ]]; then
        crit "Users with empty/no password: $empty_pass"
    else
        ok "No users with empty passwords"
    fi
fi

# Users with login shell
login_users=$(awk -F: '$7 !~ /(nologin|false|sync|halt|shutdown)/ && $7 != "" {print $1}' /etc/passwd)
login_count=$(echo "$login_users" | wc -w)
info "Users with login shell ($login_count): $login_users"

# Password aging policy
if [[ -f /etc/login.defs ]]; then
    max_days=$(awk '$1 == "PASS_MAX_DAYS" {print $2; exit}' /etc/login.defs 2>/dev/null || true)
    min_days=$(awk '$1 == "PASS_MIN_DAYS" {print $2; exit}' /etc/login.defs 2>/dev/null || true)
    if [[ -n "$max_days" && "$max_days" -gt 90 ]]; then
        warn "PASS_MAX_DAYS is $max_days (recommended: <=90)"
    elif [[ -n "$max_days" ]]; then
        ok "PASS_MAX_DAYS: $max_days"
    fi
    if [[ -n "$min_days" && "$min_days" -lt 1 ]]; then
        warn "PASS_MIN_DAYS is $min_days (recommended: >=1)"
    elif [[ -n "$min_days" ]]; then
        ok "PASS_MIN_DAYS: $min_days"
    fi
fi

# Sudo users
info "Users in sudo/wheel group:"
for group in sudo wheel; do
    members=$(getent group "$group" 2>/dev/null | cut -d: -f4 || true)
    if [[ -n "$members" ]]; then
        info "  $group: $members"
    fi
done

# Sudoers NOPASSWD
if grep -rq "NOPASSWD" /etc/sudoers /etc/sudoers.d/ 2>/dev/null; then
    warn "NOPASSWD entries found in sudoers:"
    while read -r line; do
        info "  $line"
    done < <(grep -rn "NOPASSWD" /etc/sudoers /etc/sudoers.d/ 2>/dev/null || true)
else
    ok "No NOPASSWD entries in sudoers"
fi

# -------------------------------------------------------------------
header "3. SSH CONFIGURATION"
# -------------------------------------------------------------------

SSHD_CONFIG="/etc/ssh/sshd_config"
if [[ -f "$SSHD_CONFIG" ]]; then
    # Effective configuration: prefer "sshd -T" (resolves Include, defaults
    # and first-value-wins). Fall back to parsing the files in the order sshd
    # reads them, expanding Include directives and ignoring Match blocks.
    SSHD_EFFECTIVE=""
    if command -v sshd &>/dev/null; then
        SSHD_EFFECTIVE=$(sshd -T 2>/dev/null || true)
    fi
    if [[ -n "$SSHD_EFFECTIVE" ]]; then
        info "SSH settings read from 'sshd -T' (effective configuration)"
    else
        info "SSH settings read from $SSHD_CONFIG (sshd -T not available)"
    fi

    # Print config lines in sshd read order, expanding Include directives.
    sshd_config_lines() {
        local file="$1" depth="${2:-0}" line kw rest pat inc
        [[ -r "$file" && "$depth" -lt 8 ]] || return 0
        while IFS= read -r line || [[ -n "$line" ]]; do
            line="${line#"${line%%[![:space:]]*}"}"
            [[ -z "$line" || "$line" == \#* ]] && continue
            kw="${line%%[[:space:]=]*}"
            if [[ "${kw,,}" == "match" ]]; then
                return 0    # stop: later settings are conditional
            fi
            if [[ "${kw,,}" == "include" ]]; then
                rest="${line#*[[:space:]]}"
                for pat in $rest; do
                    [[ "$pat" != /* ]] && pat="/etc/ssh/$pat"
                    for inc in $pat; do
                        sshd_config_lines "$inc" $((depth + 1))
                    done
                done
                continue
            fi
            printf '%s\n' "$line"
        done < "$file"
    }

    ssh_param() {
        local param="${1,,}"
        local val=""
        if [[ -n "$SSHD_EFFECTIVE" ]]; then
            val=$(awk -v p="$param" 'tolower($1) == p {print $2; exit}' <<< "$SSHD_EFFECTIVE")
        else
            val=$(sshd_config_lines "$SSHD_CONFIG" | awk -v p="$param" '
                { k = tolower($1); sub(/=.*/, "", k) }
                k == p { v = $0; sub(/^[^[:space:]=]+[[:space:]=]+/, "", v); split(v, a, /[[:space:]]+/); print a[1]; exit }')
        fi
        echo "${val:-not set}"
    }

    # Root login
    root_login=$(ssh_param "PermitRootLogin")
    if [[ "$root_login" == "yes" ]]; then
        crit "SSH PermitRootLogin: yes"
    elif [[ "$root_login" == "no" || "$root_login" == "prohibit-password" || "$root_login" == "without-password" ]]; then
        ok "SSH PermitRootLogin: $root_login"
    else
        warn "SSH PermitRootLogin: $root_login"
    fi

    # Password auth
    pass_auth=$(ssh_param "PasswordAuthentication")
    if [[ "$pass_auth" == "yes" ]]; then
        warn "SSH PasswordAuthentication: yes (consider key-based auth)"
    elif [[ "$pass_auth" == "no" ]]; then
        ok "SSH PasswordAuthentication: no"
    else
        info "SSH PasswordAuthentication: $pass_auth"
    fi

    # Port
    ssh_port=$(ssh_param "Port")
    if [[ "$ssh_port" == "22" || "$ssh_port" == "not set" ]]; then
        warn "SSH running on default port 22"
    else
        ok "SSH port: $ssh_port"
    fi

    # Protocol
    protocol=$(ssh_param "Protocol")
    info "SSH Protocol: $protocol"

    # MaxAuthTries
    max_auth=$(ssh_param "MaxAuthTries")
    if [[ "$max_auth" != "not set" && "$max_auth" -gt 4 ]]; then
        warn "SSH MaxAuthTries: $max_auth (recommended: <=4)"
    elif [[ "$max_auth" != "not set" ]]; then
        ok "SSH MaxAuthTries: $max_auth"
    fi

    # Empty passwords
    empty_pw=$(ssh_param "PermitEmptyPasswords")
    if [[ "$empty_pw" == "yes" ]]; then
        crit "SSH PermitEmptyPasswords: yes"
    else
        ok "SSH PermitEmptyPasswords: ${empty_pw}"
    fi

    # X11 Forwarding
    x11=$(ssh_param "X11Forwarding")
    if [[ "$x11" == "yes" ]]; then
        warn "SSH X11Forwarding: yes (disable if not needed)"
    else
        ok "SSH X11Forwarding: $x11"
    fi
else
    info "SSH config not found at $SSHD_CONFIG"
fi

# Authorized keys
info "Checking authorized_keys files:"
while read -r keyfile; do
    key_count=$(grep -cvE '^[[:space:]]*(#|$)' "$keyfile" 2>/dev/null || true)
    info "  $keyfile (${key_count:-0} keys)"
done < <(find /home /root -name "authorized_keys" -type f 2>/dev/null || true)

# -------------------------------------------------------------------
header "4. NETWORK & FIREWALL"
# -------------------------------------------------------------------

# Listening ports
info "Listening ports:"
if command -v ss &>/dev/null; then
    while read -r line; do
        info "  $line"
    done < <(ss -tlnp 2>/dev/null | grep LISTEN || true)
elif command -v netstat &>/dev/null; then
    while read -r line; do
        info "  $line"
    done < <(netstat -tlnp 2>/dev/null | grep LISTEN || true)
fi

# Established connections (summary)
if command -v ss &>/dev/null; then
    estab_count=$(ss -Htn state established 2>/dev/null | wc -l || true)
    info "Established connections: ${estab_count:-0}"
fi

# Firewall status
if command -v ufw &>/dev/null; then
    ufw_status=$(ufw status 2>/dev/null | sed -n '1p' || true)
    if echo "$ufw_status" | grep -q "inactive"; then
        warn "UFW firewall is inactive"
    else
        ok "UFW: $ufw_status"
    fi
elif command -v firewall-cmd &>/dev/null; then
    fw_state=$(firewall-cmd --state 2>/dev/null || echo "not running")
    if [[ "$fw_state" == "running" ]]; then
        ok "Firewalld: running"
    else
        warn "Firewalld: $fw_state"
    fi
fi

# iptables rules count
if command -v iptables &>/dev/null; then
    ipt_rules=$(iptables -L -n 2>/dev/null | grep -c -v -E "^(Chain|target|$)" || true)
    ipt_rules="${ipt_rules:-0}"
    if [[ "$ipt_rules" -eq 0 ]]; then
        warn "No iptables rules configured"
    else
        info "iptables rules: $ipt_rules"
    fi
fi

# IP forwarding
ip_fwd=$(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null || echo "unknown")
if [[ "$ip_fwd" == "1" ]]; then
    warn "IP forwarding is enabled"
else
    ok "IP forwarding: disabled"
fi

# -------------------------------------------------------------------
header "5. FILE PERMISSIONS & INTEGRITY"
# -------------------------------------------------------------------

# SUID binaries
info "SUID binaries:"
# find exits non-zero on unreadable paths; "|| true" keeps set -e/pipefail
# from aborting. -xdev keeps scans on the root filesystem (no /proc, NFS...).
suid_list=$(find / -xdev -perm -4000 -type f 2>/dev/null || true)
suid_count=0
suid_shown=0
while IFS= read -r suid_file; do
    [[ -z "$suid_file" ]] && continue
    suid_count=$((suid_count + 1))
    if [[ $suid_shown -lt 30 ]]; then
        info "  $suid_file"
        suid_shown=$((suid_shown + 1))
    fi
done <<< "$suid_list"
info "Total SUID files found: $suid_count (showing max 30)"

# SGID binaries
sgid_count=$(find / -xdev -perm -2000 -type f 2>/dev/null | wc -l || true)
info "SGID binaries: ${sgid_count:-0}"

# World-writable files (excluding /proc, /sys, /dev, /tmp)
ww_list=$(find / -xdev \( -path /proc -o -path /sys -o -path /dev -o -path /tmp -o -path /var/tmp \) -prune -o -perm -0002 -type f -print 2>/dev/null || true)
ww_count=0
[[ -n "$ww_list" ]] && ww_count=$(wc -l <<< "$ww_list")
if [[ "$ww_count" -gt 0 ]]; then
    warn "World-writable files: $ww_count"
    while read -r f; do
        info "  $f"
    done < <(sed -n '1,10p' <<< "$ww_list")
else
    ok "No world-writable files found"
fi

# Critical file permissions
check_perms() {
    local file="$1"
    local expected="$2"
    local desc="$3"
    if [[ -f "$file" ]]; then
        actual=$(stat -c "%a" "$file" 2>/dev/null || true)
        if [[ "$actual" == "$expected" ]]; then
            ok "$desc: $actual"
        else
            warn "$desc: $actual (expected $expected)"
        fi
    fi
}

# shadow/gshadow: Debian uses 640 root:shadow, RHEL uses 000 root:root.
# Accept 000, 400, 600 or 640 owned by root (group root or shadow).
check_shadow_perms() {
    local file="$1" desc="$2" actual owner group
    [[ -f "$file" ]] || return 0
    actual=$(stat -c "%a" "$file" 2>/dev/null || true)
    owner=$(stat -c "%U" "$file" 2>/dev/null || true)
    group=$(stat -c "%G" "$file" 2>/dev/null || true)
    case "$actual" in
        0|00|000|400|600|640)
            if [[ "$owner" != "root" ]]; then
                warn "$desc: $actual $owner:$group (owner should be root)"
            elif [[ "$actual" == "640" && "$group" != "shadow" && "$group" != "root" ]]; then
                warn "$desc: $actual $owner:$group (group should be shadow or root)"
            else
                ok "$desc: $actual $owner:$group"
            fi
            ;;
        *)
            warn "$desc: $actual $owner:$group (expected 000, 600 or 640 root:shadow)"
            ;;
    esac
}

check_perms /etc/passwd "644" "/etc/passwd permissions"
check_shadow_perms /etc/shadow "/etc/shadow permissions"
check_perms /etc/group "644" "/etc/group permissions"
check_shadow_perms /etc/gshadow "/etc/gshadow permissions"

# Unowned files
unowned=$(find / -xdev \( -path /proc -o -path /sys \) -prune -o -nouser -print 2>/dev/null || true)
if [[ -n "$unowned" ]]; then
    warn "Files with no owner found: $(wc -l <<< "$unowned") (showing max 5)"
    while read -r f; do info "  $f"; done < <(sed -n '1,5p' <<< "$unowned")
else
    ok "No unowned files found"
fi

# -------------------------------------------------------------------
header "6. SERVICES & PROCESSES"
# -------------------------------------------------------------------

# Running services
if command -v systemctl &>/dev/null; then
    info "Enabled services:"
    while read -r svc _; do
        info "  $svc"
    done < <(systemctl list-unit-files --type=service --state=enabled --no-pager 2>/dev/null | grep enabled || true)
fi

# Processes running as root
root_procs=$(ps aux 2>/dev/null | awk '$1 == "root"' | wc -l || true)
info "Processes running as root: ${root_procs:-0}"

# Insecure remote-access servers (CRIT) and clients (WARN)
insecure_server_found=false
for unit in telnet.socket telnetd.socket telnet rsh.socket rlogin.socket rexec.socket inetd xinetd; do
    if command -v systemctl &>/dev/null && systemctl is-active "$unit" &>/dev/null; then
        if [[ "$unit" == inetd || "$unit" == xinetd ]]; then
            if grep -qsE '^[[:space:]]*(telnet|shell|login|exec)[[:space:]]' /etc/inetd.conf 2>/dev/null || \
               grep -qsE 'disable[[:space:]]*=[[:space:]]*no' /etc/xinetd.d/{telnet,rsh,rlogin,rexec} 2>/dev/null; then
                crit "Insecure service enabled via $unit (telnet/rsh/rlogin/rexec)"
                insecure_server_found=true
            fi
        else
            crit "Insecure service active: $unit"
            insecure_server_found=true
        fi
    fi
done
for bin in in.telnetd telnetd in.rshd in.rlogind in.rexecd; do
    for dir in /usr/sbin /usr/bin /sbin /usr/lib/telnetlogin /usr/libexec; do
        if [[ -x "$dir/$bin" ]]; then
            crit "Insecure server installed: $dir/$bin"
            insecure_server_found=true
            break
        fi
    done
done
for client in telnet rsh rlogin rexec; do
    if command -v "$client" &>/dev/null; then
        warn "Insecure client installed: $client (plain-text protocol)"
    fi
done
if ! $insecure_server_found; then
    ok "No telnet/rsh/rlogin/rexec servers found"
fi

# -------------------------------------------------------------------
header "7. SCHEDULED TASKS (CRON)"
# -------------------------------------------------------------------

# System crontabs
info "System crontab (/etc/crontab):"
if [[ -f /etc/crontab ]]; then
    while read -r line; do
        info "  $line"
    done < <(grep -vE '^[[:space:]]*(#|$)' /etc/crontab 2>/dev/null || true)
fi

# User crontabs
info "User crontabs:"
for user in $(cut -d: -f1 /etc/passwd); do
    crontab_content=$(crontab -u "$user" -l 2>/dev/null | grep -v '^#' | grep -v '^$' || true)
    if [[ -n "$crontab_content" ]]; then
        info "  [$user]:"
        while read -r line; do
            info "    $line"
        done <<< "$crontab_content"
    fi
done

# Cron directories
for crondir in /etc/cron.d /etc/cron.daily /etc/cron.hourly /etc/cron.weekly /etc/cron.monthly; do
    if [[ -d "$crondir" ]]; then
        file_count=$(ls -1 "$crondir" 2>/dev/null | wc -l)
        info "$crondir: $file_count entries"
    fi
done

# -------------------------------------------------------------------
header "8. KERNEL & SYSCTL PARAMETERS"
# -------------------------------------------------------------------

check_sysctl() {
    local param="$1"
    local expected="$2"
    local desc="$3"
    local actual
    actual=$(sysctl -n "$param" 2>/dev/null || echo "not found")
    if [[ "$actual" == "$expected" ]]; then
        ok "$desc: $actual"
    elif [[ "$actual" == "not found" ]]; then
        info "$desc: parameter not found"
    else
        warn "$desc: $actual (recommended: $expected)"
    fi
}

check_sysctl "net.ipv4.icmp_echo_ignore_broadcasts" "1" "Ignore broadcast ICMP echo"
check_sysctl "net.ipv4.conf.all.accept_redirects" "0" "Accept ICMP redirects"
check_sysctl "net.ipv4.conf.all.send_redirects" "0" "Send ICMP redirects"
check_sysctl "net.ipv4.conf.all.accept_source_route" "0" "Accept source route"
check_sysctl "net.ipv4.conf.all.log_martians" "1" "Log martian packets"
check_sysctl "net.ipv4.tcp_syncookies" "1" "TCP SYN cookies"
check_sysctl "kernel.randomize_va_space" "2" "ASLR"
check_sysctl "fs.suid_dumpable" "0" "SUID core dumps"

# -------------------------------------------------------------------
header "9. LOGGING & AUDITING"
# -------------------------------------------------------------------

# journald keeps logs on disk with Storage=persistent, or with the default
# Storage=auto when /var/log/journal exists.
journald_persistent() {
    local storage
    storage=$(cat /etc/systemd/journald.conf /etc/systemd/journald.conf.d/*.conf 2>/dev/null \
        | awk -F= '/^[[:space:]]*Storage[[:space:]]*=/ {gsub(/[[:space:]]/, "", $2); v = $2} END {print v}' || true)
    case "${storage:-auto}" in
        persistent) return 0 ;;
        auto)       [[ -d /var/log/journal ]] ;;
        *)          return 1 ;;
    esac
}

# Syslog / rsyslog / journald
if command -v journalctl &>/dev/null; then
    ok "journald available"
fi
if systemctl is-active rsyslog &>/dev/null 2>&1; then
    ok "rsyslog is running"
elif systemctl is-active syslog-ng &>/dev/null 2>&1; then
    ok "syslog-ng is running"
elif journald_persistent; then
    ok "No syslog daemon, but journald uses persistent storage"
else
    warn "No syslog daemon detected and journald storage is not persistent"
fi

# Auditd
if command -v auditctl &>/dev/null; then
    if systemctl is-active auditd &>/dev/null 2>&1; then
        ok "auditd is running"
        audit_rules=$(auditctl -l 2>/dev/null | wc -l)
        info "Audit rules loaded: $audit_rules"
    else
        warn "auditd installed but not running"
    fi
else
    warn "auditd is not installed"
fi

# Log file permissions
for logfile in /var/log/auth.log /var/log/secure /var/log/syslog /var/log/messages; do
    if [[ -f "$logfile" ]]; then
        log_perms=$(stat -c "%a" "$logfile" 2>/dev/null || true)
        [[ "$log_perms" =~ ^[0-7]+$ ]] || continue
        # Octal bitmask: no owner execute, no group write/execute, no "other" access
        if (( (8#$log_perms & 8#137) == 0 )); then
            ok "$logfile permissions: $log_perms"
        else
            warn "$logfile permissions: $log_perms (should be 640 or stricter)"
        fi
    fi
done

# -------------------------------------------------------------------
header "10. UPDATES & PACKAGES"
# -------------------------------------------------------------------

# Package manager
if command -v apt &>/dev/null; then
    updates=$(apt list --upgradable 2>/dev/null | grep -c upgradable || true)
    info "APT: ${updates:-0} packages upgradable"
elif command -v dnf &>/dev/null; then
    # dnf/yum check-update exit 100 when updates exist
    updates=$(dnf check-update --quiet 2>/dev/null | grep -c -v '^$' || true)
    info "DNF: ${updates:-0} packages upgradable"
elif command -v yum &>/dev/null; then
    updates=$(yum check-update --quiet 2>/dev/null | grep -c -v '^$' || true)
    info "YUM: ${updates:-0} packages upgradable"
fi

# Automatic updates
if [[ -f /etc/apt/apt.conf.d/20auto-upgrades ]]; then
    auto_update=$(grep -c 'Unattended-Upgrade[[:space:]]*"1"' /etc/apt/apt.conf.d/20auto-upgrades 2>/dev/null || true)
    if [[ "${auto_update:-0}" -gt 0 ]]; then
        ok "Automatic security updates: enabled"
    else
        warn "Automatic security updates: disabled"
    fi
elif command -v dnf &>/dev/null; then
    if systemctl is-enabled dnf-automatic.timer &>/dev/null 2>&1; then
        ok "dnf-automatic: enabled"
    else
        info "dnf-automatic: not enabled"
    fi
fi

# ===================================================================
# SUMMARY
# ===================================================================
header "AUDIT SUMMARY"
log ""
log "  ${BOLD}Total findings:${NC}  $FINDINGS"
log "  ${RED}Critical:${NC}        $CRITICALS"
log "  ${YELLOW}Warnings:${NC}        $WARNINGS"
log ""

if [[ $CRITICALS -gt 0 ]]; then
    log "  ${RED}${BOLD}>> CRITICAL issues found - immediate action required <<${NC}"
elif [[ $WARNINGS -gt 0 ]]; then
    log "  ${YELLOW}${BOLD}>> Warnings found - review recommended <<${NC}"
else
    log "  ${GREEN}${BOLD}>> System looks good <<${NC}"
fi

if [[ -n "$REPORT_FILE" ]]; then
    log ""
    log "  Report saved to: ${BOLD}$REPORT_FILE${NC}"
fi

log ""
