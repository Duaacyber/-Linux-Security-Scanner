
#!/bin/bash

#===============================================================================
# FILE: security_scanner.sh
# AUTHOR: Duaa Khan
# VERSION: 1.0.0
# DESCRIPTION: Linux Security Scanner - Scans system for security issues
# LICENSE: MIT
# GITHUB: https://github.com/Duaacyber/-Linux-Security-Scanner
#===============================================================================

#=========================================
# COLOR DEFINITIONS
#=========================================
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
MAGENTA='\033[0;35m'
CYAN='\033[0;36m'
WHITE='\033[1;37m'
NC='\033[0m'
BOLD='\033[1m'

#=========================================
# GLOBAL VARIABLES
#=========================================
VERSION="1.0.0"
REPORT_FILE=""
LOG_FILE="/tmp/security_scanner.log"
ISSUES_FOUND=0
WARNINGS_FOUND=0
PASSED_CHECKS=0
TOTAL_CHECKS=0
SCAN_START_TIME=""
SCAN_END_TIME=""
QUIET_MODE=false
SCAN_MODE="all"

#=========================================
# INITIALIZATION
#=========================================
init_scanner() {
    SCAN_START_TIME=$(date +"%Y-%m-%d %H:%M:%S")

    # Preserve custom filename or generate default filename
    if [[ -z "$REPORT_FILE" ]]; then
        REPORT_FILE="security_report_$(date +%Y%m%d_%H%M%S).txt"
    fi

    if [[ "$EUID" -ne 0 ]]; then
        echo -e "${YELLOW}[WARNING] Some checks require root privileges${NC}"
        echo -e "${YELLOW}[WARNING] Run with sudo for a complete scan${NC}"
        echo ""
    fi

    touch "$LOG_FILE" 2>/dev/null

    echo -e "${CYAN}========================================${NC}"
    echo -e "${CYAN}   LINUX SECURITY SCANNER v$VERSION   ${NC}"
    echo -e "${CYAN}========================================${NC}"
    echo -e "${WHITE}Scan Started: $SCAN_START_TIME${NC}"
    echo -e "${WHITE}Report File: $REPORT_FILE${NC}"
    echo ""
}

#=========================================
# LOGGING FUNCTIONS
#=========================================
log_info() {
    local message="$1"
    echo -e "${BLUE}[INFO]${NC} $message" | tee -a "$LOG_FILE"
    echo "[INFO] $message" >> "$REPORT_FILE" 2>/dev/null
}

log_pass() {
    local message="$1"
    ((PASSED_CHECKS++))
    ((TOTAL_CHECKS++))
    echo -e "${GREEN}[PASS]${NC} $message" | tee -a "$LOG_FILE"
    echo "[PASS] $message" >> "$REPORT_FILE" 2>/dev/null
}

log_warn() {
    local message="$1"
    ((WARNINGS_FOUND++))
    ((TOTAL_CHECKS++))
    echo -e "${YELLOW}[WARN]${NC} $message" | tee -a "$LOG_FILE"
    echo "[WARN] $message" >> "$REPORT_FILE" 2>/dev/null
}

log_fail() {
    local message="$1"
    ((ISSUES_FOUND++))
    ((TOTAL_CHECKS++))
    echo -e "${RED}[FAIL]${NC} $message" | tee -a "$LOG_FILE"
    echo "[FAIL] $message" >> "$REPORT_FILE" 2>/dev/null
}

#=========================================
# CHECK 1: USER ACCOUNT SECURITY
#=========================================
check_user_accounts() {
    echo -e "\n${BOLD}${MAGENTA}=== CHECKING USER ACCOUNTS ===${NC}"
    echo "=== USER ACCOUNT CHECKS ===" >> "$REPORT_FILE"

    log_info "Checking for empty passwords..."
    EMPTY_PASS=$(awk -F: '($2 == "") {print $1}' /etc/shadow 2>/dev/null)

    if [[ -z "$EMPTY_PASS" ]]; then
        log_pass "No accounts with empty passwords found"
    else
        log_fail "Accounts with empty passwords: $EMPTY_PASS"
    fi

    log_info "Checking for accounts with UID 0..."
    UID_ZERO=$(awk -F: '($3 == 0) {print $1}' /etc/passwd)
    UID_COUNT=$(echo "$UID_ZERO" | wc -l)

    if [[ "$UID_COUNT" -eq 1 ]]; then
        log_pass "Only root has UID 0"
    else
        log_fail "Multiple accounts with UID 0: $UID_ZERO"
    fi

    log_info "Checking for unlocked accounts..."
    UNLOCKED=$(awk -F: '($2 != "*" && $2 != "!" && $2 != "!!") {print $1}' /etc/shadow 2>/dev/null)

    if [[ -n "$UNLOCKED" ]]; then
        log_warn "Accounts with potentially usable password hashes: $UNLOCKED"
    else
        log_pass "No potentially unlocked password entries detected"
    fi

    log_info "Checking users with shell access..."
    SHELL_USERS=$(awk -F: '($7 != "/usr/sbin/nologin" && $7 != "/bin/false" && $7 != "/sbin/nologin") {print $1": "$7}' /etc/passwd)
    log_info "Users with shell access: $SHELL_USERS"
}

#=========================================
# CHECK 2: PASSWORD POLICY
#=========================================
check_password_policy() {
    echo -e "\n${BOLD}${MAGENTA}=== CHECKING PASSWORD POLICY ===${NC}"
    echo "=== PASSWORD POLICY CHECKS ===" >> "$REPORT_FILE"

    log_info "Checking minimum password length..."

    if [[ -f /etc/login.defs ]]; then
        PASS_MIN_LEN=$(awk '$1 == "PASS_MIN_LEN" {print $2; exit}' /etc/login.defs)

        if [[ -z "$PASS_MIN_LEN" ]]; then
            log_warn "PASS_MIN_LEN is not configured"
        elif [[ "$PASS_MIN_LEN" -ge 12 ]]; then
            log_pass "Minimum password length is $PASS_MIN_LEN (>=12)"
        elif [[ "$PASS_MIN_LEN" -ge 8 ]]; then
            log_warn "Minimum password length is $PASS_MIN_LEN (recommended: 12+)"
        else
            log_fail "Minimum password length is only $PASS_MIN_LEN"
        fi
    else
        log_warn "/etc/login.defs not found"
    fi

    log_info "Checking password maximum age..."

    if [[ -f /etc/login.defs ]]; then
        PASS_MAX_DAYS=$(awk '$1 == "PASS_MAX_DAYS" {print $2; exit}' /etc/login.defs)

        if [[ -n "$PASS_MAX_DAYS" ]]; then
            if [[ "$PASS_MAX_DAYS" -le 90 ]]; then
                log_pass "Password max age is $PASS_MAX_DAYS days"
            elif [[ "$PASS_MAX_DAYS" -le 180 ]]; then
                log_warn "Password max age is $PASS_MAX_DAYS days"
            else
                log_fail "Password max age is $PASS_MAX_DAYS days"
            fi
        else
            log_warn "Password maximum age is not configured"
        fi
    fi

    log_info "Checking password complexity module..."

    if [[ -f /etc/pam.d/system-auth ]]; then
        if grep -Eq 'pam_pwquality|pam_cracklib' /etc/pam.d/system-auth 2>/dev/null; then
            log_pass "Password complexity module is enabled"
        else
            log_warn "Password complexity module not found in system-auth"
        fi
    elif [[ -f /etc/pam.d/common-password ]]; then
        if grep -Eq 'pam_pwquality|pam_cracklib' /etc/pam.d/common-password 2>/dev/null; then
            log_pass "Password complexity module is enabled"
        else
            log_warn "Password complexity module not found in common-password"
        fi
    else
        log_warn "No supported PAM password configuration file found"
    fi
}

#=========================================
# CHECK 3: SSH CONFIGURATION
#=========================================
check_ssh_config() {
    echo -e "\n${BOLD}${MAGENTA}=== CHECKING SSH CONFIGURATION ===${NC}"
    echo "=== SSH CONFIGURATION CHECKS ===" >> "$REPORT_FILE"

    SSH_CONFIG="/etc/ssh/sshd_config"

    if [[ ! -f "$SSH_CONFIG" ]]; then
        log_warn "SSH configuration file not found"
        return
    fi

    log_info "Checking SSH root login..."
    ROOT_LOGIN=$(awk 'tolower($1)=="permitrootlogin" && $1 !~ /^#/ {value=$2} END {print tolower(value)}' "$SSH_CONFIG")

    if [[ "$ROOT_LOGIN" == "no" ]]; then
        log_pass "Root login via SSH is disabled"
    elif [[ "$ROOT_LOGIN" == "prohibit-password" || "$ROOT_LOGIN" == "without-password" ]]; then
        log_warn "Root login allowed with key-based authentication only"
    else
        log_warn "PermitRootLogin is not explicitly set to no; verify effective SSH configuration"
    fi

    log_info "Checking SSH password authentication..."
    PASS_AUTH=$(awk 'tolower($1)=="passwordauthentication" && $1 !~ /^#/ {value=$2} END {print tolower(value)}' "$SSH_CONFIG")

    if [[ "$PASS_AUTH" == "no" ]]; then
        log_pass "Password authentication is disabled"
    else
        log_warn "Password authentication is enabled or not explicitly disabled"
    fi

    log_info "Checking SSH empty passwords..."
    EMPTY_PASS_SSH=$(awk 'tolower($1)=="permitemptypasswords" && $1 !~ /^#/ {value=$2} END {print tolower(value)}' "$SSH_CONFIG")

    if [[ "$EMPTY_PASS_SSH" == "no" ]]; then
        log_pass "Empty passwords are disabled in SSH"
    else
        log_warn "PermitEmptyPasswords is not explicitly set to no"
    fi

    log_info "Checking SSH protocol..."
    PROTOCOL=$(awk 'tolower($1)=="protocol" && $1 !~ /^#/ {value=$2} END {print value}' "$SSH_CONFIG")

    if [[ -z "$PROTOCOL" || "$PROTOCOL" == "2" ]]; then
        log_pass "SSH Protocol 2 is used or the modern default applies"
    else
        log_warn "Unexpected SSH protocol configuration: $PROTOCOL"
    fi

    log_info "Checking SSH max authentication tries..."
    MAX_AUTH=$(awk 'tolower($1)=="maxauthtries" && $1 !~ /^#/ {value=$2} END {print value}' "$SSH_CONFIG")

    if [[ "$MAX_AUTH" =~ ^[0-9]+$ ]] && [[ "$MAX_AUTH" -le 4 ]]; then
        log_pass "MaxAuthTries is set to $MAX_AUTH"
    elif [[ "$MAX_AUTH" =~ ^[0-9]+$ ]]; then
        log_warn "MaxAuthTries is $MAX_AUTH (recommended: 4 or less)"
    else
        log_warn "MaxAuthTries is not explicitly configured"
    fi
}

#=========================================
# CHECK 4: FIREWALL STATUS
#=========================================
check_firewall() {
    echo -e "\n${BOLD}${MAGENTA}=== CHECKING FIREWALL STATUS ===${NC}"
    echo "=== FIREWALL CHECKS ===" >> "$REPORT_FILE"

    FIREWALL_ACTIVE=false

    log_info "Checking UFW status..."

    if command -v ufw &>/dev/null; then
        UFW_STATUS=$(ufw status 2>/dev/null | awk '/^Status:/ {print $2}')

        if [[ "$UFW_STATUS" == "active" ]]; then
            log_pass "UFW firewall is active"
            FIREWALL_ACTIVE=true
        else
            log_warn "UFW is installed but not active"
        fi
    fi

    log_info "Checking firewalld status..."

    if command -v firewall-cmd &>/dev/null; then
        FW_STATUS=$(firewall-cmd --state 2>/dev/null)

        if [[ "$FW_STATUS" == "running" ]]; then
            log_pass "firewalld is running"
            FIREWALL_ACTIVE=true
        else
            log_warn "firewalld is installed but not running"
        fi
    fi

    log_info "Checking iptables rules..."

    if command -v iptables &>/dev/null; then
        IPT_POLICY=$(iptables -S INPUT 2>/dev/null | head -1)

        if [[ "$IPT_POLICY" == *"-P INPUT DROP"* || "$IPT_POLICY" == *"-P INPUT REJECT"* ]]; then
            log_pass "iptables has a restrictive default INPUT policy"
            FIREWALL_ACTIVE=true
        else
            log_warn "iptables is available; default INPUT policy requires review"
        fi
    fi

    if [[ "$FIREWALL_ACTIVE" == false ]]; then
        log_warn "No active firewall could be confirmed"
    fi
}

#=========================================
# CHECK 5: OPEN PORTS
#=========================================
check_open_ports() {
    echo -e "\n${BOLD}${MAGENTA}=== CHECKING OPEN PORTS ===${NC}"
    echo "=== OPEN PORT CHECKS ===" >> "$REPORT_FILE"

    log_info "Scanning listening TCP ports..."

    if command -v ss &>/dev/null; then
        OPEN_PORTS=$(ss -tlnp 2>/dev/null | grep LISTEN)

        echo -e "${CYAN}Listening TCP Ports:${NC}"
        echo "$OPEN_PORTS" | tee -a "$LOG_FILE"
        echo "$OPEN_PORTS" >> "$REPORT_FILE"

        DANGEROUS_PORTS=$(echo "$OPEN_PORTS" | grep -E ':(23|21|445|3389)([[:space:]]|$)' | head -5)

        if [[ -n "$DANGEROUS_PORTS" ]]; then
            log_warn "Potentially risky listening ports detected; review their services"
            echo "$DANGEROUS_PORTS" >> "$REPORT_FILE"
        else
            log_pass "No common risky TCP ports detected"
        fi

    elif command -v netstat &>/dev/null; then
        netstat -tlnp 2>/dev/null | tee -a "$LOG_FILE" >> "$REPORT_FILE"
        log_info "Listening ports listed using netstat"
    else
        log_warn "Neither ss nor netstat is available"
    fi
}

#=========================================
# CHECK 6: SUID/SGID FILES
#=========================================
check_suid_sgid() {
    echo -e "\n${BOLD}${MAGENTA}=== CHECKING SUID/SGID FILES ===${NC}"
    echo "=== SUID/SGID CHECKS ===" >> "$REPORT_FILE"

    log_info "Searching for SUID files..."

    SUID_COUNT=$(find / -perm -4000 -type f 2>/dev/null | wc -l)
    SUID_FILES=$(find / -perm -4000 -type f 2>/dev/null | head -20)

    if [[ "$SUID_COUNT" -eq 0 ]]; then
        log_pass "No SUID files found"
    else
        log_warn "Found $SUID_COUNT SUID files (review recommended)"
        echo "$SUID_FILES" | tee -a "$LOG_FILE" >> "$REPORT_FILE"
    fi

    log_info "Searching for SGID files..."

    SGID_COUNT=$(find / -perm -2000 -type f 2>/dev/null | wc -l)
    SGID_FILES=$(find / -perm -2000 -type f 2>/dev/null | head -20)

    if [[ "$SGID_COUNT" -eq 0 ]]; then
        log_pass "No SGID files found"
    else
        log_warn "Found $SGID_COUNT SGID files (review recommended)"
        echo "$SGID_FILES" | tee -a "$LOG_FILE" >> "$REPORT_FILE"
    fi
}

#=========================================
# CHECK 7: FILE PERMISSIONS
#=========================================
check_file_permissions() {
    echo -e "\n${BOLD}${MAGENTA}=== CHECKING FILE PERMISSIONS ===${NC}"
    echo "=== FILE PERMISSION CHECKS ===" >> "$REPORT_FILE"

    log_info "Checking /etc/passwd permissions..."
    PASSWD_PERM=$(stat -c "%a" /etc/passwd 2>/dev/null)

    if [[ "$PASSWD_PERM" == "644" ]]; then
        log_pass "/etc/passwd has standard permissions (644)"
    elif [[ -n "$PASSWD_PERM" ]]; then
        log_warn "/etc/passwd permissions require review ($PASSWD_PERM)"
    else
        log_warn "Unable to read /etc/passwd permissions"
    fi

    log_info "Checking /etc/shadow permissions..."
    SHADOW_PERM=$(stat -c "%a" /etc/shadow 2>/dev/null)

    if [[ -n "$SHADOW_PERM" ]]; then
        log_info "/etc/shadow permissions: $SHADOW_PERM (review against distribution policy)"
    else
        log_warn "Unable to read /etc/shadow permissions"
    fi

    log_info "Checking /etc/group permissions..."
    GROUP_PERM=$(stat -c "%a" /etc/group 2>/dev/null)

    if [[ "$GROUP_PERM" == "644" ]]; then
        log_pass "/etc/group has standard permissions (644)"
    elif [[ -n "$GROUP_PERM" ]]; then
        log_warn "/etc/group permissions require review ($GROUP_PERM)"
    else
        log_warn "Unable to read /etc/group permissions"
    fi

    log_info "Checking for world-writable files..."

    WW_COUNT=$(find / -xdev -type f -perm -0002 ! -path "/proc/*" ! -path "/sys/*" 2>/dev/null | wc -l)
    WORLD_WRITABLE=$(find / -xdev -type f -perm -0002 ! -path "/proc/*" ! -path "/sys/*" 2>/dev/null | head -10)

    if [[ "$WW_COUNT" -eq 0 ]]; then
        log_pass "No world-writable files found"
    else
        log_warn "Found $WW_COUNT world-writable files"
        echo "$WORLD_WRITABLE" >> "$REPORT_FILE"
    fi

    log_info "Checking for unowned files..."

    UNOWNED_COUNT=$(find / -xdev \( -nouser -o -nogroup \) ! -path "/proc/*" ! -path "/sys/*" 2>/dev/null | wc -l)
    UNOWNED=$(find / -xdev \( -nouser -o -nogroup \) ! -path "/proc/*" ! -path "/sys/*" 2>/dev/null | head -10)

    if [[ "$UNOWNED_COUNT" -eq 0 ]]; then
        log_pass "No unowned files found"
    else
        log_warn "Found $UNOWNED_COUNT unowned files"
        echo "$UNOWNED" >> "$REPORT_FILE"
    fi
}

#=========================================
# CHECK 8: RUNNING SERVICES
#=========================================
check_services() {
    echo -e "\n${BOLD}${MAGENTA}=== CHECKING RUNNING SERVICES ===${NC}"
    echo "=== SERVICE CHECKS ===" >> "$REPORT_FILE"

    log_info "Checking for potentially risky services..."

    if pgrep -x "telnetd" &>/dev/null || systemctl is-active --quiet telnet.socket 2>/dev/null; then
        log_warn "Telnet service may be running"
    else
        log_pass "Telnet service was not detected"
    fi

    if pgrep -x "vsftpd" &>/dev/null || pgrep -x "proftpd" &>/dev/null || pgrep -x "pure-ftpd" &>/dev/null; then
        log_warn "FTP server detected; review whether it is required"
    else
        log_pass "Common FTP server processes were not detected"
    fi

    if pgrep -x "rshd" &>/dev/null || pgrep -x "rlogind" &>/dev/null; then
        log_warn "RSH/Rlogin service detected"
    else
        log_pass "RSH/Rlogin services were not detected"
    fi

    if pgrep -x "apache2" &>/dev/null || pgrep -x "httpd" &>/dev/null || pgrep -x "nginx" &>/dev/null; then
        log_info "Web server process detected"
    fi

    if pgrep -x "mysql" &>/dev/null || pgrep -x "mariadbd" &>/dev/null || pgrep -x "mysqld" &>/dev/null; then
        log_info "Database server process detected"
    fi
}

#=========================================
# CHECK 9: SYSTEM UPDATES
#=========================================
check_updates() {
    echo -e "\n${BOLD}${MAGENTA}=== CHECKING SYSTEM UPDATES ===${NC}"
    echo "=== UPDATE CHECKS ===" >> "$REPORT_FILE"

    log_info "Checking for available updates..."

    if command -v apt-get &>/dev/null; then
        if ! apt-get update -qq >/dev/null 2>&1; then
            log_warn "Unable to refresh package lists; update information may be outdated"
        fi

        UPDATES=$(apt list --upgradable 2>/dev/null | grep -c "upgradable" || true)

        if [[ "$UPDATES" -eq 0 ]]; then
            log_pass "No available package updates detected"
        elif [[ "$UPDATES" -le 5 ]]; then
            log_warn "$UPDATES package updates available"
        else
            log_warn "$UPDATES package updates available; review patching status"
        fi

    elif command -v dnf &>/dev/null; then
        dnf check-update --quiet >/dev/null 2>&1
        DNF_STATUS=$?

        if [[ "$DNF_STATUS" -eq 0 ]]; then
            log_pass "No available package updates detected"
        elif [[ "$DNF_STATUS" -eq 100 ]]; then
            log_warn "Package updates are available"
        else
            log_warn "Unable to determine DNF update status"
        fi

    elif command -v yum &>/dev/null; then
        log_info "Yum package manager detected; update status requires review"
    else
        log_warn "Unable to identify a supported package manager"
    fi

    log_info "Checking last system update..."

    if [[ -f /var/log/apt/history.log ]]; then
        LAST_UPDATE=$(grep "Start-Date:" /var/log/apt/history.log | tail -1 | cut -d: -f2-)
        log_info "Last recorded APT update: $LAST_UPDATE"
    fi
}

#=========================================
# CHECK 10: LOGGING & AUDITING
#=========================================
check_logging() {
    echo -e "\n${BOLD}${MAGENTA}=== CHECKING LOGGING & AUDITING ===${NC}"
    echo "=== LOGGING CHECKS ===" >> "$REPORT_FILE"

    log_info "Checking system logging service..."

    if systemctl is-active --quiet rsyslog 2>/dev/null; then
        log_pass "rsyslog service is running"
    elif systemctl is-active --quiet syslog-ng 2>/dev/null; then
        log_pass "syslog-ng service is running"
    elif systemctl is-active --quiet systemd-journald 2>/dev/null; then
        log_pass "systemd-journald is running"
    else
        log_warn "No active system logging service detected"
    fi

    log_info "Checking audit daemon..."

    if command -v auditd &>/dev/null; then
        if systemctl is-active --quiet auditd 2>/dev/null; then
            log_pass "auditd is running"
        else
            log_warn "auditd is installed but not running"
        fi
    else
        log_warn "auditd is not installed"
    fi

    log_info "Checking log directory..."

    if [[ -d /var/log ]]; then
        LOG_SIZE=$(du -sh /var/log 2>/dev/null | awk '{print $1}')
        log_info "Log directory size: $LOG_SIZE"
    fi
}

#=========================================
# CHECK 11: CRON JOBS
#=========================================
check_cron_jobs() {
    echo -e "\n${BOLD}${MAGENTA}=== CHECKING CRON JOBS ===${NC}"
    echo "=== CRON JOB CHECKS ===" >> "$REPORT_FILE"

    log_info "Checking system cron jobs..."

    CRON_DIRS=(
        "/etc/cron.daily"
        "/etc/cron.hourly"
        "/etc/cron.weekly"
        "/etc/cron.monthly"
        "/etc/cron.d"
    )

    for dir in "${CRON_DIRS[@]}"; do
        if [[ -d "$dir" ]]; then
            CRON_COUNT=$(find "$dir" -maxdepth 1 -type f 2>/dev/null | wc -l)
            log_info "$dir: $CRON_COUNT scheduled task files"
        fi
    done

    log_info "Checking user crontabs..."

    USER_CRON_FOUND=false

    for CRON_DIR in /var/spool/cron/crontabs /var/spool/cron; do
        if [[ -d "$CRON_DIR" ]]; then
            USER_CRONS=$(find "$CRON_DIR" -maxdepth 1 -type f 2>/dev/null)

            if [[ -n "$USER_CRONS" ]]; then
                log_info "User crontabs found in $CRON_DIR"
                echo "$USER_CRONS" >> "$REPORT_FILE"
                USER_CRON_FOUND=true
            fi
        fi
    done

    if [[ "$USER_CRON_FOUND" == false ]]; then
        log_pass "No user crontab files detected in standard locations"
    fi

    log_info "Checking cron access permissions..."

    if [[ -f /etc/cron.allow ]]; then
        log_pass "cron.allow exists (access is restricted to listed users)"
    elif [[ -f /etc/cron.deny ]]; then
        log_warn "cron.deny exists; review permitted cron access"
    else
        log_warn "Neither cron.allow nor cron.deny exists; review system defaults"
    fi
}

#=========================================
# CHECK 12: KERNEL SECURITY
#=========================================
check_kernel_security() {
    echo -e "\n${BOLD}${MAGENTA}=== CHECKING KERNEL SECURITY ===${NC}"
    echo "=== KERNEL SECURITY CHECKS ===" >> "$REPORT_FILE"

    log_info "Checking ASLR..."

    ASLR=$(cat /proc/sys/kernel/randomize_va_space 2>/dev/null)

    if [[ "$ASLR" == "2" ]]; then
        log_pass "ASLR is fully enabled"
    elif [[ "$ASLR" == "1" ]]; then
        log_warn "ASLR is partially enabled"
    elif [[ -n "$ASLR" ]]; then
        log_fail "ASLR is disabled"
    else
        log_warn "Unable to read ASLR setting"
    fi

    log_info "Checking kernel exec-shield..."

    if [[ -f /proc/sys/kernel/exec-shield ]]; then
        EXEC_SHIELD=$(cat /proc/sys/kernel/exec-shield 2>/dev/null)

        if [[ "$EXEC_SHIELD" == "1" ]]; then
            log_pass "Exec-shield is enabled"
        else
            log_warn "Exec-shield is disabled"
        fi
    else
        log_info "Exec-shield setting is not available on this kernel"
    fi

    log_info "Checking kernel version..."

    KERNEL_VER=$(uname -r)
    log_info "Running kernel: $KERNEL_VER"

    log_info "Checking loaded kernel modules..."

    if command -v lsmod &>/dev/null; then
        MODULE_COUNT=$(lsmod 2>/dev/null | awk 'NR>1 {count++} END {print count+0}')
        log_info "Loaded kernel modules: $MODULE_COUNT"
    else
        log_warn "lsmod command is unavailable"
    fi
}

#=========================================
# GENERATE REPORT
#=========================================
generate_report() {
    SCAN_END_TIME=$(date +"%Y-%m-%d %H:%M:%S")

    {
        echo ""
        echo "========================================"
        echo "             SCAN SUMMARY"
        echo "========================================"
        echo "Scan Started:  $SCAN_START_TIME"
        echo "Scan Finished: $SCAN_END_TIME"
        echo "Total Checks:  $TOTAL_CHECKS"
        echo "Passed:        $PASSED_CHECKS"
        echo "Warnings:      $WARNINGS_FOUND"
        echo "Failed:        $ISSUES_FOUND"
        echo "========================================"
        echo "Report saved to: $REPORT_FILE"
    } >> "$REPORT_FILE"

    echo ""
    echo -e "${CYAN}========================================${NC}"
    echo -e "${CYAN}             SCAN SUMMARY${NC}"
    echo -e "${CYAN}========================================${NC}"
    echo -e "${WHITE}Scan Started:  $SCAN_START_TIME${NC}"
    echo -e "${WHITE}Scan Finished: $SCAN_END_TIME${NC}"
    echo -e "${WHITE}Total Checks:  $TOTAL_CHECKS${NC}"
    echo -e "${GREEN}Passed:        $PASSED_CHECKS${NC}"
    echo -e "${YELLOW}Warnings:      $WARNINGS_FOUND${NC}"
    echo -e "${RED}Failed:        $ISSUES_FOUND${NC}"
    echo -e "${CYAN}========================================${NC}"
    echo -e "${WHITE}Report saved to: ${BOLD}$REPORT_FILE${NC}"
    echo ""
}

#=========================================
# DISPLAY HELP
#=========================================
display_help() {
    echo -e "${BOLD}${CYAN}Linux Security Scanner v$VERSION${NC}"
    echo ""
    echo "Usage: $0 [OPTIONS]"
    echo ""
    echo "Options:"
    echo "  -h, --help       Display this help message"
    echo "  -v, --version    Display version information"
    echo "  -q, --quiet      Quiet mode (disable colored output)"
    echo "  -o, --output     Specify output file"
    echo "  --users          Only check user accounts and password policy"
    echo "  --ssh            Only check SSH configuration"
    echo "  --network        Only check network and firewall"
    echo "  --files          Only check file permissions and SUID/SGID"
    echo "  --all            Run all checks (default)"
    echo ""
    echo "Examples:"
    echo "  sudo $0"
    echo "  sudo $0 --ssh"
    echo "  sudo $0 --network"
    echo "  sudo $0 -o report.txt"
    echo ""
    echo "Note: Run with sudo for a more complete scan."
}

#=========================================
# DISPLAY VERSION
#=========================================
display_version() {
    echo "Linux Security Scanner version $VERSION"
    echo "Copyright (C) $(date +%Y) Duaa Khan"
    echo "License: MIT"
}

#=========================================
# MAIN FUNCTION
#=========================================
main() {

    # Process command-line arguments
    while [[ $# -gt 0 ]]; do
        case "$1" in
            -h|--help)
                display_help
                exit 0
                ;;
            -v|--version)
                display_version
                exit 0
                ;;
            -o|--output)
                if [[ -z "${2:-}" ]]; then
                    echo "[ERROR] Please provide a filename after $1"
                    exit 1
                fi
                REPORT_FILE="$2"
                shift 2
                ;;
            -q|--quiet)
                QUIET_MODE=true
                shift
                ;;
            --users)
                SCAN_MODE="users"
                shift
                ;;
            --ssh)
                SCAN_MODE="ssh"
                shift
                ;;
            --network)
                SCAN_MODE="network"
                shift
                ;;
            --files)
                SCAN_MODE="files"
                shift
                ;;
            --all)
                SCAN_MODE="all"
                shift
                ;;
            *)
                echo "[ERROR] Unknown option: $1"
                echo "Use --help to see available options."
                exit 1
                ;;
        esac
    done

    # Apply quiet mode
    if [[ "$QUIET_MODE" == true ]]; then
        RED=''
        GREEN=''
        YELLOW=''
        BLUE=''
        MAGENTA=''
        CYAN=''
        WHITE=''
        NC=''
        BOLD=''
    fi

    # Initialize scanner
    init_scanner

    # Run selected checks
    case "$SCAN_MODE" in
        users)
            check_user_accounts
            check_password_policy
            ;;
        ssh)
            check_ssh_config
            ;;
        network)
            check_firewall
            check_open_ports
            ;;
        files)
            check_file_permissions
            check_suid_sgid
            ;;
        all)
            check_user_accounts
            check_password_policy
            check_ssh_config
            check_firewall
            check_open_ports
            check_suid_sgid
            check_file_permissions
            check_services
            check_updates
            check_logging
            check_cron_jobs
            check_kernel_security
            ;;
    esac

    # Generate final report
    generate_report

    # Exit with appropriate status
    if [[ "$ISSUES_FOUND" -gt 0 ]]; then
        exit 1
    elif [[ "$WARNINGS_FOUND" -gt 0 ]]; then
        exit 2
    else
        exit 0
    fi
}

#=========================================
# SCRIPT ENTRY POINT
#=========================================
main "$@"
