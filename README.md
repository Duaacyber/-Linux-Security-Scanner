# 🐧 Linux Security Scanner

A bash-based security auditing tool that scans a Linux system for common misconfigurations and vulnerabilities, and generates a clear, actionable report.

---

## 📌 Motivation

Most Linux systems are left with default configurations that quietly introduce security risks — weak SSH settings, overly permissive files, unnecessary open ports, or forgotten SUID binaries that can be abused for privilege escalation.

I built this tool to practice real-world security auditing: understanding *what* misconfigurations actually look like on a live system, and *how* to detect them programmatically instead of just reading about them. It reflects the kind of first-pass system hardening check a security analyst or sysadmin would run.

---

## ⚙️ Features

The scanner checks a system across 12 key security areas:

#
## 🔍 Security Checks Performed

| # | Security Check | What It Checks |
|---|---|---|
| 1 | 👤 User Account Security | Identifies unusual or potentially risky user accounts and account configurations. |
| 2 | 🔑 Password Policy | Checks password aging, complexity, and account lockout policies. |
| 3 | 🔐 SSH Configuration | Detects insecure SSH settings, such as root login and weak configurations. |
| 4 | 🔥 Firewall Status | Checks whether the system firewall is installed, enabled, and active. |
| 5 | 🌐 Open Port Scanning | Identifies listening network ports that may expose unnecessary services. |
| 6 | 🚩 SUID/SGID Detection | Identifies SUID/SGID files that may introduce privilege escalation risks. |
| 7 | 📂 File Permission Auditing | Checks for insecure file permissions, including world-writable files. |
| 8 | 🛠️ Service Monitoring | Reviews running services and identifies potentially unnecessary services. |
| 9 | 🔄 Update Checking | Checks for outdated system packages that may contain known vulnerabilities. |
| 10 | 📝 Logging Verification | Verifies whether system logging services are active and configured. |
| 11 | ⏰ Cron Job Auditing | Reviews system cron directories, user crontabs, and cron access permissions. |
| 12 | 🧬 Kernel Security Checks | Examines kernel-level security and hardening settings. |
---

## 🚀 Usage

```bash
# Make executable
chmod +x security_scanner.sh

# Run a full scan (recommended with sudo)
sudo ./security_scanner.sh

# Check specific areas only
sudo ./security_scanner.sh --ssh
sudo ./security_scanner.sh --network
sudo ./security_scanner.sh --users
sudo ./security_scanner.sh --files

# Save output to a custom file
sudo ./security_scanner.sh -o my_report.txt

# Help
./security_scanner.sh --help
```

---

## 📊 Sample Output

```
==========================================
   LINUX SECURITY SCANNER - REPORT
==========================================
[+] SSH Configuration      : 2 issues found (root login enabled)
[+] Firewall Status        : ACTIVE
[+] Open Ports             : 3 listening (22, 80, 443)
[+] SUID/SGID Files        : 1 unexpected binary flagged
[+] File Permissions       : 2 world-writable files found
[+] Kernel Security        : OK
==========================================
Full report saved to: report.txt
```


---

## 🧠 What I Learned

- How SUID/SGID misconfigurations can be exploited for privilege escalation, and why auditing them matters
- How to parse and interpret SSH daemon configuration for security weaknesses
- How firewall and open-port checks form the first line of defense in system hardening
- How to structure a bash tool with modular flags (`--ssh`, `--network`, etc.) for targeted use
- The gap between *reading* about Linux security concepts and *detecting* them programmatically

---

## 🛠️ Built With

`Bash` `Linux` `Shell Scripting`

---
This project is licensed under the MIT License. See the LICENSE file for details.
---

## 👩‍💻 About Me

Aspiring cybersecurity student building practical, hands-on skills through self-directed projects like this one, ahead of pursuing a Bachelor's degree in Cybersecurity.

- GitHub: [@Duaacyber](https://github.com/Duaacyber)
