# 🐧 Linux Security Scanner

A bash-based security auditing tool that scans a Linux system for common misconfigurations and vulnerabilities, and generates a clear, actionable report.

---

## 📌 Motivation

Most Linux systems are left with default configurations that quietly introduce security risks — weak SSH settings, overly permissive files, unnecessary open ports, or forgotten SUID binaries that can be abused for privilege escalation.

I built this tool to practice real-world security auditing: understanding *what* misconfigurations actually look like on a live system, and *how* to detect them programmatically instead of just reading about them. It reflects the kind of first-pass system hardening check a security analyst or sysadmin would run.

---

## ⚙️ Features

The scanner checks a system across 11 key security areas:

| Area | What it checks |
|---|---|
| 👤 User Account Auditing | Flags unusual or risky user accounts |
| 🔑 Password Policy | Checks password aging, complexity, and lockout rules |
| 🔐 SSH Configuration | Detects weak SSH settings (e.g., root login, weak ciphers) |
| 🔥 Firewall Status | Confirms whether a firewall is active |
| 🌐 Open Port Scanning | Lists listening ports that may be unnecessary |
| 🚩 SUID/SGID Detection | Finds binaries that can be exploited for privilege escalation |
| 📂 File Permission Auditing | Flags world-writable or misconfigured files |
| 🛠️ Service Monitoring | Reviews running services for unnecessary exposure |
| 🔄 Update Checking | Flags outdated packages that may carry known vulnerabilities |
| 📝 Logging Verification | Confirms system logging is active and configured |
| 🧬 Kernel Security Checks | Checks kernel-level hardening settings |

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
*(Replace this with a real snippet from your own scan output for authenticity.)*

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

## 🔭 Future Improvements

- [ ] Add a `--report-html` option to export a formatted HTML report
- [ ] Add severity ratings (Low/Medium/High/Critical) per finding
- [ ] Add a config file to customize which checks run by default
- [ ] Write unit tests for individual check functions

---

## 👩‍💻 About Me

Aspiring cybersecurity student building practical, hands-on skills through self-directed projects like this one, ahead of pursuing a Bachelor's degree in Cybersecurity.

- GitHub: [@Duaacyber](https://github.com/Duaacyber)
