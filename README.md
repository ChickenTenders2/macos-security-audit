# macOS Security Audit Script

This is a comprehensive security audit tool for macOS systems that check system configuration, file permissions, network services, and provides actionable security recommendations through a HTML report.

![Security Score](https://img.shields.io/badge/Security-Audit-blue)
![Python](https://img.shields.io/badge/Python-3.8+-green)
![Platform](https://img.shields.io/badge/Platform-macOS-lightgrey)
![License](https://img.shields.io/badge/License-MIT-yellow)

## 🎯 Features and What They Check For
- **System security status (SIP, FileVault, Gatekeeper)**
  - If FileVault disk encryption on
  - If SIP is enabled
  - If Gatekeeper is blocking unsigned apps
  - If firewall is on
  - If automatic security updates are enabled
- **User account security analysis**
  - How many admin users exists
  - If automatic login is enabled
  - If screen lock/password is required
  - If Touch ID is set up
- **File permission auditing**
  - If sensitive files can be read by everyone
  - If important folders have weak permissions
  - If SSH keys are properly protected
  - If downloads have quarantine attributes
- **Network service scanning**
  - If SSH remote login is enabled
  - If screen sharing is turned on
  - If file sharing is active
  - What ports are open
  - What WiFi networks are saved
- **Running Services**
  - What nertwork services are running
  - If Bluetooth is discoverable
  - If AirDrop is configured safely
  - What processes are listening on network ports
- **Software Status**
  - If macOS is up to date
  - If XProtect (built-in antimalware) is active
  - If apps need security updates

### Definitions
- **SIP (System Integrity Protection)**
  - Apple's security feature that protects critical system files and processes
  - Prevents malware (and even root users) from modifying core macOS components
  - This script checks if this protection is enabled
- **FileVault**
  - Full disk encryption for Mac
  - Scrambles all data on your hard drive so it's unreadable without your password
  - This script verifies if your disk is encrypted
- **Gatekeeper**
  - Checks that downloaded apps are from trusted developers
  - Prevents malicious software from running automatically
  - This script checks if this protection is active

## 📋 Requirements

- **macOS 10.15+** (Catalina or later)
- **Python 3.8+**
- **Admin privileges** (for some system-level checks)

## 🚀 Installation

### Clone the Repository
```bash
git clone https://github.com/ChickenTenders2/macos-system-security-analysis-tool
cd macos-security-audit
```

### Set Up Virtual Environment
```bash
python3 -m venv audit_env
source audit_env/bin/activate
```

### Install Dependencies
```bash
pip install -r requirements.txt
```

## 💻 Usage

### Basic Scan
```bash
python3 src/main.py
```

### Custom Output Location
```bash
python3 src/main.py -o reports/my_audit.html
```

### Verbose Mode
```bash
python3 src/main.py -v
```

### View Help
```bash
python3 src/main.py --help
```

## 📊 Example Output
```
╔═══════════════════════════════════════╗
║           macOS Security Audit        ║
║              Version 1.0              ║
╚═══════════════════════════════════════╝

Starting security audit at: 2025-11-03 14:30:00

✓ Environment check passed
Report will be saved to: reports/audit_report.html

=== System Security Checks ===
✓ System Integrity Protection (SIP): enabled
✓ FileVault Disk Encryption: enabled
✓ Gatekeeper: enabled
⚠ Application Firewall: disabled

=== Check Summary ===
Overall Security Score: 7.8/10

✓ Passed: 15/20 checks
⚠ Warnings: 4
✗ Critical: 1

✓ Report generated successfully!
📄 Open report: file:///path/to/reports/audit_report.html
```

## 🔒 Security Checks Explained

### What Gets Checked?
- ✅ System-level security features (SIP, FileVault, Gatekeeper)
- ✅ User authentication and privilege settings
- ✅ File and directory permissions
- ✅ Network services and configurations
- ✅ Firewall and sharing settings

### What Does NOT Get Checked?
- ❌ Content inside files (documents, images, etc.)
- ❌ External websites or cloud services
- ❌ Malware scanning (use dedicated antivirus)
- ❌ Active network intrusion detection

## 🛠️ Technologies Used

- **Python 3.8+** - Core programming language
- **subprocess** - System command execution
- **pathlib/os** - File system operations
- **argparse** - Command-line interface
- **colorama** - Terminal color output
- **HTML/CSS** - Report generation
- **macOS Security APIs** - csrutil, fdesetup, spctl, systemsetup

## 🎓 Educational Purpose

This tool was developed as a cybersecurity learning project to understand:
- macOS security architecture
- System-level security auditing
- Python automation for security tasks
- Security vulnerability assessment
- Professional security reporting

## ⚠️ Disclaimer

This tool is for **educational and personal security assessment purposes only**. Always:
- Get permission before auditing systems you don't own
- Use responsibly and ethically
- Comply with local laws and regulations
- Don't use for malicious purposes

## 🤝 Contributing

Contributions are welcome! Please feel free to submit issues or pull requests.

## 👤 Author

**Zi Liang Woon**
- GitHub: [@ChickenTenders2](https://github.com/ChickenTenders2)
- LinkedIn: [Zi Liang Woon](https://www.linkedin.com/in/zlw2/)