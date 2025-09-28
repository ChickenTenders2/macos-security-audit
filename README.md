# macOS Security Audit Script

This is a comprehensive security audit tool for macOS systems that check system configuration, file permissions, network services, and provides actionable security recommendations through a HTML report.

## Features and What They Check For
- System security status (SIP, FileVault, Gatekeeper)
  - If FileVault disk encryption on
  - If SIP is enabled
  - If Gatekeeper is blocking unsigned apps
  - If firewall is on
  - If automatic security updates are enabled
- User account security analysis
  - How many admin users exists
  - If automatic login is enabled
  - If screen lock/password is required
  - If Touch ID is set up
- File permission auditing
  - If sensitive files can be read by everyone
  - If important folders have weak permissions
  - If SSH keys are properly protected
  - If downloads have quarantine attributes
- Network service scanning
  - If SSH remote login is enabled
  - If screen sharing is turned on
  - If file sharing is active
  - What ports are open
  - What WiFi networks are saved
- Running Services
  - What nertwork services are running
  - If Bluetooth is discoverable
  - If AirDrop is configured safely
  - What processes are listening on network ports
- Software Status
  - If macOS is up to date
  - If XProtect (built-in antimalware) is active
  - If apps need security updates

### Definitions
- SIP (System Integrity Protection)
  - Apple's security feature that protects critical system files and processes
  - Prevents malware (and even root users) from modifying core macOS components
  - This script checks if this protection is enabled
- FileVault
  - Full disk encryption for Mac
  - Scrambles all data on your hard drive so it's unreadable without your password
  - This script verifies if your disk is encrypted
- Gatekeeper
  - Checks that downloaded apps are from trusted developers
  - Prevents malicious software from running automatically
  - This script checks if this protection is active

## Installation
```bash
git clone [your-repo-url]
cd macos-security-audit
python3 -m venv audit_env
source audit_env/bin/activate
pip install -r requirements.txt