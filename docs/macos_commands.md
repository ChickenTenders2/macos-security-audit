## **macOS Security Commands Research**

### **docs/macos_commands.md**
```markdown

# macOS Security Commands Reference

## System Security
- `csrutil status` - Check System Integrity Protection
- `spctl --status` - Check Gatekeeper status
- `fdesetup status` - Check FileVault encryption
- `system_profiler SPSoftwareDataType` - Get system info

## User Accounts
- `dscl . -list /Users` - List all users
- `dscl . -read /Users/username` - Get user details
- `groups username` - Get user groups

## Network & Services
- `netstat -an` - Show network connections
- `lsof -i` - Show network processes
- `systemsetup -getremotelogin` - Check SSH status 
- `sudo /usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate` - Firewall status

## File System
- `ls -la` - Detailed file permissions
- `find /path -perm 777` - Find world-writable files (Modifiable files by user)
- `xattr filename` - Check quarantine attributes (Untrusted source indicator)