#!/usr/bin/env python3
"""
File System Security Checks Module
Checks file permissions and security issues.
"""

import os
import subprocess
import stat # Import file permission constants
from pathlib import Path # Import path handling tools
from colorama import Fore, Style

def run_command(command): # Function to run terminal commands
    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=30
        )
        return result.stdout.strip(), result.stderr.strip(), result.returncode
    except Exception as e:
        return "", str(e), -1
    
def check_ssh_keys(): # Function to check SSH (Secure Shell Network) key permissions
    print(f"{Fore.CYAN}[*] Checking SSH key permissions...{Style.RESET_ALL}")

    ssh_dir = Path.home() / '.ssh' # Path to SSH directory
    issues = []

    if not ssh_dir.exists(): # If .ssh folder doesn't exist, return result
        return {
            'name': 'SSH Key Permissions',
            'status': 'no ssh keys',
            'severity': 'info',
            'message': 'No SSH directory found',
            'details': {'issues': []}
        }
    
    # Check common private key files
    key_files = [ # List of common SSH key filenames
        'id_rsa', 'id_dsa', 'id_ecdsa', 'id_ed25519',
        'id_rsa_github', 'id_rsa_gitlab'
    ]

    for key_file in key_files: # Loop through each possible key file
        key_path = ssh_dir / key_file # Build full path

        if key_path.exists():
            file_stat = key_path.stat() # Get file information
            file_mode = stat.filemode(file_stat.st_mode) # Get permission string

            # Check if file is readable by others
            if file_stat.st_mode & stat.S_IROTH: # If others can read
                issues.append(f"{key_file}: readable by others ({file_mode})")
            elif file_stat.st_mode & stat.S_IRGRP: # If group can read
                issues.append(f"{key_file}: readable by group ({file_mode})")

    # Check .ssh directory permissions
    ssh_stat = ssh_dir.stat() # Get directory info
    ssh_mode = stat.filemode(ssh_stat.st_mode) # Get permission string

    if ssh_stat.st_mode & stat.S_IWOTH: #If others can write to directory
        issues.append(f".ssh directory: writable by others ({ssh_mode})")

    # Determine severity
    if issues:
        severity = 'critical'
        message = f"Found {len(issues)} SSH permission issue(s)"
        status = f'{len(issues)} issue(s)'
    else:
        severity = 'good'
        message = "SSH key permissions are secure"
        status = 'secure'

    return {
        'name': 'SSH Key Permissions',
        'status': status,
        'severity': severity,
        'message': message,
        'details': {'issues': issues}
    }

def check_home_directory_permissions(): # Function to check home folder permissions
    print(f"{Fore.CYAN}[*] Checking home directory permissions...{Style.RESET_ALL}")

    home_dir = Path.home()
    sensitive_dirs = ['Documents', 'Desktop', 'Downloads'] # Folders to check
    issues = []

    # Check specific sensitive locations
    for dir_name in sensitive_dirs:
        dir_path = home_dir / dir_name

        if not dir_path.exists():
            continue

        try: # Only check top-level files (not recursive to save time)
            for item in dir_path.iterdir():
                if item.is_file():
                    file_stat = item.stat()

                    # Check if world-readable
                    if file_stat.st_mode & stat.S_IROTH: # If others can read
                        sensitive_extensions = ['.txt', '.pdf', '.doc', '.docx', '.key', '.pem'] # Sensitive file types

                        if item.suffix.lower() in sensitive_extensions or 'password' in item.name.lower(): # If sensitive
                            file_mode = stat.filemode(file_stat.st_mode) # Get permission string
                            issues.append(f"{dir_name}/{item.name}: world-readable ({file_mode})") # Add issue

                            if len(issues) >= 10: 
                                break

        except PermissionError:
            continue 

        if len(issues) >= 10:
            break

    # Determine severity
    if issues:
        severity = 'warning'
        message = f"Found {len(issues)} world-readable file(s) in home directory"
        status = f'{len(issues)} issue(s)'
    else: 
        severity = 'good'
        message = "No world-readable sensitive files found"
        status = 'secure'

    return {
        'name': 'Home Directory Permissions',
        'status': status,
        'severity': severity,
        'message': message,
        'details': {'issues': issues[:10]}  # Only return first 10 issues
    }

def check_suid_binaries(): # Function to check for SUID (Set User ID, file's owner only) programs
    print(f"{Fore.CYAN}[*] Checking for SUID/SGID binaries...{Style.RESET_ALL}")

    # Common safe SUID binaries (whitelist)
    safe_suid = { # Safe SUID programs to ignore
        '/usr/bin/sudo', '/usr/bin/su', '/usr/libexec/security_authtrampoline',
        '/usr/bin/login', '/usr/bin/passwd', '/usr/sbin/traceroute',
        '/usr/sbin/traceroute6', '/usr/bin/chsh'
    }

    # Search common directories for SUID binaries
    search_paths = ['/usr/bin', '/usr/sbin', '/usr/local/bin']
    unusual_suid = []

    for search_path in search_paths:
        if not os.path.exists(search_path): # If directory doesn't exist
            continue

        # Find command to locate SUID binaries
        stdout, stderr, returncode = run_command([
            'find', search_path, # In this directory
            '-type', 'f', # Only files
            '-perm', '+4000', # With SUID bit set (file owner permission)
            '-o', # Or
            '-perm', '+2000' # With SGID bit set (file group permissions)
        ])

        if returncode == 0 and stdout:
            for binary in stdout.split('\n'):
                if binary and binary not in safe_suid:
                    unusual_suid.append(binary)
            
    # Determine severity
    if unusual_suid:  # If found unusual SUID programs
        severity = 'warning'
        message = f"Found {len(unusual_suid)} unusual SUID/SGID binary(ies)"
        status = f'{len(unusual_suid)} found'
    else:
        severity = 'good'
        message = "No unusual SUID/SGID binaries found"
        status = 'clean'
    
    return {
        'name': 'SUID/SGID Binaries',
        'status': status,
        'severity': severity,
        'message': message,
        'details': {'unusual_binaries': unusual_suid[:10]}
    }

def check_application_permissions(): # Function to check app permissions
    print(f"{Fore.CYAN}[*] Checking application permissions...{Style.RESET_ALL}")

    apps_dir = Path('/Applications')
    issues = []

    if not apps_dir.exists():
        return {
            'name': 'Application Permissions',
            'status': 'not found',
            'severity': 'warning',
            'message': 'Applications directory not found',
            'details': {'issues': []}
        }
    
    try:
        app_count = 0 # Checked apps counters
        for app in apps_dir.iterdir():
            if app.suffix == '.app':
                app_count += 1

                try:
                    app_stat = app.stat() # App info

                    # Check if world-writable
                    if app_stat.st_mode & stat.S_IWOTH: # If others can modify
                        app_mode = stat.filemode(app_stat.st_mode)
                        issues.append(f"{app.name}: world-writable ({app_mode})")
                except:
                    pass

                if app_count >= 20:
                    break
    except PermissionError: # If can't access Applications
        return {
            'name': 'Application Permissions',
            'status': 'permission denied',
            'severity': 'warning',
            'message': 'Cannot check application permissions',
            'details': {'issues': []}
        }
    
    # Determine severity
    if issues:
        severity = 'critical'
        message = f"Found {len(issues)} application(s) with dangerous permissions"
        status = f'{len(issues)} issue(s)'
    else:
        severity = 'good'
        message = f"Application permissions are secure (checked {app_count} apps)"
        status = 'secure'

    return {
        'name': 'Application Permissions',
        'status': status,
        'severity': severity,
        'message': message,
        'details': {'issues': issues}
    }

def check_file_security(): # Main function to run all file checks
    print(f"\n{Fore.YELLOW}=== File System Security Checks ==={Style.RESET_ALL}\n")

    results = []

    # Run all file checks
    results.append(check_ssh_keys()) # Check SSH keys
    results.append(check_home_directory_permissions()) # Check home directory
    results.append(check_suid_binaries()) # Check SUID binaries
    results.append(check_application_permissions()) # Check applications

    # Print summary
    print(f"\n{Fore.YELLOW}=== Check Summary ==={Style.RESET_ALL}")
    for result in results:
        if result['severity'] == 'good':
            color = Fore.GREEN
            symbol = '✓'
        elif result['severity'] == 'critical':
            color = Fore.RED
            symbol = '✗'
        elif result['severity'] == 'info':
            color = Fore.BLUE
            symbol = 'ℹ'
        else: # If warning
            color = Fore.YELLOW
            symbol = '⚠'

        print(f"{color}{symbol} {result['name']}: {result['status']}{Style.RESET_ALL}")

    return results

if __name__ == "__main__": 
    from colorama import init
    init()

    print("Testing File Security Checks Module\n")
    results = check_file_security()

    print("\n=== Detailed Results ===")
    for result in results:
        print(f"\n{result['name']}:")
        print(f"  Status: {result['status']}")
        print(f"  Severity: {result['severity']}")
        print(f"  Message: {result['message']}")
        if result['details'].get('issues'):  # If there are issues
            print(f"  Issues found:")
            for issue in result['details']['issues']:
                print(f"    - {issue}")