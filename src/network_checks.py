#!/usr/bin/env python3
"""
Network Security Checks Module
Checks network services, ports, and sharing settings.
"""

import subprocess
import re # Regex for parsing
from colorama import Fore, Style

def run_command(command): # Run a shell command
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
    
def check_sharing_services(): # Function to check macOS sharing services
    print(f"{Fore.CYAN}[*] Checking sharing services...{Style.RESET_ALL}")

    services_to_check = { # Dictionary of services to check
        'RemoteLogin': 'SSH (Remote Login)',  # SSH service
        'ScreenSharing': 'Screen Sharing',  # VNC/Screen Sharing
        'FileSharing': 'File Sharing',  # AFP/SMB file sharing
        'RemoteManagement': 'Remote Management',  # Apple Remote Desktop
        'RemoteAppleEvent': 'Remote Apple Events'  # AppleScript remote events
    }

    enabled_services = []

    for service_key, service_name in services_to_check.items():
        # Check if service is enabled
        stdout, stderr, returncode = run_command([
            'sudo', 'systemsetup', f'-get{service_key.lower()}]'
        ])

        if 'On' in stdout or 'enabled' in stdout.lower():
            enabled_services.append(service_name)

    # Checking with launchctl for some services
    stdout, stderr, returncode = run_command(['launchctl', 'list'])

    if 'com.openssh.sshd' in stdout: # If SSH daemon is running
        if 'SSH (Remote Login)' not in enabled_services:
            enabled_services.append('SSH (Remote Login)')

    # Determine severity
    if len(enabled_services) >= 3: # If 3 or more services enabled
        severity = 'critical'
        message = f"{len(enabled_services)} sharing services enabled - high attack surface"
        status = f'{len(enabled_services)} enabled'
    elif len(enabled_services) > 0: # If 1 or 2 services enabled
        severity = 'warning'
        message = f"{len(enabled_services)} sharing service(s) enabled"
        status = f'{len(enabled_services)} enabled'
    else:
        severity = 'good'
        message = "No sharing services enabled"
        status = 'disabled'

    return {
        'name': 'Sharing Services',
        'status': status,
        'severity': severity,
        'message': message,
        'details': {'enabled_services': enabled_services}
    }

def check_open_ports(): # Function to scan for open network ports
    print(f"{Fore.CYAN}[*] Scanning open ports...{Style.RESET_ALL}")

    # Use netstat to check listening ports
    stdout, stderr, returncode = run_command([
        'netstat', '-an', '-p', 'tcp' # TCP listening ports
    ])

    if returncode != 0:
        return {
            'name': 'Open Ports',
            'status': 'unknown',
            'severity': 'warning',
            'message': 'Could not scan open ports',
            'details': {'open_ports': []}
        }

    listening_ports = []

    # Parse netstat output
    for line in stdout.split('\n'):
        if 'LISTEN' in line:
            parts = line.split()
            if len(parts) >= 4: 
                local_address = parts[3] # Get local address and port

            # Extract port number
            if '.' in local_address: # If IPv4 format
                port = local_address.split('.')[-1]
            elif ':' in local_address:  # If IPv6 format
                port = local_address.split(':')[-1]
            else:
                continue

            try: # Try converting to number
                port_num = int(port)
                if port_num not in listening_ports:
                    listening_ports.append(port_num)
            except:
                pass
    
    listening_ports.sort()

    # Identify common risky ports
    risky_ports = {
        22: 'SSH',  # SSH
        23: 'Telnet',  # Telnet (very insecure)
        3389: 'RDP',  # Remote Desktop
        5900: 'VNC',  # VNC/Screen Sharing
        445: 'SMB'  # SMB file sharing
    }

    found_risky = []
    for port in listening_ports:
        if port in risky_ports:
            found_risky.append(f"{port} ({risky_ports[port]})")

    # Determine severity
    if found_risky:
        severity = 'warning'
        message = f"Found {len(found_risky)} risky open port(s)"
        status = f'{len(listening_ports)} open'
    elif len(listening_ports) > 10:
        severity = 'warning'
        message = f"Many open ports ({len(listening_ports)}) - review necessary services"
        status = f'{len(listening_ports)} open'
    else:
        severity = 'good'
        message = f"{len(listening_ports)} open port(s) - appears normal"
        status = f'{len(listening_ports)} open'

    return {
        'name': 'Open Ports',
        'status': status,
        'severity': severity,
        'message': message,
        'details': {
            'total_ports': len(listening_ports),
            'risky_ports': found_risky,
            'all_ports': listening_ports[:20]
        }
    }

def check_firewall_detailed(): # Function to check firewall configuration
    print(f"{Fore.CYAN}[*] Checking firewall configuration...{Style.RESET_ALL}")

    # Get global firewall state
    stdout, stderr, returncode = run_command([ # Check if firewall is on
        '/usr/libexec/ApplicationFirewall/socketfilterfw',
        '--getglobalstate'
    ])

    firewall_enabled = 'enabled' in stdout.lower()

    # Get firewall mode (allow/block by default)
    stdout2, stderr2, returncode2 = run_command([
        '/usr/libexec/ApplicationFirewall/socketfilterfw',
        '--getblockall'
    ])

    block_all = 'enabled' in stdout2.lower()

    # Get stealth mode status
    stdout3, stderr3, returncode3 = run_command([
        '/usr/libexec/ApplicationFirewall/socketfilterfw',
        '--getstealthmode'
    ])

    stealth_mode = 'enabled' in stdout3.lower()
    
    # Build status message
    details = []  # Configuration details
    
    if not firewall_enabled: 
        severity = 'critical'
        message = "Application Firewall is disabled"
        status = 'disabled'
    else: 
        severity = 'good'
        status = 'enabled'
        
        if block_all:
            details.append("Block all mode enabled")
            message = "Firewall enabled with maximum protection (block all)"
        else:
            details.append("Selective blocking mode")
            message = "Firewall enabled with selective blocking"
        
        if stealth_mode:
            details.append("Stealth mode enabled")
        else:
            details.append("Stealth mode disabled (consider enabling)")
            severity = 'warning'
    
    return {
        'name': 'Firewall Configuration',
        'status': status,
        'severity': severity,
        'message': message,
        'details': {'configuration': details}
    } 
    
def check_wifi_networks(): # Function to check saved WiFi networks
    print(f"{Fore.CYAN}[*] Checking WiFi networks...{Style.RESET_ALL}")

    stdout, stderr, returncode = run_command([
        'networksetup', '-listpreferredwirelessnetworks', 'en0' # List for saved networks
    ])

    if returncode != 0:
        stdout, stderr, returncode = run_command([
            'networksetup', '-listpreferredwirelessnetworks', 'en1' # Try different interface
        ])

    if returncode != 0:
        return {
            'name': 'WiFi Networks',
            'status': 'unknown',
            'severity': 'info',
            'message': 'Could not check WiFi networks',
            'details': {}
        }
    
    # Parse network list
    networks = [] # Network names
    open_networks = [] # Potentially insecure networks

    for line in stdout.split('\n'):
        line = line.strip()
        if line and not line.startswith('Preferred'): # If it's a network name
            networks.append(line)

            # Common open network names
            open_keywords = ['free', 'guest', 'public', 'starbucks', 'mcdonalds']
            if any(keyword in line.lower() for keyword in open_keywords):
                open_networks.append(line)

    # Determine severity
    if open_networks:  # If open networks saved
        severity = 'warning' 
        message = f"Found {len(open_networks)} potentially insecure WiFi network(s)"
        status = f'{len(networks)} saved'
    else:
        severity = 'good'
        message = f"{len(networks)} WiFi network(s) saved"
        status = f'{len(networks)} saved'
    
    return {
        'name': 'WiFi Networks',
        'status': status,
        'severity': severity,
        'message': message,
        'details': {
            'total_networks': len(networks),
            'potentially_open': open_networks
        }
    }

def check_bluetooth(): # Function to check bluetooth settings
    print(f"{Fore.CYAN}[*] Checking Bluetooth settings...{Style.RESET_ALL}")

    stdout, stderr, returncode = run_command([
        'system_profiler', 'SPBluetoothDataType', '-detailLevel', 'basic'
    ])

    # Parse the output
    powered_on = False
    discoverable = False

    for line in stdout.split('\n'):
        line = line.strip()
        if 'State:' in line:
            if 'On' in line:
                powered_on = True
        if 'Discoverable:' in line:
            if 'On' in line:
                discoverable = True

    # Determine severity
    if not powered_on:
        severity = 'good'
        status = 'off'
        message = 'Bluetooth is turned off'
    elif discoverable:
        severity = 'warning'
        status = 'on and discoverable'
        message = 'Bluetooth is on and discoverable (security risk)'
    else:
        severity = 'good'
        status = 'on (not discoverable)'
        message = 'Bluetooth is on but not discoverable'
    
    return {
        'name': 'Bluetooth',
        'status': status,
        'severity': severity,
        'message': message,
        'details': {
            'powered_on': powered_on,
            'discoverable': discoverable
        }
    }

def check_network_security(): # Main function to run all network checks
    print(f"\n{Fore.YELLOW}=== Network Security Checks ==={Style.RESET_ALL}\n")

    results = []

    results.append(check_sharing_services())
    results.append(check_open_ports())
    results.append(check_firewall_detailed())
    results.append(check_wifi_networks())
    results.append(check_bluetooth())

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
        else:
            color = Fore.YELLOW
            symbol = '⚠'
        
        print(f"{color}{symbol} {result['name']}: {result['status']}{Style.RESET_ALL}")

    return results

if __name__ == "__main__":
    from colorama import init
    init()

    print("Testing Network Security Checks Module\n")
    results = check_network_security()

    print("\n=== Detailed Results ===")
    for result in results:
        print(f"\n{result['name']}:")
        print(f"  Status: {result['status']}")
        print(f"  Severity: {result['severity']}")
        print(f"  Message: {result['message']}")
        if result['details']:
            print(f"  Details: {result['details']}")