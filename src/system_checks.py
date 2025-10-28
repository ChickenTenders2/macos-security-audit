#!/usr/bin/env python3 # This is a python3 script
"""
System Security Checks Module
Checks macOS system-level security features.
"""

import subprocess #To run terminal commands
from colorama import Fore, Style

def run_command(command): # Function to run terminal commands
    """
    Run a shell command and return the output.
    
    Args:
        command (list): Command to run as a list of strings

    Returns:
        tuple: (stdout, stderr, return_code)
    """
    try: # Try to run the command
        result = subprocess.run( # Run the terminal command
            command, # Command to run
            capture_output=True, # Capture the output
            text=True, # Return output as string
            timeout=10 # Stop if it takes more than 10 seconds
        )
        return result.stdout.strip(), result.stderr.strip(), result.returncode # Return output, errors, and status code
    except subprocess.TimeoutExpired: # If it takes too long
        return "", "Command timed out", -1 # Return timeout error
    except Exception as e: # If any other erro occurs
        return "", str(e), -1 # Return the error message
    
def check_sip(): # Function to check if SIP is enabled
    """
    Check System Integrity Protection (SIP) status.

    Returns:
        dict: Status information about SIP
    """
    print(f"{Fore.CYAN}[*] Checking System Integrity Protection...{Style.RESET_ALL}")
    
    stdout, stderr, returncode = run_command(['csrutil', 'status']) # Check macos_commands

    # Parse the output
    if 'enabled' in stdout.lower():
        status = 'enabled' 
        severity = 'good'
        message = "SIP is enabled - system files are protected"
    elif 'disabled' in stdout.lower():
        status = 'disabled'
        severity = 'critical'
        message = "SIP in disabled - system files are vulnerable"
    else:
        status = 'unknown'
        severity = 'warning'
        message = f"Could not determine SIP status: {stdout}"

    return {  # Return a dictionary with results
        'name': 'System Integrity Protection (SIP)',  # Name of the check
        'status': status,  # enabled/disabled/unknown
        'severity': severity,  # good/warning/critical
        'message': message,  # Human-readable message
        'raw_output': stdout  # The actual terminal output
    }

def check_filevault(): # Function to check if disk encryption is on
    """
    Check FileVault disk encryption status.

    Returns:
        dict: Status information about FileVault
    """
    print(f"{Fore.CYAN}[*] Checking FileVault encryption...{Style.RESET_ALL}")
    stdout, stderr, returncode = run_command(['fdesetup', 'status'])  # Check macos_commands

    # Parse the output
    if 'FileVault is On' in stdout: # If output says FileVault is on
        status = 'enabled' # Encryption is on
        severity = 'good'
        message = "FileVault is enabled - disk is encrypted" # Success message
    elif 'FileVault is Off' in stdout:
        status = 'disabled' # Encryption is off
        severity = 'critical'
        message = "FileVault is disabled - disk is not encrypted" # Warning message
    else: # If output isn't understood
        status = 'unknown'
        severity = 'warning'
        message = f"Could not determine FileVault status: {stdout}"

    return { # Return dictionary with results
        'name': 'Filevault Disk Encryption',
        'status': status,
        'severity': severity,
        'message': message,
        'raw_output': stdout
    }

def check_gatekeeper(): # Function to check if Gatekeeper is blocking bad apps
    """
    Check Gatekeeper status.

    Returns:
        dict: Status information about Gatekeeper
    """
    print(f"{Fore.CYAN}[*] Checking Gatekeeper...{Style.RESET_ALL}")
    
    stdout, stderr, returncode = run_command(['spctl', '--status']) # Check macos_commands
    
    # Parse the output
    if 'assessments enabled' in stdout.lower(): # If Gatekeeper is on
        status = 'enabled'
        severity = 'good'
        message = "Gatekeeper is enabled - unsigned apps are blocked"
    elif 'assessments disabled' in stdout.lower():
        status = 'disabled'
        severity = 'critical'
        message = "Gatekeeper is disabled - unsigned apps can run"
    else:
        status = 'unknown'
        severity = 'warning'
        message = f"Could not determine Gatekeeper status: {stdout}"

    return {  # Return results dictionary
        'name': 'Gatekeeper',
        'status': status,
        'severity': severity,
        'message': message,
        'raw_output': stdout
    }

def check_firewall():
    """
    Check Application Firewall status.

    Returns:
        dict: Status information about the firewall
    """
    print(f"{Fore.CYAN}[*] Checking Application Firewall...{Style.RESET_ALL}")
    
    stdout, stderr, returncode = run_command([ # Run firewall check command
        '/usr/libexec/ApplicationFirewall/socketfilterfw', # Path to firewall tool
        '--getglobalstate' # Ask for firewall status
    ])

    # Parse the output
    if 'enabled' in stdout.lower(): # If firewall is on
        status = 'enabled'
        severity = 'good'
        message = "Application Firewall is enabled"
    elif 'disabled' in stdout.lower():
        status = 'disabled'
        severity = 'critical'
        message = "Application Firewall is disabled"
    else: # Might need admin if this happens
        status = 'unknown'
        severity = 'warning'
        message = "Could not determine firewall status: (may need sudo)"

    return {  # Return results dictionary
        'name': 'Application Firewall',
        'status': status,
        'severity': severity,
        'message': message,
        'raw_output': stdout
    }

def check_system_security(): # Function to run all security checks
    """
    Run all system security checks.
    
    Returns:
        list: List of all check results
    """
    print(f"\n{Fore.YELLOW}=== System Security Checks ==={Style.RESET_ALL}\n")

    results = []  # Create empty list to store results
    
    # Run all checks
    results.append(check_sip()) # Run SIP check and add to list
    results.append(check_filevault()) # Run FileVault check and add to list
    results.append(check_gatekeeper()) # Run Gatekeeper check and add to list
    results.append(check_firewall()) # Run Firewall check and add to list

    # Print summary
    print(f"\n{Fore.YELLOW}=== Check Summary ==={Style.RESET_ALL}")
    for result in results: 
        if result['severity'] == 'good':
            color = Fore.GREEN
            symbol = '✓'
        elif result['severity'] == 'critical':
            color = Fore.RED
            symbol = '✗'  
        else:  
            color = Fore.YELLOW  
            symbol = '⚠' 
        
        print(f"{color}{symbol} {result['name']}: {result['status']}{Style.RESET_ALL}")
    
    return results

if __name__ == "__main__": # Only run if file is run directly
    from colorama import init # Import colorama setup
    init() 

    print("Testing System Security Checks Module\n")
    results = check_system_security() # Run all checks

    print("\n=== Detailed Results ===")
    for result in results:  # Loop through each result
        print(f"\n{result['name']}:")  # Print check name
        print(f"  Status: {result['status']}")  # Print status
        print(f"  Severity: {result['severity']}")  # Print severity
        print(f"  Message: {result['message']}")  # Print message