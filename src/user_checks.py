#!/usr/bin/env python3
"""
User Account Security Checks Module
Checks user accounts and authentication settings.
"""

import subprocess
import os # Tool to interact with operating system
from colorama import Fore, Style

def run_command(command):
    """Run a shell command and return output.""" # Instruct the system to do some action
    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=10
        )
        return result.stdout.strip(), result.stderr.strip(), result.returncode
    except Exception as e:
        return "", str(e), -1 # Return error info
    
def get_all_users(): # Function to get a list of all users on the system
    print(f"{Fore.CYAN}[*] Getting user accounts...{Style.RESET_ALL}")

    stdout, stderr, returncode = run_command(['dscl', '.', '-list', '/Users']) # Check macos_commands

    if returncode != 0: # If command failed
        return [] # Return empty list
    
    # Filter out system accounts (those with UID < 500)
    users = []
    for username in stdout.split('\n'): # Loop through each username
        if username.strip(): # If username is not empty
            # Get user ID to check if real user (not system account)
            uid_cmd = ['dscl', '.', '-read', f'/Users/{username}', 'UNiqueID'] # Command to get user ID
            uid_out, _, uid_ret = run_command(uid_cmd) # Run the command

            if uid_ret == 0: # If command worked
                try: # try parsing the ID
                    uid = int(uid_out.split(':')[1].strip())
                    if uid >= 500: # Real users have a UID higher than 500
                        users.append(username.strip())
                except:
                    pass

    return users

def check_admin_users(): # Function to find admin users
    print(f"{Fore.CYAN}[*] Checking admin users...{Style.RESET_ALL}")

    stdout, stderr, returncode = run_command(['dscl', '.', '-read', '/Groups/admin', 'GroupMembership'])

    if returncode != 0: # If command fails
        return {
            'name': 'Admin Users Check',
            'status': 'unknown',
            'severity': 'warning',
            'message': 'Could not check admin users',
            'details': {}
        }
    
    # Parse admin users from output
    admin_users = []
    if 'GroupMembership:' in stdout:
        admin_line = stdout.split('GroupMembership:')[1].strip() 
        admin_users = admin_line.split()

    all_users = get_all_users()

    # Determine severity level based on number of admin users
    if len(admin_users) > 2:
        severity = 'warning'
        message = f"Multiple admin accounts found ({len(admin_users)}) - reduce admin privileges"
    elif len(admin_users) == 0:
        severity = 'critical'
        message = "No admin users found - this is unusual"
    else:
        severity = 'good'
        message = f"Admin users: {len(admin_users)}"

    return {
        'name': 'Admin Users',
        'status': f'{len(admin_users)} admin(s)',
        'severity': severity,
        'message': message,
        'details': {  # Extra details
            'admin_users': admin_users,  # List of admin usernames
            'total_users': len(all_users),  # Total number of users
            'all_users': all_users  # List of all usernames
        }
    }

def check_auto_login(): # Function to check if auto-login is enabled
    print(f"{Fore.CYAN}[*] Checking automatic login...{Style.RESET_ALL}")

    # Check if auto-login user setting is enabled
    auto_login_path = '/Library/Preferences/com.apple.loginwindow.plist' # Path to login settings file

    stdout, stderr, returncode = run_command([
        'defaults', 'read',
        '/Library/Preferences/com.apple.loginwindow',
        'autoLoginUser' # Setting to check
    ])

    if returncode == 0 and stdout:
        # Auto-login is enabled
        status = 'enabled'
        severity = 'warning'
        message = f"Automatic login is enabled for user: {stdout}"
        auto_user = stdout # Store the username
    else:
        # Auto-login is disabled
        status = 'disabled'
        severity = 'good'
        message = "Automatic login is disabled"
        auto_user = None
    
    return {
        'name': 'Automatic Login',
        'status': status,
        'severity': severity,
        'message': message,
        'details': {
            'auto_login_user': auto_user  # Username or None
        }
    }

def check_screen_lock(): # Function to check screen lock and screensaver settings
    print(f"{Fore.CYAN}[*] Checking screen lock settings...{Style.RESET_ALL}")

    # Get current user
    current_user = os.getenv('USER')

    # Check screensaver delay (in seconds)
    stdout, stderr, returncode = run_command([
        'defaults', '-currentHost', 'read', 
        'com.apple.screensaver', # Screensaver settings
        'idleTime'
    ])

    if returncode == 0:
        try:
            idle_time = int(stdout)

            if idle_time == 0:
                severity = 'warning'
                message = "Screen lock is disabled"
                status = 'disabled'
            elif idle_time > 600: # If more than 10 minutes
                severity = 'warning'
                message = f"Screen lock timeout is long ({idle_time // 60} minutes)"
                status = f'{idle_time // 60} minutes'
            else: # If 10 minutes or less
                severity = 'good'
                message = f"Screen lock enabled ({idle_time // 60} minutes)"
                status = f'{idle_time // 60} minutes' 
        except:
            severity = 'warning'
            message = "Could not determine screen lock timeout"
            status = 'unknown'
    else:
        severity = 'warning'
        message = "Could not check screen lock settings"
        status = 'unknown'

    return {  # Return results
        'name': 'Screen Lock',
        'status': status,
        'severity': severity,
        'message': message,
        'details': {}
    }

def check_password_policy(): # Function to check password policy settings
    print(f"{Fore.CYAN}[*] Checking password policy...{Style.RESET_ALL}")  # Print message
    
    # Check if password is required at login
    stdout, stderr, returncode = run_command([
        'defaults', 'read',
        'com.apple.screensaver',
        'askForPassword'
    ])

    password_required = False 
    if returncode == 0:
        try:
            password_required = int(stdout) == 1 # 1 = password required
        except:
            pass 

    if password_required:
        severity = 'good'
        message = "Password required after screensaver"
        status = 'enabled' # Password protection on
    else: 
        severity = 'warning'
        message = "Password not required after screensaver"
        status = 'disabled'
    
    return {
        'name': 'Password Policy',
        'status': status,
        'severity': severity,
        'message': message,
        'details': {}
    }

def check_user_security(): # Main function that runs all user checks
    print(f"\n{Fore.YELLOW}=== User Account Security Checks ==={Style.RESET_ALL}\n")

    results = []

    results.append(check_admin_users())
    results.append(check_auto_login())
    results.append(check_screen_lock())
    results.append(check_password_policy())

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

if __name__ == "__main__":
    from colorama import init
    init()

    print("Testing User Security Checks Module\n")
    results = check_user_security()

    print("\n=== Detailed Results ===")
    for result in results:
        print(f"\n{result['name']}:")
        print(f"  Status: {result['status']}")
        print(f"  Severity: {result['severity']}")
        print(f"  Message: {result['message']}")
        if result['details']: # If there are any extra details, print them
            print(f"  Details: {result['details']}")