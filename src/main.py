#!/usr/bin/env python3
"""
macOS Security Audit Script
A comprehensive security audit tool for macOS systems
"""

import sys
import os 
import argparse
from datetime import datetime
from colorama import init, Fore, Style

# Initilaize colorama
init()

def print_banner():
    """Display the script banner"""
    banner = f"""
{Fore.CYAN}╔═══════════════════════════════════════╗
║           macOS Security Audit        ║
║              Version 1.0              ║
╚═══════════════════════════════════════╝{Style.RESET_ALL}

{Fore.YELLOW}Starting security audit at: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}{Style.RESET_ALL}
"""
    print(banner)

def check_requirements():
    """Check if running on macOS and have necessary permissions"""
    if sys.platform != "darwin": # darwin is the platform name for macOS
        print(f"{Fore.RED}Error: This script is designed for macOS only.{Style.RESET_ALL}")
        return False

    if os.geteuid() == 0: # Check if running as root (admin)
        print(f"{Fore.YELLOW}Warning: Running as root. Some checks may not work as intended.{Style.RESET_ALL}")
    return True

def main():
    """Main function to run the security audit"""
    parser = argparse.ArgumentParser(description="macOS Security Audit Script") # Allows users to type commands when running this script
    parser.add_argument("--output", "-o", default="reports/audit_report.html",
                       help="Output file path (default: reports/audit_report.html)")
    parser.add_argument("--verbose", "-v", action="store_true",
                        help="Enable verbose output") # Detailed output
    
    args = parser.parse_args() # Reading what the user types in command line

    print_banner()

    if not check_requirements():
        sys.exit(1)

    print(f"{Fore.GREEN}✓ Environment check passed{Style.RESET_ALL}")
    print(f"{Fore.BLUE}Report will be saved to: {args.output}{Style.RESET_ALL}")

    # Create reports directory if it doesn't exist
    os.makedirs('reports', exist_ok=True)

    print(f"\n{Fore.CYAN}Security audit setup complete!{Style.RESET_ALL}")
    print("Ready to implement audit functions...")

if __name__ == "__main__":
    main()