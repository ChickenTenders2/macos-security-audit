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

from system_checks import check_system_security
from user_checks import check_user_security
from file_checks import check_file_security
from network_checks import check_network_security
from report_generator import generate_html_report, calculate_security_score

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

    # Run system security checks
    system_results = check_system_security()
    # Run user security checks
    user_results = check_user_security()
    # Run file security checks
    file_results = check_file_security()
    # Run network security checks
    network_results = check_network_security()

    # Combine all results
    all_results = system_results + user_results + file_results + network_results

    # Calculate overall score
    total_checks = len(all_results) # Count total checks
    good_checks = sum(1 for r in all_results if r['severity'] == 'good') # Count passed checks
    critical_checks = sum(1 for r in all_results if r['severity'] == 'critical') # Count critical checks
    warning_checks = sum(1 for r in all_results if r['severity'] == 'warning') # Count warning checks
    security_score = calculate_security_score(all_results) # Calculate scores

    # Generate HTML report
    print(f"\n{Fore.CYAN}Generating report...{Style.RESET_ALL}")
    report_path = generate_html_report(all_results, args.output)

    print(f"\n{Fore.CYAN}{'='*60}{Style.RESET_ALL}")
    print(f"\n{Fore.CYAN}Security Audit Complete!{Style.RESET_ALL}")
    print(f"{Fore.CYAN}{'='*60}{Style.RESET_ALL}")

    print(f"{Fore.YELLOW}Overall Security Score: {security_score}/10{Style.RESET_ALL}\n")

    print(f"\n{Fore.GREEN}✓ Passed: {good_checks}/{total_checks} checks{Style.RESET_ALL}")
    if warning_checks > 0:
        print(f"{Fore.YELLOW}⚠ Warnings: {warning_checks}{Style.RESET_ALL}")
    if critical_checks > 0:
        print(f"{Fore.RED}✗ Critical: {critical_checks}{Style.RESET_ALL}")

    print(f"\n{Fore.GREEN}✓ Report generated successfully!{Style.RESET_ALL}")
    print(f"{Fore.BLUE}📄 Open report: file://{os.path.abspath(report_path)}{Style.RESET_ALL}\n") # Show path

if __name__ == "__main__":
    main()