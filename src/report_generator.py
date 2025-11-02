#!/usr/bin/env python3
"""
Report Generator Module
Generates HTML security audit reports.
"""

from datetime import datetime # Timestamps
import platform
import os 

def calculate_security_score(results): # Function to calculate overall score
    total_checks = len(results)
        
    if total_checks == 0:    
        return 0
    
    # Weight different severities
    score = 0
    for result in results:
        if result['severity'] == 'good':
            score += 10
        elif result['severity'] == 'warning':
            score += 5
        elif result['severity'] == 'info':
            score += 8

    max_score = total_checks * 10
    percentage = (score / max_score) * 10

    return round(percentage, 1) # Return rounded score

def get_severity_counts(results): # Function to count issues by severity
    counts = {
        'good': 0,
        'warning': 0,
        'critical': 0,
        'info': 0
    }

    for result in results:
        severity = result.get('severity', 'info')
        if severity in counts:
            counts[severity] += 1

    return counts

def generate_recommendations(results): # Function to generate fix recommendations
    recommendations = []

    # Priority 1: Critical Issues
    critical_issues = [r for r in results if r['severity'] == 'critical'] # Get criticals
    for issue in critical_issues:
        recommendations.append({
            'priority': 'Critical',
            'issue': issue['name'],
            'recommendation': f"Fix immediately: {issue['message']}"
        })

    # Priority 2: Warnings
    warning_issues = [r for r in results if r['severity'] == 'warning']  # Get warnings
    for issue in warning_issues: 
        recommendations.append({
            'priority': 'Warning',
            'issue': issue['name'],
            'recommendation': f"Address soon: {issue['message']}"
        })

    return recommendations

def generate_html_report(all_results, output_path='reports/audit_report.html'):  # Function to create HTML report
    
    # Split results by category
    system_results = all_results[:4]  # First 4 are system checks
    user_results = all_results[4:8]  # Next 4 are user checks
    file_results = all_results[8:12]  # Next 4 are file checks
    network_results = all_results[12:]  # Rest are network checks
    
    # Calculate metrics
    security_score = calculate_security_score(all_results)  # Get overall score
    severity_counts = get_severity_counts(all_results)  # Get severity counts
    recommendations = generate_recommendations(all_results)  # Get recommendations
    
    # Get system information
    system_info = {  # Dictionary of system info
        'hostname': platform.node(),  # Computer name
        'os': f"{platform.system()} {platform.release()}",  # OS version
        'architecture': platform.machine(),  # CPU architecture
        'scan_time': datetime.now().strftime('%Y-%m-%d %H:%M:%S')  # Current time
    }
    
    # Determine score color and rating
    if security_score >= 8.5:  # If score is excellent
        score_color = '#10b981'  # Green
        rating = 'Excellent'  # Rating text
    elif security_score >= 7.0:  # If score is good
        score_color = '#3b82f6'  # Blue
        rating = 'Good'  # Rating
    elif security_score >= 5.0:  # If score is fair
        score_color = '#f59e0b'  # Orange
        rating = 'Fair'  # Rating
    else:  # If score is poor
        score_color = '#ef4444'  # Red
        rating = 'Poor'  # Rating
    
    # Build HTML report
    html_content = f"""
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>macOS Security Audit Report</title>
    <style>
        * {{
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }}
        
        body {{
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, 'Helvetica Neue', Arial, sans-serif;
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            padding: 20px;
            color: #1f2937;
        }}
        
        .container {{
            max-width: 1200px;
            margin: 0 auto;
            background: white;
            border-radius: 16px;
            box-shadow: 0 20px 25px -5px rgba(0, 0, 0, 0.1);
            overflow: hidden;
        }}
        
        .header {{
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: white;
            padding: 40px;
            text-align: center;
        }}
        
        .header h1 {{
            font-size: 2.5rem;
            margin-bottom: 10px;
        }}
        
        .header p {{
            font-size: 1.1rem;
            opacity: 0.9;
        }}
        
        .score-section {{
            background: #f9fafb;
            padding: 40px;
            text-align: center;
            border-bottom: 2px solid #e5e7eb;
        }}
        
        .score-circle {{
            width: 200px;
            height: 200px;
            border-radius: 50%;
            background: white;
            margin: 0 auto 20px;
            display: flex;
            flex-direction: column;
            align-items: center;
            justify-content: center;
            box-shadow: 0 10px 15px -3px rgba(0, 0, 0, 0.1);
        }}
        
        .score-value {{
            font-size: 4rem;
            font-weight: bold;
            color: {score_color};
        }}
        
        .score-label {{
            font-size: 1.2rem;
            color: #6b7280;
            margin-top: 5px;
        }}
        
        .rating {{
            font-size: 1.5rem;
            font-weight: 600;
            color: {score_color};
            margin-bottom: 20px;
        }}
        
        .stats {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 20px;
            margin-top: 30px;
        }}
        
        .stat-card {{
            background: white;
            padding: 20px;
            border-radius: 8px;
            box-shadow: 0 4px 6px -1px rgba(0, 0, 0, 0.1);
        }}
        
        .stat-value {{
            font-size: 2rem;
            font-weight: bold;
            margin-bottom: 5px;
        }}
        
        .stat-label {{
            color: #6b7280;
            font-size: 0.9rem;
        }}
        
        .good {{ color: #10b981; }}
        .warning {{ color: #f59e0b; }}
        .critical {{ color: #ef4444; }}
        .info {{ color: #3b82f6; }}
        
        .content {{
            padding: 40px;
        }}
        
        .section {{
            margin-bottom: 40px;
        }}
        
        .section h2 {{
            font-size: 1.8rem;
            margin-bottom: 20px;
            color: #111827;
            border-bottom: 2px solid #e5e7eb;
            padding-bottom: 10px;
        }}
        
        .check-item {{
            background: #f9fafb;
            padding: 20px;
            margin-bottom: 15px;
            border-radius: 8px;
            border-left: 4px solid #e5e7eb;
        }}
        
        .check-item.good {{
            border-left-color: #10b981;
        }}
        
        .check-item.warning {{
            border-left-color: #f59e0b;
        }}
        
        .check-item.critical {{
            border-left-color: #ef4444;
        }}
        
        .check-item.info {{
            border-left-color: #3b82f6;
        }}
        
        .check-header {{
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 10px;
        }}
        
        .check-name {{
            font-size: 1.2rem;
            font-weight: 600;
        }}
        
        .check-status {{
            padding: 5px 15px;
            border-radius: 20px;
            font-size: 0.9rem;
            font-weight: 600;
        }}
        
        .status-good {{
            background: #d1fae5;
            color: #065f46;
        }}
        
        .status-warning {{
            background: #fef3c7;
            color: #92400e;
        }}
        
        .status-critical {{
            background: #fee2e2;
            color: #991b1b;
        }}
        
        .status-info {{
            background: #dbeafe;
            color: #1e40af;
        }}
        
        .check-message {{
            color: #4b5563;
            margin-top: 10px;
        }}
        
        .recommendations {{
            background: #fef3c7;
            padding: 30px;
            border-radius: 8px;
            margin-top: 30px;
        }}
        
        .recommendations h3 {{
            font-size: 1.5rem;
            margin-bottom: 20px;
            color: #92400e;
        }}
        
        .recommendation-item {{
            background: white;
            padding: 15px;
            margin-bottom: 10px;
            border-radius: 6px;
            border-left: 4px solid #f59e0b;
        }}
        
        .rec-priority {{
            font-weight: 600;
            margin-bottom: 5px;
        }}
        
        .rec-priority.critical {{
            color: #ef4444;
        }}
        
        .rec-priority.warning {{
            color: #f59e0b;
        }}
        
        .system-info {{
            background: #f3f4f6;
            padding: 20px;
            border-radius: 8px;
            margin-bottom: 30px;
        }}
        
        .info-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(250px, 1fr));
            gap: 15px;
        }}
        
        .info-item {{
            display: flex;
            justify-content: space-between;
        }}
        
        .info-label {{
            font-weight: 600;
            color: #4b5563;
        }}
        
        .info-value {{
            color: #6b7280;
        }}
        
        .footer {{
            background: #f9fafb;
            padding: 20px;
            text-align: center;
            color: #6b7280;
            border-top: 2px solid #e5e7eb;
        }}
    </style>
</head>
<body>
    <div class="container">
        <!-- Header -->
        <div class="header">
            <h1>🔒 macOS Security Audit Report</h1>
            <p>Comprehensive Security Analysis</p>
        </div>
        
        <!-- Score Section -->
        <div class="score-section">
            <div class="score-circle">
                <div class="score-value">{security_score}</div>
                <div class="score-label">/ 10</div>
            </div>
            <div class="rating">{rating}</div>
            
            <div class="stats">
                <div class="stat-card">
                    <div class="stat-value good">{severity_counts['good']}</div>
                    <div class="stat-label">Passed Checks</div>
                </div>
                <div class="stat-card">
                    <div class="stat-value warning">{severity_counts['warning']}</div>
                    <div class="stat-label">Warnings</div>
                </div>
                <div class="stat-card">
                    <div class="stat-value critical">{severity_counts['critical']}</div>
                    <div class="stat-label">Critical Issues</div>
                </div>
                <div class="stat-card">
                    <div class="stat-value">{len(all_results)}</div>
                    <div class="stat-label">Total Checks</div>
                </div>
            </div>
        </div>
        
        <!-- Content -->
        <div class="content">
            <!-- System Information -->
            <div class="system-info">
                <h3 style="margin-bottom: 15px;">System Information</h3>
                <div class="info-grid">
                    <div class="info-item">
                        <span class="info-label">Hostname:</span>
                        <span class="info-value">{system_info['hostname']}</span>
                    </div>
                    <div class="info-item">
                        <span class="info-label">Operating System:</span>
                        <span class="info-value">{system_info['os']}</span>
                    </div>
                    <div class="info-item">
                        <span class="info-label">Architecture:</span>
                        <span class="info-value">{system_info['architecture']}</span>
                    </div>
                    <div class="info-item">
                        <span class="info-label">Scan Time:</span>
                        <span class="info-value">{system_info['scan_time']}</span>
                    </div>
                </div>
            </div>
"""
    
    # Add each category section
    categories = [  # List of check categories
        ('System Security', system_results),  # System checks
        ('User Account Security', user_results),  # User checks
        ('File System Security', file_results),  # File checks
        ('Network Security', network_results)  # Network checks
    ]
    
    for category_name, category_results in categories:  # Loop through categories
        html_content += f"""
            <div class="section">
                <h2>{category_name}</h2>
"""
        
        for result in category_results:  # Loop through results in category
            severity_class = result['severity']  # Get severity
            
            # Determine status badge
            if severity_class == 'good':  # If good
                status_class = 'status-good'  # Green badge
                status_text = '✓ Secure'  # Badge text
            elif severity_class == 'critical':  # If critical
                status_class = 'status-critical'  # Red badge
                status_text = '✗ Critical'  # Badge text
            elif severity_class == 'info':  # If info
                status_class = 'status-info'  # Blue badge
                status_text = 'ℹ Info'  # Badge text
            else:  # If warning
                status_class = 'status-warning'  # Orange badge
                status_text = '⚠ Warning'  # Badge text
            
            html_content += f"""
                <div class="check-item {severity_class}">
                    <div class="check-header">
                        <div class="check-name">{result['name']}</div>
                        <div class="check-status {status_class}">{status_text}</div>
                    </div>
                    <div class="check-message">{result['message']}</div>
                </div>
"""
        
        html_content += """
            </div>
"""
    
    # Add recommendations section
    if recommendations:  # If there are recommendations
        html_content += """
            <div class="recommendations">
                <h3>📋 Recommendations</h3>
"""
        
        for rec in recommendations[:10]:  # Loop through first 10 recommendations
            priority_class = rec['priority'].lower()  # Get priority class
            html_content += f"""
                <div class="recommendation-item">
                    <div class="rec-priority {priority_class}">[{rec['priority']}] {rec['issue']}</div>
                    <div>{rec['recommendation']}</div>
                </div>
"""
        
        html_content += """
            </div>
"""
    
    # Close HTML
    html_content += """
        </div>
        
        <!-- Footer -->
        <div class="footer">
            <p>Generated by macOS Security Audit Tool</p>
            <p>Report generated on """ + datetime.now().strftime('%B %d, %Y at %H:%M:%S') + """</p>
        </div>
    </div>
</body>
</html>
"""
    
    # Write to file
    os.makedirs(os.path.dirname(output_path), exist_ok=True)  # Create directory
    with open(output_path, 'w') as f:  # Open file for writing
        f.write(html_content)  # Write HTML content
    
    return output_path  # Return file path

if __name__ == "__main__":
    # Create sample test results
    test_results = [
        {
            'name': 'System Integrity Protection',
            'status': 'enabled',
            'severity': 'good',
            'message': 'SIP is enabled - system files are protected'
        },
        {
            'name': 'FileVault',
            'status': 'disabled',
            'severity': 'critical',
            'message': 'FileVault is disabled - disk is not encrypted'
        },
        {
            'name': 'Firewall',
            'status': 'enabled',
            'severity': 'good',
            'message': 'Application Firewall is enabled'
        }
    ]
    
    output_file = generate_html_report(test_results)  # Generate report
    print(f"Test report generated: {output_file}")  # Print message
    print(f"Open in browser: file://{os.path.abspath(output_file)}")  # Show path